/*
 * mac_table.cpp — MAC table backed by DPDK rte_hash
 *
 * Concurrency model (single-writer):
 *   Writer : dp_ev_dis thread exclusively.
 *   Readers: any thread via mac_table_lookup() (rte_hash_lookup_data).
 *
 * Memory safety after deletion:
 *   After rte_hash_del_key() the entry pointer is no longer reachable by new
 *   lookups, but a reader that fetched the pointer just before deletion may
 *   still be dereferencing it.  dp_ev_dis frees the memory DP_TABLE_GC_DELAY_MS
 *   later, see dp_defer_free.h; by then all in-flight readers are done.
 *   The hash slot of the key is recycled after the same delay, see dp_hash_gc.h.
 *   The nexthop list of a live entry is replaced, never modified: see mac_oif_list_t.
 */

#include <memory.h>
#include <time.h>
#include <ncurses.h>
#include <pthread.h>
#include <arpa/inet.h>

#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_errno.h>

#include "mac_table.h"
#include "../../../net.h"
#include "../../Interface/dp_intf.h"
#include "../../dp_ctx.h"
#include "../../Interface/dp_intf_store.h"
#include "../../../libs/EventDispatcher/event_dispatcher.h"
#include "../../../libs/Tracer/tracer.h"
#include "../../../libs/gluethread/glthread.h"
#include "../../dp_uapi.h"
#include "../MacNexthop/L2FwdObject.h"
#include "../../../dpcp_cmn.h"
#include "../../dp_const.h"
#include "../../flows/flow_mgr.h"

extern int cprintf(const char *format, ...);

static uint32_t mac_table_hash_seq;

/* -------------------------------------------------------------------------
 * Write-thread assertion: all mutations must happen on dp_ev_dis.
 * ---------------------------------------------------------------------- */
#define ASSERT_ON_DP_EV_DIS(dp_ctx) \
    assert((dp_ctx)->dp_ev_dis.thread && \
           pthread_equal(pthread_self(), *(dp_ctx)->dp_ev_dis.thread))

/* -------------------------------------------------------------------------
 * GC callback: deferred free of a deleted entry.
 * Runs on dp_ev_dis (see dp_defer_free.h) DP_TABLE_GC_DELAY_MS after
 * the entry was removed from the hash.
 * ---------------------------------------------------------------------- */
static void
mac_entry_gc_free_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    mac_table_entry_t *entry = (mac_table_entry_t *)arg;
    dp_ctx_t *dp_ctx = (dp_ctx_t *)ev_dis->app_data;
    mac_table_entry_clear_oifs(dp_ctx, entry);
    XFREE(entry);
}

/* Schedule deferred free for an entry that has already been removed from hash. */
static void
mac_entry_schedule_gc(dp_ctx_t *dp_ctx, mac_table_entry_t *entry)
{
    dp_defer_free(dp_ctx, mac_entry_gc_free_cbk, (void *)entry);
}

/* -------------------------------------------------------------------------
 * Init / destroy
 * ---------------------------------------------------------------------- */

void
init_mac_table(mac_table_t **mac_table, const char *ctx_name,
               const char *suffix)
{
    mac_table_t *new_table = (mac_table_t *)XCALLOC2(0, 1, mac_table_t);

    /* DPDK rte_hash names are process-global.  Global L2 MAC table uses
     * mac_<ctx>; per-BD tables use mac_<ctx>_<suffix> (e.g. bd10). */
    char hash_name[RTE_HASH_NAMESIZE];
    uint32_t seq = ++mac_table_hash_seq;

    if (suffix && suffix[0]) {
        snprintf(hash_name, sizeof(hash_name), "mac_%.10s_%.10s_%u",
                 ctx_name, suffix, seq);
    } else {
        snprintf(hash_name, sizeof(hash_name), "mac_%.20s_%u", ctx_name, seq);
    }

    struct rte_hash_parameters params = {};
    params.name       = hash_name;
    params.entries    = 8192;
    params.key_len    = sizeof(mac_table_key_t);
    params.hash_func  = rte_jhash;
    params.hash_func_init_val = 0;
    params.socket_id  = 0;   /* NUMA 0; table is node-global */
    /* RW_CONCURRENCY_LF: lock-free readers + single writer, no internal ring.
     * Unlike RW_CONCURRENCY, this does not allocate an rte_ring (which needs
     * hugepage memzones), so it works in non-hugepage / Linux mode too.
     * It implies NO_FREE_ON_DEL, which is fine: we manage entry lifetime
     * ourselves via the deferred-GC timer. */
    params.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF;

    new_table->hash = rte_hash_create(&params);
    if (!new_table->hash) {
        cprintf("Error: mac_table rte_hash_create failed: %s\n",
                rte_strerror(rte_errno));
    }
    new_table->entry_count = 0;
    dp_hash_gc_init(&new_table->gc);

    /* Last, the BD interface may already be visible to the packet threads */
    __atomic_store_n(mac_table, new_table, __ATOMIC_RELEASE);
}

void
destroy_mac_table(dp_ctx_t *dp_ctx, mac_table_t *mac_table)
{
    if (!mac_table) return;
    dp_hash_gc_destroy(&mac_table->gc);
    if (!mac_table->hash) { XFREE(mac_table); return; }
    /* Free all remaining entries immediately (teardown context). */
    uint32_t next = 0;
    const void *key;
    void *data;
    while (rte_hash_iterate(mac_table->hash, &key, &data, &next) >= 0) {
        mac_table_entry_t *entry = (mac_table_entry_t *)data;
        mac_table_entry_clear_oifs(dp_ctx, entry);
        XFREE(entry);
    }
    rte_hash_free(mac_table->hash);
    XFREE(mac_table);
}

/* -------------------------------------------------------------------------
 * Read path — lock-free, safe from any thread
 * ---------------------------------------------------------------------- */

mac_table_entry_t *
mac_table_lookup(mac_table_t *mac_table, uint16_t vlan, uint8_t *mac)
{
    if (!mac_table || !mac_table->hash) return NULL;
    mac_table_key_t key = { .vlan_id = vlan };
    memcpy(key.mac, mac, 6);
    void *data = NULL;
    rte_hash_lookup_data(mac_table->hash, &key, &data);
    return (mac_table_entry_t *)data;
}

/* -------------------------------------------------------------------------
 * Per-entry MAC timers removed.  Expiry is handled by the single periodic
 * aging scan timer registered in dp_table_gc.c (DP_MAC_AGING_SECS).
 * ---------------------------------------------------------------------- */

/* Forward declaration — defined in the write-path section below. */
static void mac_entry_remove(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                              mac_table_entry_t *entry, mac_table_key_t *key);

/* GC delete — called from the periodic GC scan on dp_ev_dis.
 * Removes the entry from the hash and schedules deferred memory free. */
void
mac_table_gc_delete_entry(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                           mac_table_entry_t *entry)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);
    mac_table_key_t key = { .vlan_id = entry->vlan_id };
    memcpy(key.mac, entry->mac.mac, sizeof(key.mac));
    mac_entry_remove(dp_ctx, mac_table, entry, &key);
}

/* -------------------------------------------------------------------------
 * Write path — all callers must be on dp_ev_dis
 * ---------------------------------------------------------------------- */

/* A list holds one reference on each of its forwarding objects */
static mac_oif_list_t *
mac_oif_list_alloc(uint16_t capacity)
{
    mac_oif_list_t *list = (mac_oif_list_t *)XCALLOC_BUFF(0,
        sizeof(mac_oif_list_t) + capacity * sizeof(mac_fwd_object_t *));

    assert(list);
    return list;
}

/* Only while the list is being built, the caller has allocated enough room */
static void
mac_oif_list_append(mac_oif_list_t *list, mac_fwd_object_t *fwd_obj)
{
    mac_fwd_object_reference(fwd_obj);
    list->oifs[list->count++] = fwd_obj;
}

static void
mac_oif_list_dereference_all(dp_ctx_t *dp_ctx, mac_oif_list_t *list)
{
    for (uint16_t i = 0; i < list->count; i++)
        mac_fwd_object_dereference(dp_ctx, list->oifs[i]);
}

static void
mac_oif_list_gc_free_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    (void)ev_dis;
    (void)arg_size;

    XFREE(arg);
}

/* Recompute entry->flags from remaining oifs (set if any oif has the class). */
static void
mac_table_entry_refresh_flags(mac_table_entry_t *entry)
{
    const mac_oif_list_t *list;
    uint16_t i;
    uint16_t flags = 0;
    bool was_static;

    if (!entry)
        return;

    was_static = (entry->flags & MAC_STATIC) != 0;

    list = entry->oif_list;
    for (i = 0; list && i < list->count; i++)
        flags |= (list->oifs[i]->flags & MAC_ORIGIN_FLAGS);

    entry->flags = flags;

    /* Aging: static entries are exempt (last_used == 0). */
    if ((flags & MAC_STATIC) && !was_static)
        entry->last_used = 0;
    else if (!(flags & MAC_STATIC) && was_static)
        entry->last_used = time(NULL);
}

/* Cache local attachment port (L2_FWD_PORT) for unicast entries. */
static void
mac_table_entry_refresh_lcl_ifindex(mac_table_entry_t *entry)
{
    const mac_oif_list_t *list;
    uint16_t i;
    uint32_t lcl_ifindex = 0;

    if (!entry) {
        return;
    }

    if (mac_table_entry_is_broadcast(entry)) {
        entry->lcl_ifindex = 0;
        return;
    }

    list = entry->oif_list;
    for (i = 0; list && i < list->count; i++) {
        mac_fwd_object_t *fwd_obj = list->oifs[i];

        if (fwd_obj->fwd_type != L2_FWD_PORT)
            continue;

        lcl_ifindex = fwd_obj->u.dp_intf;
        break;
    }

    __atomic_store_n(&entry->lcl_ifindex, lcl_ifindex, __ATOMIC_RELAXED);
}

void
mac_table_entry_add(dp_ctx_t *dp_ctx,
                    mac_table_t *mac_table,
                    uint8_t *mac_addr,
                    uint16_t vlan_id,
                    uint16_t flags,
                    mac_fwd_object_t *fwd_tmpl,
                    uint32_t ip_addr,
                    bool replace_dp_learned)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!mac_table->hash || !fwd_tmpl) return;

    fwd_tmpl->flags = flags;

    mac_table_entry_t *existing = mac_table_lookup(mac_table, vlan_id, mac_addr);

    if (existing) {
        if (mac_table_entry_attach_fwd(dp_ctx, existing, fwd_tmpl, replace_dp_learned)) {
            tracer(dp_ctx->dptr, DL2SW,
                   "MAC Table Entry [%u %02x:%02x:%02x:%02x:%02x:%02x]: fwd obj added\n",
                   vlan_id,
                   mac_addr[0], mac_addr[1], mac_addr[2],
                   mac_addr[3], mac_addr[4], mac_addr[5]);
        }
        /* Refresh host IP on re-learn when known (do not clear on 0). */
        if (ip_addr && (flags & MAC_DATA_PLANE))
            existing->ip_addr = ip_addr;
        return;
    }

    mac_table_entry_t *entry = (mac_table_entry_t *)XCALLOC2(0, 1, mac_table_entry_t);
    entry->vlan_id = vlan_id;
    entry->last_used = (flags & MAC_STATIC) ? 0 : time(NULL);
    memcpy(entry->mac.mac, mac_addr, sizeof(mac_addr_t));
    entry->flags = 0;
    entry->lcl_ifindex = 0;
    entry->ip_addr = (flags & MAC_DATA_PLANE) ? ip_addr : 0;
    entry->oif_list = NULL;
    entry->nh_index = 0;
    mac_table_entry_attach_fwd(dp_ctx, entry, fwd_tmpl, false);

    mac_table_key_t key = { .vlan_id = vlan_id };
    memcpy(key.mac, mac_addr, 6);
    if (dp_hash_gc_add_key_data(mac_table->hash, &mac_table->gc, &key, entry) < 0) {
        /* Table full : too many MACs, or too many deleted within the grace period */
        tracer(dp_ctx->dptr, DL2SW | DERR,
               "MAC Table Entry [%u %02x:%02x:%02x:%02x:%02x:%02x] not added, table is full\n",
               vlan_id,
               mac_addr[0], mac_addr[1], mac_addr[2],
               mac_addr[3], mac_addr[4], mac_addr[5]);
        mac_table_entry_clear_oifs(dp_ctx, entry);
        XFREE(entry);
        return;
    }
    mac_table->entry_count++;

    tracer(dp_ctx->dptr, DL2SW,
           "MAC Table Entry [%u %02x:%02x:%02x:%02x:%02x:%02x] Added\n",
           vlan_id,
           mac_addr[0], mac_addr[1], mac_addr[2],
           mac_addr[3], mac_addr[4], mac_addr[5]);
}

/* Internal: remove entry from hash + cancel timer + schedule GC free. */
static void
mac_entry_remove(dp_ctx_t *dp_ctx,
                 mac_table_t *mac_table,
                 mac_table_entry_t *entry,
                 mac_table_key_t *key)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);
    if (!mac_table->hash) return;

    if (dp_hash_gc_del_key(mac_table->hash, &mac_table->gc, key, NULL) >= 0) {
        if (mac_table->entry_count > 0)
            mac_table->entry_count--;
        dp_flow_mgr_revalidate_l2_flows(dp_ctx, entry->mac.mac);
        mac_entry_schedule_gc(dp_ctx, entry);
    }
}

void
mac_table_entry_delete(dp_ctx_t *dp_ctx,
                       mac_table_t *mac_table,
                       uint8_t *mac_addr,
                       uint16_t vlan_id,
                       mac_fwd_object_t *fwd_tmpl)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);

    mac_table_entry_t *entry = mac_table_lookup(mac_table, vlan_id, mac_addr);
    if (!entry || !fwd_tmpl) return;

    mac_fwd_object_t *fwd_obj =
        dp_ctx_lookup_mac_fwd_object(
            dp_ctx->l2_fwd_obj_tree[fwd_tmpl->fwd_type], fwd_tmpl);
    const mac_oif_list_t *list = entry->oif_list;
    bool is_last = list && list->count == 1 && list->oifs[0] == fwd_obj;

    /* The last nexthop goes away with the entry. Frames to this MAC are flooded from
     * then on, they are not dropped on an entry without nexthops. */
    if (fwd_obj && !is_last)
        mac_table_entry_detach_fwd(dp_ctx, entry, fwd_obj);

    if (is_last || !mac_table_entry_has_oifs(entry)) {
        mac_table_key_t key = { .vlan_id = vlan_id };
        memcpy(key.mac, mac_addr, 6);

        tracer(dp_ctx->dptr, DL2SW,
               "MAC Table Entry [%u %02x:%02x:%02x:%02x:%02x:%02x] deleted\n",
               vlan_id,
               mac_addr[0], mac_addr[1], mac_addr[2],
               mac_addr[3], mac_addr[4], mac_addr[5]);

        mac_entry_remove(dp_ctx, mac_table, entry, &key);
    }
}

void
mac_table_entry_delete2(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                        uint16_t vlan_id, uint8_t *mac_addr)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);

    mac_table_entry_t *entry = mac_table_lookup(mac_table, vlan_id, mac_addr);
    if (!entry) return;

    mac_table_key_t key = { .vlan_id = vlan_id };
    memcpy(key.mac, mac_addr, 6);

    tracer(dp_ctx->dptr, DL2SW,
           "MAC Table Entry [%d %02x:%02x:%02x:%02x:%02x:%02x] deleted (delete2)\n",
           vlan_id,
           mac_addr[0], mac_addr[1], mac_addr[2],
           mac_addr[3], mac_addr[4], mac_addr[5]);

    mac_entry_remove(dp_ctx, mac_table, entry, &key);
}

static mac_table_entry_t *
mac_table_entry_clone_static(const mac_table_entry_t *src)
{
    mac_table_entry_t *dst;
    uint16_t i;

    dst = (mac_table_entry_t *)XCALLOC2(0, 1, mac_table_entry_t);
    dst->vlan_id = src->vlan_id;
    dst->flags = src->flags;
    dst->last_used = src->last_used;
    dst->nh_index = 0;
    dst->ip_addr = src->ip_addr;
    memcpy(dst->mac.mac, src->mac.mac, sizeof(dst->mac.mac));

    if (src->oif_list) {
        dst->oif_list = mac_oif_list_alloc(src->oif_list->count);
        for (i = 0; i < src->oif_list->count; i++)
            mac_oif_list_append(dst->oif_list, src->oif_list->oifs[i]);
    }

    mac_table_entry_refresh_flags(dst);
    mac_table_entry_refresh_lcl_ifindex(dst);
    return dst;
}

static void
mac_table_gc_free_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    mac_table_t *mac_table = (mac_table_t *)arg;
    dp_ctx_t *dp_ctx = (dp_ctx_t *)ev_dis->app_data;

    destroy_mac_table(dp_ctx, mac_table);
}

void
mac_table_schedule_gc(dp_ctx_t *dp_ctx, mac_table_t *mac_table)
{
    if (!mac_table)
        return;

    timer_register_app_event(DP_TIMER(dp_ctx),
                             mac_table_gc_free_cbk,
                             (void *)mac_table,
                             sizeof(*mac_table),
                             DP_TABLE_GC_DELAY_MS,
                             0);
}

bool
dp_bd_mac_notify_cp(dp_ctx_t *dp_ctx,
                    uint32_t bd_ifindex,
                    const uint8_t *mac_addr,
                    bool add,
                    uint32_t ip_addr)
{
    dp_intf_t *bd_intf;
    pkt_q_t *lmac_q;
    bd_lmac_data_t *lmac_data;

    if (!dp_ctx || !mac_addr || bd_ifindex >= DP_MAX_INTF)
        return true;

    bd_intf = dp_ctx->intf_table[bd_ifindex];
    if (!bd_intf)
        return true;

    lmac_q = bd_intf->lmac_queue;
    if (!lmac_q)
        return true;

    lmac_data = (bd_lmac_data_t *)XCALLOC2(0, 1, bd_lmac_data_t);
    lmac_data->ac_ifindex = 0;
    lmac_data->ip_addr = ip_addr;
    lmac_data->bd_ifindex = bd_ifindex;
    lmac_data->add = add;
    memcpy(lmac_data->mac.mac, mac_addr, sizeof(lmac_data->mac.mac));

    tracer (dp_ctx->dptr, DL2SW_DET,
            "MAC Table Entry [%s %02x:%02x:%02x:%02x:%02x:%02x] %s ip=%u\n",
            bd_intf->if_name,
            mac_addr[0], mac_addr[1], mac_addr[2],
            mac_addr[3], mac_addr[4], mac_addr[5],
            add ? "added" : "deleted",
            ip_addr);

    if (!dp_pkt_q_enqueue(dp_ctx, lmac_q, (char *)lmac_data, sizeof(*lmac_data))) {
        tracer (dp_ctx->dptr, DL2SW | DERR,
                "BD %s : CP not notified of a MAC %s, its queue is full\n",
                bd_intf->if_name, add ? "learn" : "unlearn");
        XFREE(lmac_data);
        return false;
    }

    return true;
}

mac_table_t *
mac_table_clear_retain_static(dp_ctx_t *dp_ctx,
                              mac_table_t *old_table,
                              uint32_t bd_ifindex,
                              const char *ctx_name,
                              const char *suffix)
{
    mac_table_t *new_table;
    uint32_t next = 0;
    const void *key;
    void *data;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!old_table || !old_table->hash)
        return NULL;

    init_mac_table(&new_table, ctx_name, suffix);
    if (!new_table || !new_table->hash) {
        if (new_table)
            XFREE(new_table);
        return NULL;
    }

    while (rte_hash_iterate(old_table->hash, &key, &data, &next) >= 0) {
        mac_table_entry_t *src = (mac_table_entry_t *)data;
        mac_table_entry_t *dst;
        mac_table_key_t entry_key;

        if (!src)
            continue;

        if (!(src->flags & MAC_STATIC)) {
            /* Discard dynamic entry — notify CP of the unlearn. */
            dp_bd_mac_notify_cp(dp_ctx, bd_ifindex, src->mac.mac, false, 0);
            continue;
        }

        dst = mac_table_entry_clone_static(src);
        entry_key.vlan_id = dst->vlan_id;
        memcpy(entry_key.mac, dst->mac.mac, sizeof(entry_key.mac));

        assert(dp_hash_gc_add_key_data(new_table->hash, &new_table->gc, &entry_key, dst) >= 0);
        new_table->entry_count++;
    }

    return new_table;
}

void
mac_table_delete_all_dynamic(dp_ctx_t *dp_ctx, mac_table_t *mac_table)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!mac_table || !mac_table->hash)
        return;

    /* Collect-then-delete so rte_hash_iterate is not invalidated mid-walk. */
    for (;;) {
        uint32_t next = 0;
        const void *key;
        void *data;
        mac_table_entry_t *batch[64];
        int n = 0;

        while (n < 64 &&
               rte_hash_iterate(mac_table->hash, &key, &data, &next) >= 0) {
            mac_table_entry_t *entry = (mac_table_entry_t *)data;
            if (entry && !(entry->flags & MAC_STATIC))
                batch[n++] = entry;
        }

        if (n == 0)
            break;

        for (int i = 0; i < n; i++)
            mac_table_gc_delete_entry(dp_ctx, mac_table, batch[i]);
    }
}

mac_fwd_object_t *
mac_table_get_forwarding_nh(mac_table_entry_t *entry)
{
    const mac_oif_list_t *list;
    uint16_t cur;

    if (!entry || mac_table_entry_is_broadcast(entry))
        return NULL;

    list = mac_table_entry_get_oifs(entry);
    if (!list || !list->count)
        return NULL;

    if (list->count == 1)
        return list->oifs[0];

    /* Threads may race here, some packets then use the same nexthop */
    cur = (uint16_t)((__atomic_load_n(&entry->nh_index, __ATOMIC_RELAXED) + 1) % list->count);
    __atomic_store_n(&entry->nh_index, (uint8_t)cur, __ATOMIC_RELAXED);
    return list->oifs[cur];
}

/* -------------------------------------------------------------------------
 * Show — iterate rte_hash, on dp_ev_dis: nothing changes meanwhile
 * ---------------------------------------------------------------------- */


static int
mac_table_fmt_one_oif(dp_ctx_t *dp_ctx, mac_fwd_object_t *fwd_obj,
                      char *buffer, uint16_t buff_size)
{
    int len = 0;

    if (!fwd_obj || buff_size == 0)
        return 0;

    switch (fwd_obj->fwd_type) {

        case L2_FWD_PORT:
        {
            dp_intf_t *oif = (fwd_obj->u.dp_intf < DP_MAX_INTF) ?
                dp_ctx->intf_table[fwd_obj->u.dp_intf] : NULL;
            if (oif)
                len = snprintf(buffer, buff_size, "%s", oif->if_name);
            else
                len = snprintf(buffer, buff_size, "if%u", fwd_obj->u.dp_intf);
            break;
        }

        case L2_FWD_RMAC:
        {
            if (!fwd_obj->u.rmac.rmacif ||
                !fwd_obj->u.rmac.rmacif->port_id ||
                (fwd_obj->u.rmac.rmacif->port_id > DP_MAX_INTF)) {
                break;
            }
            len = snprintf(buffer, buff_size, "%s",
                           fwd_obj->u.rmac.rmacif->if_name);
            break;
        }

        case L2_FWD_FLOODING:
            if (fwd_obj->u.l2_flood.vfif)
                len = snprintf(buffer, buff_size, "%s",
                               fwd_obj->u.l2_flood.vfif->if_name);
            break;

        case L2_FWD_VxLAN:
            len = snprintf(buffer, buff_size,
                           "nve(vni %u %d.%d.%d.%d)",
                           fwd_obj->u.vxlan.l2vni,
                           (fwd_obj->u.vxlan.vtep_ip >> 24) & 0xFF,
                           (fwd_obj->u.vxlan.vtep_ip >> 16) & 0xFF,
                           (fwd_obj->u.vxlan.vtep_ip >>  8) & 0xFF,
                           (fwd_obj->u.vxlan.vtep_ip)       & 0xFF);
            break;

        case L2_FWD_MPLS_TUNNEL:
        {
            mpls_lstack_t *st = fwd_obj->u.mpls_tunnel.lbl_stk;
            int off = 0;

            if (!st || st->curr_index < 0) {
                len = snprintf(buffer, buff_size,
                               "mpls(oif=%s nh=%u.%u.%u.%u)",
                               dp_ctx->intf_table[fwd_obj->u.mpls_tunnel.oif_ifindex] ?
                               dp_ctx->intf_table[fwd_obj->u.mpls_tunnel.oif_ifindex]->if_name : "-",
                               (fwd_obj->u.mpls_tunnel.nh_ip >> 24) & 0xFF,
                               (fwd_obj->u.mpls_tunnel.nh_ip >> 16) & 0xFF,
                               (fwd_obj->u.mpls_tunnel.nh_ip >> 8) & 0xFF,
                               fwd_obj->u.mpls_tunnel.nh_ip & 0xFF);
                break;
            }

            off += snprintf(buffer, buff_size,
                            "mpls(oif=%s nh=%u.%u.%u.%u labels=",
                            dp_ctx->intf_table[fwd_obj->u.mpls_tunnel.oif_ifindex] ?
                            dp_ctx->intf_table[fwd_obj->u.mpls_tunnel.oif_ifindex]->if_name : "-",
                            (fwd_obj->u.mpls_tunnel.nh_ip >> 24) & 0xFF,
                            (fwd_obj->u.mpls_tunnel.nh_ip >> 16) & 0xFF,
                            (fwd_obj->u.mpls_tunnel.nh_ip >> 8) & 0xFF,
                            fwd_obj->u.mpls_tunnel.nh_ip & 0xFF);

            for (int i = 0; i <= st->curr_index; i++) {
                off += snprintf(buffer + off, buff_size - off, "%s%u",
                                i ? "," : "",
                                mpls_label_get_value(st->labels[i].label_val));
                if (off >= buff_size)
                    break;
            }
            if (off < buff_size)
                off += snprintf(buffer + off, buff_size - off, ")");
            len = off;
            break;
        }
        case L2_FWD_SRv6_TUNNEL:
        {
            uint8_t seg_cnt = fwd_obj->u.srv6.seg_lst_cnt;
            int off = 0;
            const char *oif_name = "-";

            if (fwd_obj->u.srv6.oif_ifindex < DP_MAX_INTF &&
                dp_ctx->intf_table[fwd_obj->u.srv6.oif_ifindex])
                oif_name = dp_ctx->intf_table[fwd_obj->u.srv6.oif_ifindex]->if_name;

            off += snprintf(buffer, buff_size, "srv6(");

            if (fwd_obj->u.srv6.oif_ifindex) {
                off += snprintf(buffer + off, buff_size - off,
                                "oif=%s", oif_name);
            }

            if (fwd_obj->u.srv6.nh_ip) {
                off += snprintf(buffer + off, buff_size - off,
                                "%snh=%u.%u.%u.%u",
                                fwd_obj->u.srv6.oif_ifindex ? " " : "",
                                (fwd_obj->u.srv6.nh_ip >> 24) & 0xFF,
                                (fwd_obj->u.srv6.nh_ip >> 16) & 0xFF,
                                (fwd_obj->u.srv6.nh_ip >> 8) & 0xFF,
                                fwd_obj->u.srv6.nh_ip & 0xFF);
            }

            if (fwd_obj->u.srv6.seg_lst && seg_cnt) {
                off += snprintf(buffer + off, buff_size - off,
                                "%ssegs=",
                                (fwd_obj->u.srv6.oif_ifindex ||
                                 fwd_obj->u.srv6.nh_ip) ? " " : "");
                for (uint8_t i = 0; i < seg_cnt; i++) {
                    char sid[INET6_ADDRSTRLEN];

                    if (!inet_ntop(AF_INET6, (*fwd_obj->u.srv6.seg_lst)[i],
                                   sid, sizeof(sid)))
                        snprintf(sid, sizeof(sid), "?");

                    off += snprintf(buffer + off, buff_size - off, "%s%s",
                                    i ? "," : "", sid);
                    if (off >= buff_size)
                        break;
                }
            }

            if (off < buff_size)
                off += snprintf(buffer + off, buff_size - off, ")");
            len = off;
            break;
        }

        default:
            len = snprintf(buffer, buff_size, "fwd-%u",
                           (unsigned)fwd_obj->fwd_type);
            break;
    }

    return len;
}

static void
mac_table_entry_print_oifs(dp_ctx_t *dp_ctx, mac_table_entry_t *entry,
                           const char *vlan_str, const char *idle_str)
{
    char dest[192];
    byte uptime_str[HRS_MIN_SEC_FMT_TIME_LEN];
    bool first = true;

    const mac_oif_list_t *list = entry->oif_list;

    for (uint16_t i = 0; list && i < list->count; i++) {
        mac_fwd_object_t *fwd_obj = list->oifs[i];

        if (mac_table_fmt_one_oif(dp_ctx, fwd_obj, dest, sizeof(dest)) <= 0)
            continue;

        if (fwd_obj->install_time)
            RTM_UP_TIME(fwd_obj->install_time, uptime_str, sizeof(uptime_str));
        else
            snprintf((char *)uptime_str, sizeof(uptime_str), "-");

        if (first) {
            cprintf("%-4s  %02x:%02x:%02x:%02x:%02x:%02x  %-7s  %-14s  %8llu  %-8s  %s\n",
                    vlan_str,
                    entry->mac.mac[0], entry->mac.mac[1],
                    entry->mac.mac[2], entry->mac.mac[3],
                    entry->mac.mac[4], entry->mac.mac[5],
                    idle_str,
                    mac_entry_flag(fwd_obj->flags),
                    (unsigned long long)fwd_obj->hit_count,
                    (char *)uptime_str,
                    dest);
            first = false;
        } else {
            cprintf("%-4s  %-17s  %-7s  %-14s  %8llu  %-8s  %s\n",
                    "",
                    "",
                    "",
                    mac_entry_flag(fwd_obj->flags),
                    (unsigned long long)fwd_obj->hit_count,
                    (char *)uptime_str,
                    dest);
        }
    }

    if (first) {
        cprintf("%-4s  %02x:%02x:%02x:%02x:%02x:%02x  %-7s  %-14s  %8s  %-8s  %s\n",
                vlan_str,
                entry->mac.mac[0], entry->mac.mac[1],
                entry->mac.mac[2], entry->mac.mac[3],
                entry->mac.mac[4], entry->mac.mac[5],
                idle_str,
                "-",
                "-",
                "-",
                "(no nexthop)");
    }
}

void
show_mac_table(dp_ctx_t *dp_ctx, mac_table_t *mac_table, uint16_t vlan_id)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!mac_table || !mac_table->hash) return;

    int count = 0;
    uint32_t next = 0;
    const void *key;
    void *data;

    time_t now = time(NULL);
    printw("\n\r");
    cprintf("%-4s  %-17s  %-7s  %-14s  %8s  %-8s  %s\n",
            "VLAN", "MAC Address", "Idle", "Type", "Hits", "Uptime", "Destination");
    cprintf("%-4s  %-17s  %-7s  %-14s  %8s  %-8s  %s\n",
            "----", "-----------------", "-------", "--------------",
            "--------", "--------", "--------------------------------");

    while (rte_hash_iterate(mac_table->hash, &key, &data, &next) >= 0) {

        mac_table_entry_t *entry = (mac_table_entry_t *)data;
        char vlan_str[8];
        char idle_str[16];
        time_t lu;

        if (vlan_id && vlan_id != entry->vlan_id)
            continue;

        count++;
        lu = __atomic_load_n(&entry->last_used, __ATOMIC_RELAXED);
        if (lu == 0)
            snprintf(idle_str, sizeof(idle_str), "never");
        else
            snprintf(idle_str, sizeof(idle_str), "%lds", (long)(now - lu));

        if (entry->vlan_id == DEFAULT_VLAN_ID)
            snprintf(vlan_str, sizeof(vlan_str), "--");
        else
            snprintf(vlan_str, sizeof(vlan_str), "%u", entry->vlan_id);

        mac_table_entry_print_oifs(dp_ctx, entry, vlan_str, idle_str);
    }

    if (!count)
        cprintf("(empty)\n");
    else
        cprintf("\nTotal MAC entries: %d\n", count);
}

/* -------------------------------------------------------------------------
 * OIF list — interned mac_fwd_object_t pointers per MAC entry
 * ---------------------------------------------------------------------- */

/* Replace the nexthops of the entry, readers see either the old list or the new one.
 * The entry takes over new_list, NULL or empty if there are no nexthops anymore. */
static void
mac_table_entry_publish_oifs(dp_ctx_t *dp_ctx,
                             mac_table_entry_t *mac_entry,
                             mac_oif_list_t *new_list)
{
    mac_oif_list_t *old_list = mac_entry->oif_list;

    __atomic_store_n(&mac_entry->oif_list, new_list, __ATOMIC_RELEASE);
    mac_table_entry_refresh_flags(mac_entry);
    mac_table_entry_refresh_lcl_ifindex(mac_entry);

    if (!old_list)
        return;

    /* Objects which are not used anymore are freed after the same delay as the list */
    mac_oif_list_dereference_all(dp_ctx, old_list);
    dp_defer_free(dp_ctx, mac_oif_list_gc_free_cbk, (void *)old_list);
}

/* Is this nexthop superseded by the one being attached ? */
static bool
mac_table_oif_is_replaced(const mac_fwd_object_t *oif,
                          const mac_fwd_object_t *fwd_tmpl,
                          bool replace_dp_learned)
{
    if (replace_dp_learned && (oif->flags & MAC_DATA_PLANE))
        return true;

    /* MAC move : the MAC has been learned on another local port */
    return fwd_tmpl->fwd_type == L2_FWD_PORT &&
           (fwd_tmpl->flags & MAC_DATA_PLANE) &&
           oif->fwd_type == L2_FWD_PORT &&
           oif->u.dp_intf != fwd_tmpl->u.dp_intf &&
           !(oif->flags & MAC_STATIC);
}

/* Returns true if the nexthop was not present yet */
bool
mac_table_entry_attach_fwd(dp_ctx_t *dp_ctx,
                           mac_table_entry_t *mac_entry,
                           mac_fwd_object_t *fwd_tmpl,
                           bool replace_dp_learned)
{
    mac_fwd_object_t *fwd_obj;
    mac_oif_list_t *old_list;
    mac_oif_list_t *new_list;
    uint16_t old_count;
    uint16_t n_replaced = 0;
    bool found = false;
    uint16_t i;

    if (!mac_entry || !fwd_tmpl || fwd_tmpl->fwd_type >= L2_FWD_MAX)
        return false;

    fwd_obj = dp_l2fwd_object_acquire(dp_ctx, fwd_tmpl);
    if (!fwd_obj)
        return false;

    old_list = mac_entry->oif_list;
    old_count = old_list ? old_list->count : 0;
    new_list = mac_oif_list_alloc(old_count + 1);

    for (i = 0; i < old_count; i++) {
        mac_fwd_object_t *oif = old_list->oifs[i];

        if (mac_table_oif_is_replaced(oif, fwd_tmpl, replace_dp_learned)) {

            if (oif->fwd_type == L2_FWD_PORT) {
                tracer(dp_ctx->dptr, DL2SW,
                       "MAC Table Entry [%u %02x:%02x:%02x:%02x:%02x:%02x]: "
                       "detach local port if%u\n",
                       mac_entry->vlan_id,
                       mac_entry->mac.mac[0], mac_entry->mac.mac[1],
                       mac_entry->mac.mac[2], mac_entry->mac.mac[3],
                       mac_entry->mac.mac[4], mac_entry->mac.mac[5],
                       oif->u.dp_intf);
            }
            n_replaced++;
            continue;
        }

        /* Objects are interned. ECMP uses distinct objects, the same one must
         * not be there twice. */
        if (oif == fwd_obj)
            found = true;
        mac_oif_list_append(new_list, oif);
    }

    if (!found)
        mac_oif_list_append(new_list, fwd_obj);

    if (fwd_tmpl->flags)
        fwd_obj->flags = fwd_tmpl->flags;

    if (found && !n_replaced) {
        /* Same nexthops as before */
        mac_oif_list_dereference_all(dp_ctx, new_list);
        XFREE(new_list);
        mac_table_entry_refresh_flags(mac_entry);
        mac_table_entry_refresh_lcl_ifindex(mac_entry);
    }
    else {
        mac_table_entry_publish_oifs(dp_ctx, mac_entry, new_list);
    }

    /* The list has its own reference */
    mac_fwd_object_dereference(dp_ctx, fwd_obj);

    /* Flows to this MAC may have been using a nexthop which is gone */
    if (n_replaced)
        dp_flow_mgr_revalidate_l2_flows(dp_ctx, mac_entry->mac.mac);

    return !found;
}

bool
mac_table_entry_detach_fwd(dp_ctx_t *dp_ctx,
                           mac_table_entry_t *mac_entry,
                           mac_fwd_object_t *fwd_obj)
{
    mac_oif_list_t *old_list;
    mac_oif_list_t *new_list = NULL;
    uint16_t i;

    if (!mac_entry || !fwd_obj || !mac_entry->oif_list)
        return false;

    old_list = mac_entry->oif_list;

    for (i = 0; i < old_list->count; i++) {
        if (old_list->oifs[i] == fwd_obj)
            break;
    }

    if (i == old_list->count)
        return false;

    if (old_list->count > 1) {
        new_list = mac_oif_list_alloc(old_list->count - 1);
        for (i = 0; i < old_list->count; i++) {
            if (old_list->oifs[i] != fwd_obj)
                mac_oif_list_append(new_list, old_list->oifs[i]);
        }
    }

    mac_table_entry_publish_oifs(dp_ctx, mac_entry, new_list);
    /* Flows to this MAC may have been using fwd_obj */
    dp_flow_mgr_revalidate_l2_flows(dp_ctx, mac_entry->mac.mac);
    return true;
}

mac_fwd_object_t *
mac_table_entry_find_fwd(mac_table_entry_t *mac_entry,
                         mac_fwd_object_t *fwd_obj)
{
    const mac_oif_list_t *list;
    uint16_t i;

    if (!mac_entry || !fwd_obj) return NULL;

    list = mac_entry->oif_list;
    for (i = 0; list && i < list->count; i++) {
        if (mac_fwd_object_equal(list->oifs[i], fwd_obj))
            return list->oifs[i];
    }

    return NULL;
}

bool
mac_table_entry_has_oifs(mac_table_entry_t *mac_entry)
{
    return mac_entry && mac_entry->oif_list && mac_entry->oif_list->count > 0;
}

void
mac_table_entry_clear_oifs(dp_ctx_t *dp_ctx, mac_table_entry_t *mac_entry)
{
    if (!mac_entry || !mac_entry->oif_list) return;

    mac_oif_list_dereference_all(dp_ctx, mac_entry->oif_list);
    XFREE(mac_entry->oif_list);
    mac_entry->oif_list = NULL;
}
