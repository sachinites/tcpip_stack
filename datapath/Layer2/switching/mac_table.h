#ifndef __MAC_TABLE_H__
#define __MAC_TABLE_H__

#include <stdint.h>
#include <assert.h>
#include <time.h>
#include "../../dp_const.h"
#include "../../dp_hash_gc.h"
#include "../../../libs/libtimer/WheelTimer.h"
#include "../../../libs/common/cmn_struct.h"
#include "../../../utils.h"
#include "../../enums/l2_enums.h"
#include "../MacNexthop/L2FwdObject.h"

/*
 * MAC table design — rte_hash + single-writer dp_ev_dis model
 * ============================================================
 *  - mac_table_t wraps a DPDK rte_hash keyed by mac_table_key_t (8 bytes).
 *  - rte_hash is created with RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF so that
 *    DPDK packet-poll threads can call mac_table_lookup() lock-free while
 *    dp_ev_dis is the only writer (add / delete / timer expiry).
 *  - After deletion from the hash, entry memory is freed via a short GC
 *    timer callback on dp_ev_dis (DP_TABLE_GC_DELAY_MS) so that any
 *    reader that fetched the pointer just before deletion can finish safely.
 *  - All functions that mutate the table assert that they run on dp_ev_dis.
 *  - Each MAC entry points to a list of interned mac_fwd_object_t pointers.
 *    A list is never modified once published: dp_ev_dis builds a new list for
 *    each change, publishes it with one release store, and frees the old one
 *    after DP_TABLE_GC_DELAY_MS.  Readers must load the list once per packet,
 *    with mac_table_entry_get_oifs(), and use only that copy of the pointer.
 *  - mac_table_entry_t.flags holds MAC_ORIGIN_FLAGS aggregated from oifs
 *    (set while any oif of that class is present; cleared when the last
 *    such oif is detached).  MAC_STATIC on the entry still gates aging/GC.
 *  - Unicast entries with multiple MacFwdObjects use per-entry nh_index for
 *    ECMP round-robin (hash key remains MAC only).  Broadcast MAC entries
 *    flood on all MacFwdObjects.
 */

/* Forward declarations */
typedef struct dp_intf_ dp_intf_t;
typedef struct dp_ctx_ dp_ctx_t;
typedef struct rte_mbuf pkt_mbuf_t;

/* rte_hash is forward-declared; callers need only mac_table.h, not rte_hash.h */
struct rte_hash;

#pragma pack(push, 8)

/* Composite key for the MAC rte_hash: (vlan_id, mac[6]) — exactly 8 bytes. */
typedef struct mac_table_key_ {
    uint16_t vlan_id;
    uint8_t  mac[6];
} mac_table_key_t;

/* Nexthops of a MAC entry. Immutable once published, there are no NULL slots */
typedef struct mac_oif_list_ {
    uint16_t count;
    mac_fwd_object_t *oifs[];           /* interned forwarding objects */
} mac_oif_list_t;

typedef struct mac_table_entry_ {
    mac_oif_list_t *oif_list;   /* NULL if none. Read with mac_table_entry_get_oifs() */
    uint16_t flags;     /* MAC_ORIGIN_FLAGS: OR of present oif origin classes */
    uint16_t vlan_id;
    mac_addr_t mac;
    uint8_t nh_index;   /* round-robin ECMP index — not part of hash key */
    uint8_t _pad[1];
    /* last_used: wall-clock seconds written by forwarding threads via
     * mac_table_entry_touch().  Read by the GC scan on dp_ev_dis.
     * Dynamic entries are stamped at creation and refreshed on both source
     * (learning) and destination (forwarding) activity, so aging starts from
     * the moment the MAC was learned.  Static entries keep 0 (GC-exempt,
     * displayed as "never"). */
    time_t last_used;
    /* Cached L2_FWD_PORT ifindex (local AC / access port). 0 if none.
     * Used to skip redundant MAC learn when ingress == local attachment. */
    uint32_t lcl_ifindex;
    /* Host IPv4 learned with this MAC (ARP/local learn). 0 if unknown.
     * Used when notifying CP (incl. trap-Q replay of local MACs). */
    uint32_t ip_addr;
} mac_table_entry_t;

typedef struct mac_table_ {
    struct rte_hash *hash;    /* keyed by mac_table_key_t; single-writer dp_ev_dis */
    uint32_t entry_count;
    dp_hash_gc_t gc;          /* slots of deleted keys, until they can be reused */
} mac_table_t;

#pragma pack(pop)

/* -------------------------------------------------------------------------
 * Lifecycle
 * ---------------------------------------------------------------------- */
void init_mac_table(mac_table_t **mac_table, const char *ctx_name,
                    const char *suffix);
void destroy_mac_table(dp_ctx_t *dp_ctx, mac_table_t *mac_table);

/* Deferred destroy of an entire MAC table (hash + all entries). */
void mac_table_schedule_gc(dp_ctx_t *dp_ctx, mac_table_t *mac_table);

/* Notify CP of a BD MAC learn/unlearn via the BD lmac_queue (if enabled).
 * Returns false if CP should have been notified, but the queue is full. */
bool
dp_bd_mac_notify_cp(dp_ctx_t *dp_ctx,
                    uint32_t bd_ifindex,
                    const uint8_t *mac_addr,
                    bool add,
                    uint32_t ip_addr);

/* Build a fresh MAC table containing only static entries from old_table.
 * Dynamic entries are not copied; CP is notified of each discard via
 * dp_bd_mac_notify_cp(). Must run on dp_ev_dis. */
mac_table_t *
mac_table_clear_retain_static(dp_ctx_t *dp_ctx,
                              mac_table_t *old_table,
                              uint32_t bd_ifindex,
                              const char *ctx_name,
                              const char *suffix);

/* -------------------------------------------------------------------------
 * Read path — lock-free, callable from any thread (DPDK workers included)
 * ---------------------------------------------------------------------- */
mac_table_entry_t *mac_table_lookup(mac_table_t *mac_table,
                                    uint16_t vlan, uint8_t *mac);

static inline bool
mac_table_entry_is_broadcast(const mac_table_entry_t *entry)
{
    if (!entry)
        return false;
    return IS_MAC_BROADCAST_ADDR(entry->mac.mac);
}

/* The nexthops of the entry, NULL if none. The entry may get another list at any
 * time, so call it once and use the returned list for the whole operation. */
static inline const mac_oif_list_t *
mac_table_entry_get_oifs(const mac_table_entry_t *entry)
{
    return __atomic_load_n(&entry->oif_list, __ATOMIC_ACQUIRE);
}

/* ECMP: select one MacFwdObject for unicast entries (round-robin nh_index).
 * Returns NULL for broadcast MAC entries or when no valid nexthop exists. */
mac_fwd_object_t *
mac_table_get_forwarding_nh(mac_table_entry_t *entry);

/* Called by the forwarding data path on each frame forwarded through this
 * entry.  Replaces the expensive per-frame cancel+reinit timer pair with a
 * relaxed atomic store.  On x86-64 __ATOMIC_RELAXED compiles to a plain
 * MOV — no fence, no lock. */
static inline void
mac_table_entry_touch(mac_table_entry_t *entry) {
    __atomic_store_n(&entry->last_used, time(NULL), __ATOMIC_RELAXED);
}

/* True when entry already has this MAC on the given local ingress port. */
static inline bool
mac_table_entry_skip_mac_learning(const mac_table_entry_t *entry,
                                  uint32_t ingress_ifindex)
{
    uint32_t lcl_ifindex;

    if (!entry)
        return false;

    /* Read once, dp_ev_dis may change it at any time */
    lcl_ifindex = __atomic_load_n(&entry->lcl_ifindex, __ATOMIC_RELAXED);
    return lcl_ifindex != 0 && lcl_ifindex == ingress_ifindex;
}

/* -------------------------------------------------------------------------
 * Write path — must be called from dp_ev_dis thread ONLY
 * ---------------------------------------------------------------------- */

/* Add a nexthop to the entry of this MAC, which is created if needed.
 * The nexthops being replaced are removed in the same update, so that packet
 * threads never find the MAC without a nexthop :
 *  - DP-learned port : the non-static nexthops on other local ports (MAC move)
 *  - replace_dp_learned : all the DP-learned nexthops */
void mac_table_entry_add(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                         uint8_t *mac_addr, uint16_t vlan_id,
                         uint16_t flags,
                         mac_fwd_object_t *fwd_tmpl,
                         uint32_t ip_addr,
                         bool replace_dp_learned);

void mac_table_entry_delete(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                            uint8_t *mac_addr, uint16_t vlan_id,
                            mac_fwd_object_t *fwd_tmpl);

void mac_table_entry_delete2(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                             uint16_t vlan_id, uint8_t *mac_addr);

/* GC delete — called from the periodic table GC scan on dp_ev_dis. */
void mac_table_gc_delete_entry(dp_ctx_t *dp_ctx, mac_table_t *mac_table,
                               mac_table_entry_t *entry);

/* Delete every non-static (dynamic) entry.  Flood / other static entries
 * are left in place.  Must run on dp_ev_dis. */
void mac_table_delete_all_dynamic(dp_ctx_t *dp_ctx, mac_table_t *mac_table);

/* -------------------------------------------------------------------------
 * Show — on dp_ev_dis only
 * ---------------------------------------------------------------------- */
void show_mac_table(dp_ctx_t *dp_ctx, mac_table_t *mac_table, uint16_t vlan_id);

/* -------------------------------------------------------------------------
 * L2 switch entry point
 * ---------------------------------------------------------------------- */
void l2_switch_recv_frame(dp_ctx_t *dp_ctx,
                          uint16_t vlan_id,
                          dp_intf_t *interface,
                          struct rte_mbuf *mbuf);

/* -------------------------------------------------------------------------
 * OIF list helpers (called only from dp_ev_dis write path)
 * ---------------------------------------------------------------------- */
bool mac_table_entry_attach_fwd(dp_ctx_t *dp_ctx, mac_table_entry_t *mac_entry,
                                mac_fwd_object_t *fwd_tmpl,
                                bool replace_dp_learned);
bool mac_table_entry_detach_fwd(dp_ctx_t *dp_ctx, mac_table_entry_t *mac_entry,
                                mac_fwd_object_t *fwd_obj);
mac_fwd_object_t *mac_table_entry_find_fwd(mac_table_entry_t *mac_entry,
                                           mac_fwd_object_t *fwd_obj);
bool mac_table_entry_has_oifs(mac_table_entry_t *mac_entry);
/* Only for an entry which no reader can be using, the list is freed at once */
void mac_table_entry_clear_oifs(dp_ctx_t *dp_ctx, mac_table_entry_t *mac_entry);

#endif /* __MAC_TABLE_H__ */
