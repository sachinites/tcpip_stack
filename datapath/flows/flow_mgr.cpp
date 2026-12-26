/*
 * flow_mgr.cpp — Per-interface flow tables (dp_intf_t->l2_flow_db / l3_flow_db) plus
 * node-wide AVL indexes over all flows.
 *
 * L2 and L3 flows differ only in their key, data and nexthop index; the rest of the
 * code is common and works on dp_flow_entry_t.
 *
 * Threading: all mutations run on dp_ev_dis (single writer).  Packet threads may
 * look up the flow tables lock-free; the stored data is a l2_flow_t * / l3_flow_t *.
 *
 * Deletion: a flow is unlinked from the hash and AVL trees at once, and queued on
 * gc_thread.  The periodic GC job frees it (and recycles its hash key slot) once
 * readers have had DP_TABLE_GC_DELAY_MS to let go of it.
 *
 * Staleness: a flow is a cache of the decision made by the MAC table / FIB and by the
 * interface config, so it is deleted as soon as those would decide otherwise :
 *   nexthop is freed            dp_flow_mgr_delete_l2/l3_flows_by_nh()
 *   MAC moved, route changed    dp_flow_mgr_revalidate_l2/l3_flows()
 *   interface config changed    dp_flow_mgr_delete_intf_flows()
 * Idle flows are deleted by the GC job.
 */

#include <assert.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_jhash.h>

#include "../../libs/EventDispatcher/event_dispatcher.h"
#include "../../libs/LinuxMemoryManager/uapi_mm.h"
#include "../../libs/Tracer/tracer.h"
#include "../../libs/Tree/libtree.h"
#include "../../libs/gluethread/glthread.h"
#include "../../libs/libtimer/WheelTimer.h"
#include "../../tcp_ip_trace.h"
#include "../Interface/dp_intf.h"
#include "../Interface/intf_cons.h"
#include "../dp_const.h"
#include "../dp_ctx.h"
#include "../dp_uapi.h"
#include "flow_mgr.h"

extern int cprintf(const char *format, ...);

#define DP_FLOW_HASH_ENTRIES        8192
/* Insertions can fail when the hash is almost full, so stop a little earlier */
#define DP_FLOW_HASH_FULL           (DP_FLOW_HASH_ENTRIES - DP_FLOW_HASH_ENTRIES / 16)
#define DP_FLOW_GC_INTERVAL_MS      (60 * 1000)
/* Checked by the GC job only, so a flow lives up to DP_FLOW_GC_INTERVAL_MS longer */
#define DP_FLOW_IDLE_TIMEOUT_MS     (5 * 60 * 1000)

/* Stop at the last real field, so that the struct's tail padding (which callers
 * need not zero) is neither hashed nor compared. */
#define DP_L2_FLOW_KEY_LEN \
    (offsetof(l2_flow_key_t, vlan_id) + sizeof(((l2_flow_key_t *)0)->vlan_id))
#define DP_L3_FLOW_KEY_LEN \
    (offsetof(l3_flow_key_t, ip_protocol) + sizeof(((l3_flow_key_t *)0)->ip_protocol))

static_assert(sizeof(l2_flow_key_t) % 4 == 0 && sizeof(l3_flow_key_t) % 4 == 0,
              "rte_jhash() reads flow keys in 32 bit words");

struct dp_flow_entry_;

/* Link of a flow in one of the AVL trees */
typedef struct dp_flow_index_ {

    avltree_node_t glue;
    uint64_t value;     /* The tree is ordered by it */
    struct dp_flow_entry_ *entry;

} dp_flow_index_t;

typedef struct dp_flow_entry_ {

    dp_flow_type_t type;
    uint32_t flow_id;

    /* Interface owning the flow, NULL once its flow table is destroyed */
    dp_intf_t *intf;

    dp_flow_index_t by_ifindex;     /* ifindex of the interface */
    dp_flow_index_t by_nh;          /* mac_nh.idx or nh.cnhidx */
    dp_flow_index_t by_dst;         /* dst_mac or dst_ip */

    /* When the GC job last found the flow used */
    uint64_t last_used_ms;

    /* Valid once the flow is queued for GC */
    int32_t hash_pos;
    uint64_t deleted_at_ms;
    glthread_t gc_glue;

    /* Private copy of the L3 nexthop info, l3.fdata.nh.fwd_info points here.
     * The FIB frees its own copy as soon as the nexthop is deleted. */
    fib_nh_fwd_info_t nh_fwd_info;

    /* What the packet threads see */
    union {
        l2_flow_t l2;
        l3_flow_t l3;
    };

} dp_flow_entry_t;
GLTHREAD_TO_STRUCT2(gc_glue_to_dp_flow_entry, dp_flow_entry_t, gc_glue);

static uint32_t dp_flow_hash_seq;
static uint32_t dp_flow_id_seq;

static uint64_t
dp_flow_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static const char *
dp_flow_type_str(dp_flow_type_t type)
{
    return type == DP_FLOW_TYPE_L2 ? "L2" : "L3";
}

static struct rte_hash **
dp_flow_db(dp_intf_t *intf, dp_flow_type_t type)
{
    return type == DP_FLOW_TYPE_L2 ? &intf->l2_flow_db : &intf->l3_flow_db;
}

static const void *
dp_flow_entry_key(const dp_flow_entry_t *entry)
{
    return entry->type == DP_FLOW_TYPE_L2 ? (const void *)&entry->l2.flow_key
                                          : (const void *)&entry->l3.flow_key;
}

/* Hash data : l2_flow_t * or l3_flow_t * */
static void *
dp_flow_entry_to_data(dp_flow_entry_t *entry)
{
    return entry->type == DP_FLOW_TYPE_L2 ? (void *)&entry->l2 : (void *)&entry->l3;
}

static dp_flow_entry_t *
dp_flow_data_to_entry(dp_flow_type_t type, void *data)
{
    size_t offset = type == DP_FLOW_TYPE_L2 ? offsetof(dp_flow_entry_t, l2)
                                            : offsetof(dp_flow_entry_t, l3);

    return (dp_flow_entry_t *)((char *)data - offset);
}

static uint64_t
dp_flow_mac_to_u64(const uint8_t *mac)
{
    uint64_t value = 0;

    for (int i = 0; i < 6; i++)
        value = (value << 8) | mac[i];
    return value;
}

/* Many flows share the same value.  flow_id is unique, so it breaks the ties. */
static int
flow_index_avl_cmp(const avltree_node_t *node1, const avltree_node_t *node2)
{
    const dp_flow_index_t *i1 = avltree_container_of(node1, dp_flow_index_t, glue);
    const dp_flow_index_t *i2 = avltree_container_of(node2, dp_flow_index_t, glue);

    if (i1->value != i2->value)
        return i1->value < i2->value ? -1 : 1;
    if (i1->entry->flow_id != i2->entry->flow_id)
        return i1->entry->flow_id < i2->entry->flow_id ? -1 : 1;
    return 0;
}

static dp_flow_index_t *
flow_index_from_node(avltree_node_t *node)
{
    return node ? avltree_container_of(node, dp_flow_index_t, glue) : NULL;
}

/* First index in tree order whose value is >= value */
static dp_flow_index_t *
flow_index_lower_bound(const avltree_t *tree, uint64_t value)
{
    avltree_node_t *node = tree->root;
    avltree_node_t *best = NULL;

    while (node) {
        if (flow_index_from_node(node)->value >= value) {
            best = node;
            node = node->left;
        } else {
            node = node->right;
        }
    }
    return flow_index_from_node(best);
}

/* Walk the flows of the tree having first <= value <= last, the current one can be deleted */
#define FLOW_INDEX_FOR_EACH_IN_RANGE(tree, first, last, index, next)                    \
    for (index = flow_index_lower_bound(tree, first);                                   \
         index && index->value <= (last) &&                                             \
            (next = flow_index_from_node(avltree_next(&index->glue)), true);            \
         index = next)

static void
flow_index_add(avltree_t *tree, dp_flow_index_t *index, dp_flow_entry_t *entry,
               uint64_t value)
{
    index->entry = entry;
    index->value = value;
    avltree_insert(&index->glue, tree);
}

bool
dp_flow_db_is_full(const struct rte_hash *flow_db)
{
    /* Counts the deleted flows too, until the GC recycles their slots */
    return rte_hash_count(flow_db) >= DP_FLOW_HASH_FULL;
}

/* A flow table of an interface is created along with its first flow */
static bool
dp_flow_db_ensure(dp_ctx_t *dp_ctx, dp_intf_t *intf, dp_flow_type_t type)
{
    char hash_name[RTE_HASH_NAMESIZE];
    struct rte_hash_parameters params = {};
    struct rte_hash **flow_db = dp_flow_db(intf, type);
    struct rte_hash *hash;

    if (*flow_db)
        return true;

    /* rte_hash names are process-global, hence the sequence number */
    snprintf(hash_name, sizeof(hash_name), "flow_%u_%.8s_%u",
             __atomic_fetch_add(&dp_flow_hash_seq, 1, __ATOMIC_RELAXED),
             dp_ctx->ctx_name, intf->port_id);

    params.name               = hash_name;
    params.entries            = DP_FLOW_HASH_ENTRIES;
    params.key_len            = type == DP_FLOW_TYPE_L2 ? DP_L2_FLOW_KEY_LEN
                                                        : DP_L3_FLOW_KEY_LEN;
    params.hash_func          = rte_jhash;
    params.hash_func_init_val = 0;
    params.socket_id          = 0;
    /* Lock-free readers + single writer.  Implies NO_FREE_ON_DEL : key slots
     * are recycled by the GC with rte_hash_free_key_with_position(). */
    params.extra_flag         = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF;

    hash = rte_hash_create(&params);
    if (!hash) {
        cprintf("Error: flow rte_hash_create(%s) failed: %s\n",
                hash_name, rte_strerror(rte_errno));
        return false;
    }

    __atomic_store_n(flow_db, hash, __ATOMIC_RELEASE);
    return true;
}

static dp_flow_entry_t *
dp_flow_entry_alloc(dp_flow_type_t type, dp_intf_t *intf)
{
    dp_flow_entry_t *entry = (dp_flow_entry_t *)XCALLOC2(0, 1, dp_flow_entry_t);

    if (!entry)
        return NULL;

    entry->type = type;
    entry->flow_id = __atomic_add_fetch(&dp_flow_id_seq, 1, __ATOMIC_RELAXED);
    entry->intf = intf;
    entry->hash_pos = -1;
    entry->last_used_ms = dp_flow_now_ms();
    avltree_node_init(&entry->by_ifindex.glue);
    avltree_node_init(&entry->by_nh.glue);
    avltree_node_init(&entry->by_dst.glue);
    init_glthread(&entry->gc_glue);
    return entry;
}

static void
dp_flow_entry_free(dp_flow_entry_t *entry)
{
    if (entry->type == DP_FLOW_TYPE_L2) {
        mac_fwd_object_t *mac_nh = &entry->l2.fdata.mac_nh;

        /* Payloads allocated by mac_fwd_object_clone() */
        if (mac_nh->fwd_type == L2_FWD_MPLS_TUNNEL)
            XFREE(mac_nh->u.mpls_tunnel.lbl_stk);
        else if (mac_nh->fwd_type == L2_FWD_SRv6_TUNNEL)
            XFREE(mac_nh->u.srv6.seg_lst);
    }
    XFREE(entry);
}

static dp_flow_entry_t *
dp_flow_entry_lookup(dp_intf_t *intf, dp_flow_type_t type, const void *flow_key)
{
    struct rte_hash *flow_db = *dp_flow_db(intf, type);
    void *data = NULL;

    if (!flow_db || rte_hash_lookup_data(flow_db, flow_key, &data) < 0)
        return NULL;
    return dp_flow_data_to_entry(type, data);
}

/* Unlink the flow from everywhere, and leave it to the GC */
static void
dp_flow_entry_delete(dp_ctx_t *dp_ctx, dp_flow_entry_t *entry, const char *reason)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    const void *flow_key = dp_flow_entry_key(entry);
    char key_str[DP_FLOW_KEY_STR_LEN];

    avltree_strict_remove(&entry->by_ifindex.glue,
                          &flow_mgr->gflow_db_keyed_by_ifindex[entry->type]);
    avltree_strict_remove(&entry->by_nh.glue,
                          &flow_mgr->gflow_db_keyed_by_nh[entry->type]);
    avltree_strict_remove(&entry->by_dst.glue,
                          &flow_mgr->gflow_db_keyed_by_dst[entry->type]);

    entry->hash_pos = rte_hash_del_key(*dp_flow_db(entry->intf, entry->type), flow_key);
    assert(entry->hash_pos >= 0);

    entry->deleted_at_ms = dp_flow_now_ms();
    /* Add at the head : glthread_add_last() walks the whole list */
    glthread_add_next(&flow_mgr->gc_thread.glue, &entry->gc_glue);

    tracer(dp_ctx->dptr, DFLOW, "Flow Mgr : %s flow %u %s on ifindex %u deleted, %s\n",
           dp_flow_type_str(entry->type), entry->flow_id,
           dp_flow_key_to_str(entry->type, flow_key, key_str, sizeof(key_str)),
           (uint32_t)entry->by_ifindex.value, reason);
}

/* Delete the flows which no packet used for DP_FLOW_IDLE_TIMEOUT_MS */
static void
dp_flow_mgr_age_flows(dp_ctx_t *dp_ctx, uint64_t now_ms)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    avltree_node_t *node;

    for (int type = 0; type < DP_FLOW_TYPE_MAX; type++) {

        ITERATE_AVL_TREE_BEGIN(&flow_mgr->gflow_db_keyed_by_ifindex[type], node) {

            dp_flow_entry_t *entry = flow_index_from_node(node)->entry;
            uint8_t *used = type == DP_FLOW_TYPE_L2 ? &entry->l2.used : &entry->l3.used;

            if (__atomic_exchange_n(used, 0, __ATOMIC_RELAXED))
                entry->last_used_ms = now_ms;
            else if (now_ms - entry->last_used_ms >= DP_FLOW_IDLE_TIMEOUT_MS)
                dp_flow_entry_delete(dp_ctx, entry, "idle");

        } ITERATE_AVL_TREE_END;
    }
}

static void
dp_flow_mgr_gc_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    dp_ctx_t *dp_ctx = (dp_ctx_t *)arg;
    flow_mgr_t *flow_mgr;
    glthread_t *curr;
    uint64_t now_ms = dp_flow_now_ms();
    uint32_t freed = 0;

    (void)ev_dis;
    (void)arg_size;

    if (!dp_ctx || !dp_ctx->flow_mgr)
        return;

    flow_mgr = dp_ctx->flow_mgr;

    ITERATE_GLTHREAD_BEGIN(&flow_mgr->gc_thread.glue, curr) {

        dp_flow_entry_t *entry = gc_glue_to_dp_flow_entry(curr);

        /* Deleted just now, a packet thread may still be using it */
        if (now_ms - entry->deleted_at_ms < DP_TABLE_GC_DELAY_MS)
            continue;

        remove_glthread(curr);
        if (entry->intf)
            rte_hash_free_key_with_position(*dp_flow_db(entry->intf, entry->type),
                                            entry->hash_pos);
        dp_flow_entry_free(entry);
        freed++;

    } ITERATE_GLTHREAD_END(&flow_mgr->gc_thread.glue, curr);

    if (freed) {
        tracer(dp_ctx->dptr, DFLOW_DET, "Flow Mgr : GC freed %u deleted flows\n", freed);
    }

    dp_flow_mgr_age_flows(dp_ctx, now_ms);
}

void
dp_flow_mgr_init(dp_ctx_t *dp_ctx)
{
    flow_mgr_t *flow_mgr;

    assert(dp_ctx);
    assert(!dp_ctx->flow_mgr);
    assert(dp_ctx->dp_wt);

    flow_mgr = (flow_mgr_t *)XCALLOC2(0, 1, flow_mgr_t);

    for (int type = 0; type < DP_FLOW_TYPE_MAX; type++) {
        avltree_init(&flow_mgr->gflow_db_keyed_by_ifindex[type], flow_index_avl_cmp);
        avltree_init(&flow_mgr->gflow_db_keyed_by_nh[type], flow_index_avl_cmp);
        avltree_init(&flow_mgr->gflow_db_keyed_by_dst[type], flow_index_avl_cmp);
    }
    init_glthread(&flow_mgr->gc_thread.glue);

    dp_ctx->flow_mgr = flow_mgr;

    flow_mgr->gc_wheel_job = timer_register_app_event(DP_TIMER(dp_ctx),
                                                      dp_flow_mgr_gc_cbk,
                                                      (void *)dp_ctx,
                                                      sizeof(*dp_ctx),
                                                      DP_FLOW_GC_INTERVAL_MS,
                                                      1);
}

/* Checks done before the flow is created. Returns the new flow, to be filled by the
 * caller and passed to dp_flow_insert(). NULL if the flow cannot be created */
static dp_flow_entry_t *
dp_flow_prepare(dp_ctx_t *dp_ctx, uint32_t ifindex, dp_flow_type_t type,
                const void *flow_key)
{
    dp_intf_t *intf;
    dp_flow_entry_t *entry;
    char key_str[DP_FLOW_KEY_STR_LEN];

    if (!dp_ctx || !dp_ctx->flow_mgr || ifindex >= DP_MAX_INTF)
        return NULL;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    intf = dp_ctx->intf_table[ifindex];
    if (!intf)
        return NULL;

    if (!dp_flow_db_ensure(dp_ctx, intf, type)) {
        tracer(dp_ctx->dptr, DFLOW | DERR,
               "Flow Mgr : %s flow table of ifindex %u could not be created\n",
               dp_flow_type_str(type), ifindex);
        return NULL;
    }

    if (dp_flow_entry_lookup(intf, type, flow_key)) {
        tracer(dp_ctx->dptr, DFLOW_DET,
               "Flow Mgr : %s flow %s on ifindex %u already exists\n",
               dp_flow_type_str(type),
               dp_flow_key_to_str(type, flow_key, key_str, sizeof(key_str)), ifindex);
        return NULL;
    }

    entry = dp_flow_entry_alloc(type, intf);
    if (!entry) {
        tracer(dp_ctx->dptr, DFLOW | DERR,
               "Flow Mgr : %s flow %s on ifindex %u not created, out of memory\n",
               dp_flow_type_str(type),
               dp_flow_key_to_str(type, flow_key, key_str, sizeof(key_str)), ifindex);
    }
    return entry;
}

/* Publish the flow. It is freed on failure */
static bool
dp_flow_insert(dp_ctx_t *dp_ctx, dp_flow_entry_t *entry, uint64_t nh_idx, uint64_t dst)
{
    uint32_t ifindex = entry->intf->port_id;
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    const void *flow_key = dp_flow_entry_key(entry);
    char key_str[DP_FLOW_KEY_STR_LEN];

    /* The flow is visible to the packet threads from here on */
    if (rte_hash_add_key_data(*dp_flow_db(entry->intf, entry->type), flow_key,
                              dp_flow_entry_to_data(entry)) < 0) {
        tracer(dp_ctx->dptr, DFLOW | DERR, "Flow Mgr : %s flow %s on ifindex %u"
               " not created, flow table insertion failed\n",
               dp_flow_type_str(entry->type),
               dp_flow_key_to_str(entry->type, flow_key, key_str, sizeof(key_str)),
               ifindex);
        dp_flow_entry_free(entry);
        return false;
    }

    flow_index_add(&flow_mgr->gflow_db_keyed_by_ifindex[entry->type],
                   &entry->by_ifindex, entry, ifindex);
    flow_index_add(&flow_mgr->gflow_db_keyed_by_nh[entry->type],
                   &entry->by_nh, entry, nh_idx);
    flow_index_add(&flow_mgr->gflow_db_keyed_by_dst[entry->type],
                   &entry->by_dst, entry, dst);

    tracer(dp_ctx->dptr, DFLOW, "Flow Mgr : %s flow %u %s on ifindex %u created, NH %u:%u\n",
           dp_flow_type_str(entry->type), entry->flow_id,
           dp_flow_key_to_str(entry->type, flow_key, key_str, sizeof(key_str)),
           ifindex, (uint32_t)(nh_idx >> 32), (uint32_t)nh_idx);
    return true;
}

bool
dp_flow_mgr_create_l2_flow(dp_ctx_t *dp_ctx,
                           uint32_t ifindex,
                           l2_flow_key_t flow_key,
                           l2_flow_data_t *fdata)
{
    dp_flow_entry_t *entry;

    if (!fdata)
        return false;

    entry = dp_flow_prepare(dp_ctx, ifindex, DP_FLOW_TYPE_L2, &flow_key);
    if (!entry)
        return false;

    entry->l2.flow_key = flow_key;
    entry->l2.flow_id = entry->flow_id;
    entry->l2.fdata.acl_reject_flags = fdata->acl_reject_flags;
    /* Deep copies the label stack / segment list */
    mac_fwd_object_clone(&fdata->mac_nh, &entry->l2.fdata.mac_nh);

    return dp_flow_insert(dp_ctx, entry, entry->l2.fdata.mac_nh.idx,
                          dp_flow_mac_to_u64(flow_key.dst_mac));
}

bool
dp_flow_mgr_create_l3_flow(dp_ctx_t *dp_ctx,
                           uint32_t ifindex,
                           l3_flow_key_t flow_key,
                           l3_flow_data_t *fdata)
{
    dp_flow_entry_t *entry;

    if (!fdata)
        return false;

    entry = dp_flow_prepare(dp_ctx, ifindex, DP_FLOW_TYPE_L3, &flow_key);
    if (!entry)
        return false;

    entry->l3.flow_key = flow_key;
    entry->l3.flow_id = entry->flow_id;
    entry->l3.fdata.acl_reject_flags = fdata->acl_reject_flags;
    entry->l3.fdata.nh.cnhidx = fdata->nh.cnhidx;
    if (fdata->nh.fwd_info) {
        entry->nh_fwd_info = *fdata->nh.fwd_info;
        entry->l3.fdata.nh.fwd_info = &entry->nh_fwd_info;
    }
    avltree_node_init(&entry->l3.fdata.nh.idx_glue);

    return dp_flow_insert(dp_ctx, entry, entry->l3.fdata.nh.cnhidx, flow_key.dst_ip);
}

static bool
dp_flow_mgr_delete_flow(dp_ctx_t *dp_ctx, uint32_t ifindex, dp_flow_type_t type,
                        const void *flow_key)
{
    dp_intf_t *intf;
    dp_flow_entry_t *entry;

    if (!dp_ctx || !dp_ctx->flow_mgr || ifindex >= DP_MAX_INTF)
        return false;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    intf = dp_ctx->intf_table[ifindex];
    if (!intf)
        return false;

    entry = dp_flow_entry_lookup(intf, type, flow_key);
    if (!entry)
        return false;

    dp_flow_entry_delete(dp_ctx, entry, "on request");
    return true;
}

bool
dp_flow_mgr_delete_l2_flow(dp_ctx_t *dp_ctx, uint32_t ifindex, l2_flow_key_t flow_key)
{
    return dp_flow_mgr_delete_flow(dp_ctx, ifindex, DP_FLOW_TYPE_L2, &flow_key);
}

bool
dp_flow_mgr_delete_l3_flow(dp_ctx_t *dp_ctx, uint32_t ifindex, l3_flow_key_t flow_key)
{
    return dp_flow_mgr_delete_flow(dp_ctx, ifindex, DP_FLOW_TYPE_L3, &flow_key);
}

static uint32_t
dp_flow_mgr_delete_flows_by_nh(dp_ctx_t *dp_ctx, dp_flow_type_t type, uint64_t nh_idx)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    dp_flow_index_t *index, *next;
    uint32_t count = 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!flow_mgr || !nh_idx)
        return 0;

    FLOW_INDEX_FOR_EACH_IN_RANGE(&flow_mgr->gflow_db_keyed_by_nh[type],
                                 nh_idx, nh_idx, index, next) {
        dp_flow_entry_delete(dp_ctx, index->entry, "nexthop is deleted");
        count++;
    }
    return count;
}

uint32_t
dp_flow_mgr_delete_l3_flows_by_nh(dp_ctx_t *dp_ctx, uint64_t cnhidx)
{
    return dp_flow_mgr_delete_flows_by_nh(dp_ctx, DP_FLOW_TYPE_L3, cnhidx);
}

uint32_t
dp_flow_mgr_delete_l2_flows_by_nh(dp_ctx_t *dp_ctx, uint32_t mac_nh_idx)
{
    return dp_flow_mgr_delete_flows_by_nh(dp_ctx, DP_FLOW_TYPE_L2, mac_nh_idx);
}

static uint32_t
dp_flow_mgr_revalidate_flows(dp_ctx_t *dp_ctx, dp_flow_type_t type,
                             uint64_t first_dst, uint64_t last_dst)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    dp_flow_index_t *index, *next;
    uint32_t count = 0;

    /* The MAC table and FIB may be setup before the flow manager */
    if (!flow_mgr)
        return 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    FLOW_INDEX_FOR_EACH_IN_RANGE(&flow_mgr->gflow_db_keyed_by_dst[type],
                                 first_dst, last_dst, index, next) {

        dp_flow_entry_t *entry = index->entry;
        bool valid = type == DP_FLOW_TYPE_L2 ?
            dp_l2_flow_is_valid(dp_ctx, entry->intf, &entry->l2) :
            dp_l3_flow_is_valid(entry->intf, &entry->l3);

        if (valid)
            continue;
        dp_flow_entry_delete(dp_ctx, entry, "nexthop is stale");
        count++;
    }
    return count;
}

uint32_t
dp_flow_mgr_revalidate_l2_flows(dp_ctx_t *dp_ctx, const uint8_t *dst_mac)
{
    return dp_flow_mgr_revalidate_flows(dp_ctx, DP_FLOW_TYPE_L2,
                                        dst_mac ? dp_flow_mac_to_u64(dst_mac) : 0,
                                        dst_mac ? dp_flow_mac_to_u64(dst_mac) : UINT64_MAX);
}

uint32_t
dp_flow_mgr_revalidate_l3_flows(dp_ctx_t *dp_ctx, const cmn_prefix_t *prefix)
{
    uint32_t host_mask;

    /* There are only IPv4 flows */
    if (prefix->afi != AF_IPV4)
        return 0;

    host_mask = prefix->prefix_len >= 32 ? 0 : UINT32_MAX >> prefix->prefix_len;
    return dp_flow_mgr_revalidate_flows(dp_ctx, DP_FLOW_TYPE_L3,
                                        prefix->u.v4_addr & ~host_mask,
                                        prefix->u.v4_addr | host_mask);
}

uint32_t
dp_flow_mgr_for_each_l2_flow(dp_ctx_t *dp_ctx, dp_l2_flow_iter_fn_t fn, void *arg)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    avltree_node_t *node;
    uint32_t count = 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!flow_mgr)
        return 0;

    ITERATE_AVL_TREE_BEGIN(&flow_mgr->gflow_db_keyed_by_ifindex[DP_FLOW_TYPE_L2], node) {

        dp_flow_index_t *index = flow_index_from_node(node);

        fn(dp_ctx, &index->entry->l2, (uint32_t)index->value, arg);
        count++;

    } ITERATE_AVL_TREE_END;
    return count;
}

uint32_t
dp_flow_mgr_for_each_l3_flow(dp_ctx_t *dp_ctx, dp_l3_flow_iter_fn_t fn, void *arg)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    avltree_node_t *node;
    uint32_t count = 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!flow_mgr)
        return 0;

    ITERATE_AVL_TREE_BEGIN(&flow_mgr->gflow_db_keyed_by_ifindex[DP_FLOW_TYPE_L3], node) {

        dp_flow_index_t *index = flow_index_from_node(node);

        fn(dp_ctx, &index->entry->l3, (uint32_t)index->value, arg);
        count++;

    } ITERATE_AVL_TREE_END;
    return count;
}

uint32_t
dp_flow_mgr_delete_intf_flows(dp_ctx_t *dp_ctx, dp_intf_t *intf)
{
    flow_mgr_t *flow_mgr;
    dp_flow_index_t *index, *next;
    uint32_t count = 0;

    if (!dp_ctx || !dp_ctx->flow_mgr || !intf)
        return 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    flow_mgr = dp_ctx->flow_mgr;

    for (int type = 0; type < DP_FLOW_TYPE_MAX; type++) {

        FLOW_INDEX_FOR_EACH_IN_RANGE(&flow_mgr->gflow_db_keyed_by_ifindex[type],
                                     intf->port_id, intf->port_id, index, next) {

            /* A deleted interface, not freed yet, may have had the same ifindex */
            if (index->entry->intf != intf)
                continue;
            dp_flow_entry_delete(dp_ctx, index->entry, "interface config changed");
            count++;
        }
    }

    return count;
}

void
dp_flow_mgr_destroy_intf_flows(dp_ctx_t *dp_ctx, dp_intf_t *intf)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;
    avltree_node_t *node;
    glthread_t *curr;

    if (!flow_mgr || (!intf->l2_flow_db && !intf->l3_flow_db))
        return;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    /* Match on the pointer : the ifindex may already belong to a new interface */
    for (int type = 0; type < DP_FLOW_TYPE_MAX; type++) {

        ITERATE_AVL_TREE_BEGIN(&flow_mgr->gflow_db_keyed_by_ifindex[type], node) {

            dp_flow_entry_t *entry = flow_index_from_node(node)->entry;

            if (entry->intf == intf)
                dp_flow_entry_delete(dp_ctx, entry, "interface is deleted");

        } ITERATE_AVL_TREE_END;
    }

    /* The GC must not touch the hash of a flow which outlives its interface */
    ITERATE_GLTHREAD_BEGIN(&flow_mgr->gc_thread.glue, curr) {

        dp_flow_entry_t *entry = gc_glue_to_dp_flow_entry(curr);

        if (entry->intf == intf)
            entry->intf = NULL;

    } ITERATE_GLTHREAD_END(&flow_mgr->gc_thread.glue, curr);

    /* NULL is ignored */
    rte_hash_free(intf->l2_flow_db);
    intf->l2_flow_db = NULL;
    rte_hash_free(intf->l3_flow_db);
    intf->l3_flow_db = NULL;
}
