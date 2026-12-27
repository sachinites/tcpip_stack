/*
 * dp_flow_mgr.cpp — Flow manager.
 *
 * A flow is a flow_mgr_entry_t, linked in two node-wide AVL trees per flow type :
 *   - by ifindex, then flow key : to look up a flow, and all flows of an interface
 *   - by nexthop, then flow id  : to look up all flows using a nexthop
 *
 * Threading: all APIs run on dp_ev_dis, which is the only user of the trees. The worker
 * threads must not look them up, they have their own tables in dp_intf_t.
 */

#include <assert.h>
#include <string.h>

#include "../../libs/LinuxMemoryManager/uapi_mm.h"
#include "../../libs/Tracer/tracer.h"
#include "../../tcp_ip_trace.h"
#include "../Interface/dp_intf.h"
#include "../Interface/intf_cons.h"
#include "../dp_ctx.h"
#include "../dp_defer_free.h"
#include "../dp_uapi.h"
#include "../dp-program/dp-prog-struct.h"
#include "dp_flow_ips.h"
#include "dp_flow_mgr.h"

static_assert(sizeof(l2_flow_key_t) == sizeof(((flow_mgr_entry_t *)0)->flow_key) &&
              sizeof(l3_flow_key_t) == sizeof(((flow_mgr_entry_t *)0)->flow_key),
              "flow keys are compared over the whole union");

static const char *
dp_flow_type_str (dp_flow_type_t flow_type)
{
    return flow_type == DP_FLOW_TYPE_L2 ? "L2" : "L3";
}

static uint64_t
dp_flow_entry_nh_idx (const flow_mgr_entry_t *entry)
{
    return entry->flow_type == DP_FLOW_TYPE_L2 ? entry->fdata.l2_data.mac_nh.idx
                                               : entry->fdata.l3_data.nh.cnhidx;
}

/* ---------------- AVL trees ---------------- */

static flow_mgr_entry_t *
dp_flow_from_ifindex_node (const avltree_node_t *node)
{
    return avltree_container_of(node, flow_mgr_entry_t, ifindex_node);
}

static flow_mgr_entry_t *
dp_flow_from_nh_node (const avltree_node_t *node)
{
    return avltree_container_of(node, flow_mgr_entry_t, nh_node);
}

static int
dp_flow_ifindex_cmp_fn (const avltree_node_t *node1, const avltree_node_t *node2)
{
    const flow_mgr_entry_t *e1 = dp_flow_from_ifindex_node(node1);
    const flow_mgr_entry_t *e2 = dp_flow_from_ifindex_node(node2);

    if (e1->ifindex != e2->ifindex)
        return e1->ifindex < e2->ifindex ? -1 : 1;
    return memcmp(&e1->flow_key, &e2->flow_key, sizeof(e1->flow_key));
}

static int
dp_flow_nh_cmp_fn (const avltree_node_t *node1, const avltree_node_t *node2)
{
    const flow_mgr_entry_t *e1 = dp_flow_from_nh_node(node1);
    const flow_mgr_entry_t *e2 = dp_flow_from_nh_node(node2);

    uint64_t nh_idx1 = dp_flow_entry_nh_idx(e1);
    uint64_t nh_idx2 = dp_flow_entry_nh_idx(e2);

    if (nh_idx1 != nh_idx2)
        return nh_idx1 < nh_idx2 ? -1 : 1;
    /* Many flows use the same nexthop, the unique flow_id breaks the ties */
    if (e1->flow_id != e2->flow_id)
        return e1->flow_id < e2->flow_id ? -1 : 1;
    return 0;
}

/* First flow of this interface in tree order, NULL if there is none */
static flow_mgr_entry_t *
dp_flow_first_by_ifindex (const avltree_t *tree, uint32_t ifindex)
{
    avltree_node_t *node = tree->root;
    flow_mgr_entry_t *found = NULL;

    while (node) {
        flow_mgr_entry_t *entry = dp_flow_from_ifindex_node(node);

        if (entry->ifindex == ifindex)
            found = entry;
        node = entry->ifindex >= ifindex ? node->left : node->right;
    }
    return found;
}

/* First flow using this nexthop in tree order, NULL if there is none */
static flow_mgr_entry_t *
dp_flow_first_by_nh (const avltree_t *tree, uint64_t nh_idx)
{
    avltree_node_t *node = tree->root;
    flow_mgr_entry_t *found = NULL;

    while (node) {
        flow_mgr_entry_t *entry = dp_flow_from_nh_node(node);

        if (dp_flow_entry_nh_idx(entry) == nh_idx)
            found = entry;
        node = dp_flow_entry_nh_idx(entry) >= nh_idx ? node->left : node->right;
    }
    return found;
}

/* ---------------- Flow entry ---------------- */

/* Free the entry along with its private copy of the nexthop */
static void
dp_flow_entry_free (flow_mgr_entry_t *entry)
{
    if (entry->flow_type == DP_FLOW_TYPE_L3) {
        XFREE(entry->fdata.l3_data.nh.fwd_info);
    }
    else {
        mac_fwd_object_t *mac_nh = &entry->fdata.l2_data.mac_nh;

        /* Allocated by mac_fwd_object_clone() */
        if (mac_nh->fwd_type == L2_FWD_MPLS_TUNNEL)
            XFREE(mac_nh->u.mpls_tunnel.lbl_stk);
        else if (mac_nh->fwd_type == L2_FWD_SRv6_TUNNEL)
            XFREE(mac_nh->u.srv6.seg_lst);
    }
    XFREE(entry);
}

static void
dp_flow_entry_gc_cbk (event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    (void)ev_dis;
    (void)arg_size;

    dp_flow_entry_free((flow_mgr_entry_t *)arg);
}

/* flow_key is a l2_flow_key_t or l3_flow_key_t, its padding must be zeroed */
static flow_mgr_entry_t *
dp_flow_entry_lookup (dp_ctx_t *dp_ctx, uint32_t ifindex, dp_flow_type_t flow_type,
                      const void *flow_key)
{
    flow_mgr_entry_t key_entry;
    avltree_node_t *node;

    /* The rest is not read by dp_flow_ifindex_cmp_fn() */
    avltree_node_init(&key_entry.ifindex_node);
    key_entry.ifindex = ifindex;
    memcpy(&key_entry.flow_key, flow_key, sizeof(key_entry.flow_key));

    node = avltree_lookup(&key_entry.ifindex_node,
                          &dp_ctx->flow_mgr->gflow_db_keyed_by_ifindex[flow_type]);
    return node ? dp_flow_from_ifindex_node(node) : NULL;
}

/* Unlink the flow from everywhere, and leave it to the GC */
static void
dp_flow_entry_delete (dp_ctx_t *dp_ctx, flow_mgr_entry_t *entry)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;

    avltree_strict_remove(&entry->ifindex_node,
                          &flow_mgr->gflow_db_keyed_by_ifindex[entry->flow_type]);
    avltree_strict_remove(&entry->nh_node,
                          &flow_mgr->gflow_db_keyed_by_nh[entry->flow_type]);

    entry->is_active = false;

    tracer(dp_ctx->dptr, DFLOW, "Flow Mgr : %s flow %u on ifindex %u deleted\n",
           dp_flow_type_str(entry->flow_type), entry->flow_id, entry->ifindex);

    dp_defer_free(dp_ctx, dp_flow_entry_gc_cbk, (void *)entry);
}

/* ---------------- Flow creation ---------------- */

/* New entry having everything but the data. NULL if the flow cannot be created,
    or exists already */
static flow_mgr_entry_t *
dp_flow_entry_prepare (dp_ctx_t *dp_ctx, uint32_t ifindex, dp_flow_type_t flow_type,
                       const void *flow_key)
{
    static uint32_t flow_id_seq;
    flow_mgr_entry_t *entry;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (ifindex >= DP_MAX_INTF || !dp_ctx->intf_table[ifindex])
        return NULL;

    if (dp_flow_entry_lookup(dp_ctx, ifindex, flow_type, flow_key))
        return NULL;

    entry = (flow_mgr_entry_t *)XCALLOC2(0, 1, flow_mgr_entry_t);
    if (!entry)
        return NULL;

    entry->flow_type = flow_type;
    entry->flow_id   = __atomic_add_fetch(&flow_id_seq, 1, __ATOMIC_RELAXED);
    entry->ifindex   = ifindex;
    memcpy(&entry->flow_key, flow_key, sizeof(entry->flow_key));
    avltree_node_init(&entry->ifindex_node);
    avltree_node_init(&entry->nh_node);
    return entry;
}

/* Link the flow in all AVL trees */
static void
dp_flow_entry_insert (dp_ctx_t *dp_ctx, flow_mgr_entry_t *entry, bool is_active)
{
    flow_mgr_t *flow_mgr = dp_ctx->flow_mgr;

    avltree_insert(&entry->ifindex_node,
                   &flow_mgr->gflow_db_keyed_by_ifindex[entry->flow_type]);
    avltree_insert(&entry->nh_node,
                   &flow_mgr->gflow_db_keyed_by_nh[entry->flow_type]);
    entry->is_active = is_active;

    tracer(dp_ctx->dptr, DFLOW, "Flow Mgr : %s flow %u on ifindex %u created, %s\n",
           dp_flow_type_str(entry->flow_type), entry->flow_id, entry->ifindex,
           is_active ? "active" : "inactive");
}

/* ---------------- Public APIs ---------------- */

void
dp_flow_mgr_init (dp_ctx_t *dp_ctx)
{
    flow_mgr_t *flow_mgr;

    assert(!dp_ctx->flow_mgr);

    flow_mgr = (flow_mgr_t *)XCALLOC2(0, 1, flow_mgr_t);
    assert(flow_mgr);

    for (int type = 0; type < DP_FLOW_TYPE_MAX; type++) {
        avltree_init(&flow_mgr->gflow_db_keyed_by_ifindex[type], dp_flow_ifindex_cmp_fn);
        avltree_init(&flow_mgr->gflow_db_keyed_by_nh[type], dp_flow_nh_cmp_fn);
    }
    dp_ctx->flow_mgr = flow_mgr;
}

bool
dp_flow_mgr_create_l2_flow (dp_ctx_t *dp_ctx,
                            uint32_t ifindex,
                            l2_flow_key_t flow_key,
                            l2_flow_data_t *fdata)
{
    flow_mgr_entry_t *entry =
        dp_flow_entry_prepare(dp_ctx, ifindex, DP_FLOW_TYPE_L2, &flow_key);

    if (!entry)
        return false;

    entry->fdata.l2_data.acl_reject_flags = fdata->acl_reject_flags;
    /* Copies the label stack / segment list too, the MAC table may free its own */
    mac_fwd_object_clone(&fdata->mac_nh, &entry->fdata.l2_data.mac_nh);

    dp_flow_entry_insert(dp_ctx, entry, true);
    return true;
}

bool
dp_flow_mgr_create_l3_flow (dp_ctx_t *dp_ctx,
                            uint32_t ifindex,
                            l3_flow_key_t flow_key,
                            l3_flow_data_t *fdata)
{
    fib_nh_t *nh;
    flow_mgr_entry_t *entry =
        dp_flow_entry_prepare(dp_ctx, ifindex, DP_FLOW_TYPE_L3, &flow_key);

    if (!entry)
        return false;

    entry->fdata.l3_data.acl_reject_flags = fdata->acl_reject_flags;

    nh = &entry->fdata.l3_data.nh;
    nh->cnhidx = fdata->nh.cnhidx;
    avltree_node_init(&nh->idx_glue);

    /* The FIB frees its own fwd_info along with the nexthop */
    if (fdata->nh.fwd_info) {
        nh->fwd_info = (fib_nh_fwd_info_t *)XCALLOC2(0, 1, fib_nh_fwd_info_t);
        if (!nh->fwd_info) {
            dp_flow_entry_free(entry);
            return false;
        }
        *nh->fwd_info = *fdata->nh.fwd_info;
    }

    dp_flow_entry_insert(dp_ctx, entry, true);
    return true;
}

static bool
dp_flow_mgr_delete_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, dp_flow_type_t flow_type,
                         const void *flow_key)
{
    flow_mgr_entry_t *entry;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    entry = dp_flow_entry_lookup(dp_ctx, ifindex, flow_type, flow_key);
    if (!entry)
        return false;

    dp_flow_entry_delete(dp_ctx, entry);
    return true;
}

bool
dp_flow_mgr_delete_l2_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, l2_flow_key_t flow_key)
{
    return dp_flow_mgr_delete_flow(dp_ctx, ifindex, DP_FLOW_TYPE_L2, &flow_key);
}

bool
dp_flow_mgr_delete_l3_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, l3_flow_key_t flow_key)
{
    return dp_flow_mgr_delete_flow(dp_ctx, ifindex, DP_FLOW_TYPE_L3, &flow_key);
}

static uint32_t
dp_flow_mgr_delete_flows_by_nh (dp_ctx_t *dp_ctx, dp_flow_type_t flow_type, uint64_t nh_idx)
{
    avltree_t *tree = &dp_ctx->flow_mgr->gflow_db_keyed_by_nh[flow_type];
    flow_mgr_entry_t *entry;
    avltree_node_t *next;
    uint32_t count = 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!nh_idx)
        return 0;

    entry = dp_flow_first_by_nh(tree, nh_idx);
    while (entry && dp_flow_entry_nh_idx(entry) == nh_idx) {
        next = avltree_next(&entry->nh_node);
        dp_flow_entry_delete(dp_ctx, entry);
        count++;
        entry = next ? dp_flow_from_nh_node(next) : NULL;
    }
    return count;
}

uint32_t
dp_flow_mgr_delete_l3_flows_by_nh (dp_ctx_t *dp_ctx, uint64_t cnhidx)
{
    return dp_flow_mgr_delete_flows_by_nh(dp_ctx, DP_FLOW_TYPE_L3, cnhidx);
}

uint32_t
dp_flow_mgr_delete_l2_flows_by_nh (dp_ctx_t *dp_ctx, uint64_t mac_nh_idx)
{
    return dp_flow_mgr_delete_flows_by_nh(dp_ctx, DP_FLOW_TYPE_L2, mac_nh_idx);
}

static uint32_t
dp_flow_mgr_delete_flows_by_ifindex (dp_ctx_t *dp_ctx, dp_flow_type_t flow_type,
                                     uint32_t ifindex)
{
    avltree_t *tree = &dp_ctx->flow_mgr->gflow_db_keyed_by_ifindex[flow_type];
    flow_mgr_entry_t *entry;
    avltree_node_t *next;
    uint32_t count = 0;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    entry = dp_flow_first_by_ifindex(tree, ifindex);
    while (entry && entry->ifindex == ifindex) {
        next = avltree_next(&entry->ifindex_node);
        dp_flow_entry_delete(dp_ctx, entry);
        count++;
        entry = next ? dp_flow_from_ifindex_node(next) : NULL;
    }
    return count;
}

uint32_t
dp_flow_mgr_delete_l3_flows_by_ifindex (dp_ctx_t *dp_ctx, uint32_t ifindex)
{
    return dp_flow_mgr_delete_flows_by_ifindex(dp_ctx, DP_FLOW_TYPE_L3, ifindex);
}

uint32_t
dp_flow_mgr_delete_l2_flows_by_ifindex (dp_ctx_t *dp_ctx, uint32_t ifindex)
{
    return dp_flow_mgr_delete_flows_by_ifindex(dp_ctx, DP_FLOW_TYPE_L2, ifindex);
}

/* Handler of dp_mgmt_th_cflow_ips_t. The flow has no nexthop yet, so it is inactive, and is
    in the nexthop tree with index 0. Whoever sets the nexthop must take the entry out of
    that tree before, and insert it again after. dp_msg is not freed here */
void
dp_flow_mgr_instantiate_flow (dp_ctx_t *dp_ctx, dp_msg_t *dp_msg)
{
    const dp_mgmt_th_cflow_ips_t *req = (const dp_mgmt_th_cflow_ips_t *)dp_msg->data;
    flow_mgr_entry_t *entry;

    if (req->flow_type != DP_FLOW_TYPE_L2 && req->flow_type != DP_FLOW_TYPE_L3)
        return;

    /* NULL if the flow exists already, workers may request the same flow twice */
    entry = dp_flow_entry_prepare(dp_ctx, req->ifindex, req->flow_type, &req->flow);
    if (entry)
        dp_flow_entry_insert(dp_ctx, entry, false);
}
