#ifndef __FLOW_MGR__
#define __FLOW_MGR__

#include <rte_hash.h>

#include "../../libs/Tree/libtree.h"
#include "../../libs/gluethread/glthread.h"
#include "../../libs/common/cmn_prefix.h"
#include "dp_flow.h"

typedef struct dp_ctx_ dp_ctx_t;
typedef struct dp_intf_ dp_intf_t;
typedef struct _wheel_timer_elem_t wheel_timer_elem_t;

typedef struct flow_mgr_ {

    /* All flows of the node, L2 and L3 flows are in separate trees. Ordered by the
        ifindex of the interface owning the flow */
    avltree_t gflow_db_keyed_by_ifindex[DP_FLOW_TYPE_MAX];

    /* Ordered by l2_flow_t->fdata.mac_nh.idx and l3_flow_t->fdata.nh.cnhidx */
    avltree_t gflow_db_keyed_by_nh[DP_FLOW_TYPE_MAX];

    /* Ordered by l2_flow_key_t->dst_mac and l3_flow_key_t->dst_ip */
    avltree_t gflow_db_keyed_by_dst[DP_FLOW_TYPE_MAX];

    /* Periodic GC Timer , runs every 1 minute, frees the flows enqueued in gc_thread and
        deletes the idle ones */
    wheel_timer_elem_t *gc_wheel_job;
    glthread_data_node_t gc_thread;

} flow_mgr_t;

void 
dp_flow_mgr_init (dp_ctx_t *dp_ctx);

/* Create the flow in the flow table of the interface and in all AVL Trees. fdata is
    copied. They return false if the flow exists already */
bool
dp_flow_mgr_create_l2_flow (dp_ctx_t *dp_ctx,
                            uint32_t ifindex,
                            l2_flow_key_t flow_key,
                            l2_flow_data_t *fdata);

bool
dp_flow_mgr_create_l3_flow (dp_ctx_t *dp_ctx,
                            uint32_t ifindex,
                            l3_flow_key_t flow_key,
                            l3_flow_data_t *fdata);

/* Delete the flow from the flow table and all AVL Trees, and queue it for GC */
bool
dp_flow_mgr_delete_l2_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, l2_flow_key_t flow_key);

bool
dp_flow_mgr_delete_l3_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, l3_flow_key_t flow_key);

/* Bulk deletes, to be called on dp_ev_dis. Return the number of flows deleted.
    Index 0 means 'no nexthop' and matches nothing */
uint32_t
dp_flow_mgr_delete_l3_flows_by_nh (dp_ctx_t *dp_ctx, uint64_t cnhidx);

uint32_t
dp_flow_mgr_delete_l2_flows_by_nh (dp_ctx_t *dp_ctx, uint32_t mac_nh_idx);

/* To be called on dp_ev_dis after a change of the MAC table / FIB, for the destinations which
    may be affected. Flows whose nexthop is not used anymore by the MAC entry or route are
    deleted, the next packet creates them again. Return the number of flows deleted */
uint32_t
dp_flow_mgr_revalidate_l2_flows (dp_ctx_t *dp_ctx, const uint8_t *dst_mac /* NULL for all */);

uint32_t
dp_flow_mgr_revalidate_l3_flows (dp_ctx_t *dp_ctx, const cmn_prefix_t *prefix);

typedef void (*dp_l2_flow_iter_fn_t) (dp_ctx_t *dp_ctx, const l2_flow_t *flow,
                                      uint32_t ifindex, void *arg);
typedef void (*dp_l3_flow_iter_fn_t) (dp_ctx_t *dp_ctx, const l3_flow_t *flow,
                                      uint32_t ifindex, void *arg);

/* Call fn for each flow in the order of ifindex, to be called on dp_ev_dis. fn must not
    create or delete flows. Return the number of flows */
uint32_t
dp_flow_mgr_for_each_l2_flow (dp_ctx_t *dp_ctx, dp_l2_flow_iter_fn_t fn, void *arg);

uint32_t
dp_flow_mgr_for_each_l3_flow (dp_ctx_t *dp_ctx, dp_l3_flow_iter_fn_t fn, void *arg);

/* Delete all flows of the interface, its flow tables stay as packet threads are using them.
    To be called on dp_ev_dis whenever a change of the interface config makes its flows
    stale : VRF, VLAN membership, L2 mode, AC. Returns the number of flows deleted */
uint32_t
dp_flow_mgr_delete_intf_flows (dp_ctx_t *dp_ctx, dp_intf_t *intf);

/* No more flows should be requested for this flow table. Can be called from any thread */
bool
dp_flow_db_is_full (const struct rte_hash *flow_db);

/* Delete all flows of the interface and its flow tables, before intf is freed */
void
dp_flow_mgr_destroy_intf_flows (dp_ctx_t *dp_ctx, dp_intf_t *intf);

#endif 