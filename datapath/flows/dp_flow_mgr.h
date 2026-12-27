#ifndef __FLOW_MGR__
#define __FLOW_MGR__

#include <rte_hash.h>

#include "../../libs/Tree/libtree.h"
#include "../../libs/gluethread/glthread.h"
#include "../../libs/common/cmn_prefix.h"

#include "dp_flow_struct.h"

typedef struct dp_ctx_ dp_ctx_t;
typedef struct dp_intf_ dp_intf_t;
typedef struct dp_msg_ dp_msg_t;

typedef struct flow_mgr_entry_ {

    dp_flow_type_t flow_type;
    uint32_t flow_id;  
    uint32_t ifindex;
    bool is_active;

    union {
        l2_flow_key_t l2_key;
        l3_flow_key_t l3_key;
    } flow_key;

    union {
        l2_flow_data_t l2_data;
        l3_flow_data_t l3_data;
    } fdata;

    avltree_node_t ifindex_node;  /* Node in the AVL tree keyed by ifindex */
    avltree_node_t nh_node;       /* Node in the AVL tree keyed by next hop */

} flow_mgr_entry_t;

typedef struct flow_mgr_ {

    /* All flows of the node, L2 and L3 flows are in separate trees. Ordered by the
        ifindex of the interface owning the flow, then by flow key */
    avltree_t gflow_db_keyed_by_ifindex[DP_FLOW_TYPE_MAX];

    /* All flows ordered by L2/L3 Forwarding object ID */
    avltree_t gflow_db_keyed_by_nh[DP_FLOW_TYPE_MAX];

} flow_mgr_t;

void 
dp_flow_mgr_init (dp_ctx_t *dp_ctx);

void
dp_flow_mgr_instantiate_flow (dp_ctx_t *dp_ctx, dp_msg_t *dp_msg);

/* Create the flow in all AVL Trees. fdata is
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

/* Delete the flow from all AVL Trees, and queue it for GC */
bool
dp_flow_mgr_delete_l2_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, l2_flow_key_t flow_key);

bool
dp_flow_mgr_delete_l3_flow (dp_ctx_t *dp_ctx, uint32_t ifindex, l3_flow_key_t flow_key);

/* Bulk deletes, to be called on dp_ev_dis. Return the number of flows deleted.
    Index 0 means 'no nexthop' and matches nothing */
uint32_t
dp_flow_mgr_delete_l3_flows_by_nh (dp_ctx_t *dp_ctx, uint64_t cnhidx);

uint32_t
dp_flow_mgr_delete_l2_flows_by_nh (dp_ctx_t *dp_ctx, uint64_t mac_nh_idx);

uint32_t
dp_flow_mgr_delete_l3_flows_by_ifindex (dp_ctx_t *dp_ctx, uint32_t ifindex);

uint32_t
dp_flow_mgr_delete_l2_flows_by_ifindex (dp_ctx_t *dp_ctx, uint32_t ifindex);

#endif 