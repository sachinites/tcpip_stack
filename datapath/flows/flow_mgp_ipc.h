#ifndef __FLOW_MGR_IPC__
#define __FLOW_MGR_IPC__

#include <stdint.h>
#include "dp_flow.h"

typedef struct dp_ctx_ dp_ctx_t;
typedef struct dp_msg_ dp_msg_t;

#define FLOW_IPC_L2_ACL_INGRESS_DEL (1)
#define FLOW_IPC_L2_ACL_EGRESS_DEL  (1 << 1)
#define FLOW_IPC_L3_ACL_INGRESS_DEL (1 << 2)
#define FLOW_IPC_L3_ACL_EGRESS_DEL  (1 << 3)
#define FLOW_IPC_L2_NH_DEL  (1 << 4)
#define FLOW_IPC_L3_NH_DEL  (1 << 5)

typedef struct flow_mgr_ipc_msg_ {

    uint16_t FLOW_IPC_CODE;
    uint32_t mac_nh_idx;
    uint64_t cnhidx;

} flow_mgr_ipc_msg_t;

/* Sent with opr_type DP_CREATE, flow_mgr_ipc_msg_t is sent with DP_DEL */
typedef struct flow_mgr_ipc_create_msg_ {

    dp_flow_type_t flow_type;   /* Tells which key is set */
    uint32_t ifindex;           /* Interface which will own the flow */
    union {
        l2_flow_key_t l2_key;
        l3_flow_key_t l3_key;
    };

} flow_mgr_ipc_create_msg_t;

void 
dp_flow_mgr_recv_flow_msg (
        dp_ctx_t *dp_ctx,   dp_msg_t *dp_msg);

void
dp_flow_mgr_ipc_send_flow_create (dp_ctx_t *dp_ctx,
                                  const flow_mgr_ipc_create_msg_t *create_msg);

/* Resolve the forwarding decision and create the flow, runs on dp_ev_dis */
bool
dp_flow_process_creation_request (dp_ctx_t *dp_ctx, flow_mgr_ipc_create_msg_t *msg);

void
dp_flow_mgr_ipc_send_l3_nh_del (dp_ctx_t *dp_ctx,  uint64_t cnhidx);

void
dp_flow_mgr_ipc_send_l2_nh_del (dp_ctx_t *dp_ctx,  uint64_t l2_nhidx);

void
dp_flow_mgr_ipc_send_acl_del (dp_ctx_t *dp_ctx,  uint32_t acl_id);

#endif 