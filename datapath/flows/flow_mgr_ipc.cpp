/*
 * flow_mgr_ipc.cpp — FLOW_UPDATES messages to the flow manager.
 *
 * The senders can be called from any thread; they post a message to dp_ev_dis,
 * where dp_flow_mgr_recv_flow_msg() creates or deletes flows.
 */

#include <stdint.h>
#include <string.h>

#include "../../libs/Tracer/tracer.h"
#include "../../tcp_ip_trace.h"
#include "../dp_ctx.h"
#include "../dp_uapi.h"
#include "../dp-program/dp-prog-struct.h"
#include "../dp-program/dp-prog-api.h"
#include "flow_mgr.h"
#include "flow_mgp_ipc.h"

extern void
cp2dp_task_handler(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size);

static void
dp_flow_mgr_ipc_send(dp_ctx_t *dp_ctx, uint16_t code,
                     uint32_t mac_nh_idx, uint64_t cnhidx)
{
    dp_msg_t *dp_msg = cp2dp_msg_alloc();
    flow_mgr_ipc_msg_t *msg = (flow_mgr_ipc_msg_t *)dp_msg->data;

    dp_msg->component_type = FLOW_UPDATES;
    dp_msg->opr_type       = DP_DEL;
    dp_msg->data_size      = sizeof(*msg);

    msg->FLOW_IPC_CODE = code;
    msg->mac_nh_idx    = mac_nh_idx;
    msg->cnhidx        = cnhidx;

    dp_uapi_submit_dp_msg(dp_ctx, dp_msg, true);
}

void
dp_flow_mgr_ipc_send_flow_create(dp_ctx_t *dp_ctx,
                                 const flow_mgr_ipc_create_msg_t *create_msg)
{
    dp_msg_t *dp_msg = cp2dp_msg_alloc();

    dp_msg->component_type = FLOW_UPDATES;
    dp_msg->opr_type       = DP_CREATE;
    dp_msg->data_size      = sizeof(*create_msg);
    memcpy(dp_msg->data, create_msg, sizeof(*create_msg));

    /* Same priority as MAC learning, lower than the nexthop deletes */
    task_create_new_job(EV_DP(dp_ctx), (void *)dp_msg,
                        cp2dp_task_handler,
                        TASK_ONE_SHOT,
                        TASK_PRIORITY_PKT_PROCESSING);
}

static void
dp_flow_mgr_recv_create_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg)
{
    flow_mgr_ipc_create_msg_t *msg = (flow_mgr_ipc_create_msg_t *)dp_msg->data;

    /* The outcome is traced where it is decided */
    dp_flow_process_creation_request(dp_ctx, msg);
}

void
dp_flow_mgr_recv_flow_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg)
{
    if (dp_msg->opr_type == DP_CREATE) {
        dp_flow_mgr_recv_create_msg(dp_ctx, dp_msg);
        cp2dp_msg_free(dp_msg);
        return;
    }

    flow_mgr_ipc_msg_t *msg = (flow_mgr_ipc_msg_t *)dp_msg->data;
    uint16_t code = msg->FLOW_IPC_CODE;
    uint32_t count = 0;

    if (code & FLOW_IPC_L3_NH_DEL)
        count += dp_flow_mgr_delete_l3_flows_by_nh(dp_ctx, msg->cnhidx);

    if (code & FLOW_IPC_L2_NH_DEL)
        count += dp_flow_mgr_delete_l2_flows_by_nh(dp_ctx, msg->mac_nh_idx);

    tracer(dp_ctx->dptr, DFLOW, "Flow Mgr : ipc code=0x%x, %u flows deleted\n",
           (unsigned)code, count);

    cp2dp_msg_free(dp_msg);
}

void
dp_flow_mgr_ipc_send_l3_nh_del(dp_ctx_t *dp_ctx, uint64_t cnhidx)
{
    dp_flow_mgr_ipc_send(dp_ctx, FLOW_IPC_L3_NH_DEL, 0, cnhidx);
}

void
dp_flow_mgr_ipc_send_l2_nh_del(dp_ctx_t *dp_ctx, uint64_t l2_nhidx)
{
    /* mac_fwd_object_t->idx is 32 bit, a larger value cannot match any flow */
    if (l2_nhidx > UINT32_MAX)
        return;

    dp_flow_mgr_ipc_send(dp_ctx, FLOW_IPC_L2_NH_DEL, (uint32_t)l2_nhidx, 0);
}
