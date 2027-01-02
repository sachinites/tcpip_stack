/*
 * =============================================================================
 * File: dp_uapi.cpp
 * Description: Implementation of datapath UAPI (lookup, etc.).
 * =============================================================================
 *
 * Design:
 *   - Thin wrappers around store/lookup functions; keeps a single public
 *     entry point (dp_uapi_look_up_interface) for interface lookup by port_id.
 * =============================================================================
 */

#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include "dp_ctx.h"
#include "dp-program/dp-prog-struct.h"
#include "dp-program/dp-prog-api.h"

#include "../libs/pkt-block/pkt_mbuf.h"
#include "../libs/EventDispatcher/event_dispatcher.h"
#include "../libs/pkt-block/cp_pkt_block.h"

#include "dp_uapi.h"
#include "dp_ctx.h"
#include "Vrfs/dp_vrf.h"
#include "Interface/dp_intf_store.h"
#include "Interface/dp_intf.h"

/* Control plane files, to be removed */
#include "Layer2/switching/mac_table.h"
#include "Layer2/arp/arp.h"
#include "Layer2/bridge-domain/arp_sup_cache.h"

#include "../dpcp_cmn.h"

#include <rte_lcore.h>

extern int cprintf(const char *format, ...);
                  
void 
dp_uapi_link_connect (dp_ctx_t *dp_ctx1, uint32_t ifindex1, 
                 dp_ctx_t *dp_ctx2, uint32_t ifindex2){


    dp_intf_t *dp_intf1 = dp_ctx1->intf_table[ifindex1];
    dp_intf_t *dp_intf2 = dp_ctx2->intf_table[ifindex2];

    dp_intf1->dp_ctx = dp_ctx1;
    dp_intf1->nbr_intf = dp_intf2;

    dp_intf2->dp_ctx = dp_ctx2;
    dp_intf2->nbr_intf = dp_intf1;    
}

int
dp_uapi_inject_packet(dp_ctx_t *dp_ctx,
                      struct rte_mbuf *mbuf,
                      uint32_t ifindex) {

    dp_intf_t *recv_intf = dp_ctx->intf_table[ifindex];

    if (!recv_intf) return -1;

    dp_pkt_entry_point(dp_ctx, recv_intf->vrf, recv_intf, mbuf, 0);
                      
    return 0;
}

extern void 
cp2dp_task_handler  (event_dispatcher_t *ev_dis,  void *arg, uint32_t arg_size);

void
dp_uapi_submit_dp_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg, bool async) {

    // This function is used to submit a task to the DP
    // The task is submitted to the DP's event dispatcher
    // The task is submitted with the highest priority
    // The task is submitted as a one-shot task
    // The task is submitted with the task data as arg
    // The task data size is arg_size

    assert (dp_msg->data_size < sizeof(dp_msg->data));

    // Get the event dispatcher of the DP
    if (async) {
            task_create_new_job(EV_DP(dp_ctx), (void *)dp_msg,
                cp2dp_task_handler, 
                TASK_ONE_SHOT, 
                TASK_PRIORITY_CP_TO_DP);
    }
    else {
        task_create_new_job_synchronous(EV_DP(dp_ctx), (void *)dp_msg,
                cp2dp_task_handler, 
                TASK_ONE_SHOT, 
                TASK_PRIORITY_CP_TO_DP);
    }    
}

void 
dp_register_l2_pkt_trap_rule (dp_ctx_t *dp_ctx, 
                nfc_pkt_trap pkt_trap_cb,
                nfc_app_cb app_cb) {


	notif_chain_elem_t nfce_template;

	memset(&nfce_template, 0, sizeof(notif_chain_elem_t));
	nfce_template.is_key_set = false;
	nfce_template.app_cb = app_cb;
	nfce_template.pkt_trap_cb = pkt_trap_cb;	
	init_glthread(&nfce_template.glue);

	nfc_register_notif_chain(&dp_ctx->layer2_proto_reg_db, &nfce_template);
}

void
dp_de_register_l2_pkt_trap_rule(
		dp_ctx_t *dp_ctx, 
		nfc_pkt_trap pkt_trap_cb,
		nfc_app_cb app_cb) {

	notif_chain_elem_t nfce_template;

	memset(&nfce_template, 0, sizeof(notif_chain_elem_t));
	nfce_template.is_key_set = false;
	nfce_template.app_cb = app_cb;
	nfce_template.pkt_trap_cb = pkt_trap_cb;	
	init_glthread(&nfce_template.glue);

	nfc_de_register_notif_chain(&dp_ctx->layer2_proto_reg_db, &nfce_template);	
}

event_dispatcher_t *
dp_uapi_get_dp_scheduler (dp_ctx_t *dp_ctx) {

    return &dp_ctx->dp_ev_dis;
}

struct rte_mempool *
dp_uapi_get_current_socket_mpool(dp_ctx_t *dp_ctx) {

    int socket_id = (int)rte_socket_id();
    
    if (socket_id < 0) socket_id = 0;

    if (dp_ctx->mbuf_pools)
        return dp_ctx->mbuf_pools[socket_id];

    return NULL;
}

/* -------------------------------------------------------------------------
 * Async job posting helpers (safe from any thread / DPDK poll threads)
 * ---------------------------------------------------------------------- */

void
dp_post_mac_learn_job(dp_ctx_t *dp_ctx,
                      uint8_t *mac_addr,
                      uint16_t vlan_id,
                      uint32_t oif_ifindex,
                      uint32_t src_ip)
{
    dp_msg_t *dp_msg = cp2dp_msg_alloc();
    dp_msg->component_type = MAC_TABLE;
    dp_msg->opr_type       = DP_CREATE;
    dp_msg->data_size      = sizeof(mac_update_msg_t);

    mac_update_msg_t *m = (mac_update_msg_t *)dp_msg->data;
    dp_intf_t *vlan_intf;
    uint32_t vlan_bd_ifindex;

    memcpy(m->mac_addr, mac_addr, 6);
    m->table_vlan_id = vlan_id;
    m->bd_ifindex = 0;
    m->flags         = MAC_DATA_PLANE;
    vlan_intf = dp_look_up_interface_by_vlan_id(dp_ctx, vlan_id);
    vlan_bd_ifindex = vlan_intf ? vlan_intf->port_id : 0;
    mac_fwd_object_spec_from_ifindex(&m->fwd, oif_ifindex, src_ip, vlan_bd_ifindex);

    task_create_new_job(EV_DP(dp_ctx), (void *)dp_msg,
                        cp2dp_task_handler,
                        TASK_ONE_SHOT,
                        TASK_PRIORITY_PKT_PROCESSING);
}

void
dp_post_bd_mac_learn_job(dp_ctx_t *dp_ctx,
                      uint32_t bd_ifindex,
                      uint8_t *mac_addr,
                      uint32_t oif_ifindex,
                      uint32_t ip_addr)
{
    dp_msg_t *dp_msg = cp2dp_msg_alloc();
    dp_msg->component_type = BD_MAC_TABLE;
    dp_msg->opr_type       = DP_CREATE;
    dp_msg->data_size      = sizeof(mac_update_msg_t);

    mac_update_msg_t *m = (mac_update_msg_t *)dp_msg->data;
    memcpy(m->mac_addr, mac_addr, 6);
    m->table_vlan_id = DEFAULT_VLAN_ID;
    m->bd_ifindex    = bd_ifindex;
    m->ip_addr       = ip_addr;
    m->flags         = MAC_DATA_PLANE;
    mac_fwd_object_spec_from_ifindex(&m->fwd, oif_ifindex, 0, bd_ifindex);

    task_create_new_job(EV_DP(dp_ctx), (void *)dp_msg,
                        cp2dp_task_handler,
                        TASK_ONE_SHOT,
                        TASK_PRIORITY_PKT_PROCESSING);
}

void
dp_post_arp_resolve_job(dp_ctx_t *dp_ctx,
                        dp_vrf_t *vrf,
                        uint32_t oif_ifindex,
                        uint32_t target_ip)
{
    dp_msg_t *dp_msg = cp2dp_msg_alloc();
    dp_msg->component_type = ARP_TABLE;
    dp_msg->opr_type       = DP_CREATE;
    dp_msg->vrf_id         = vrf->vrf_id;
    dp_msg->data_size      = sizeof(arp_update_msg_t);

    arp_update_msg_t *a = (arp_update_msg_t *)dp_msg->data;
    a->op          = ARP_MSG_RESOLVE;
    a->vrf_id      = vrf->vrf_id;
    a->ip_addr     = target_ip;
    a->oif_ifindex = oif_ifindex;

    task_create_new_job(EV_DP(dp_ctx), (void *)dp_msg,
                        cp2dp_task_handler,
                        TASK_ONE_SHOT,
                        TASK_PRIORITY_PKT_PROCESSING);
}

void
dp_post_arp_update_from_pkt_job(dp_ctx_t *dp_ctx,
                                dp_vrf_t *vrf,
                                dp_intf_t *iif,
                                uint32_t sender_ip,
                                uint8_t *sender_mac)
{
    dp_msg_t *dp_msg = cp2dp_msg_alloc();
    dp_msg->component_type = ARP_TABLE;
    dp_msg->opr_type       = DP_UPDATE;
    dp_msg->vrf_id         = vrf->vrf_id;
    dp_msg->data_size      = sizeof(arp_update_msg_t);

    arp_update_msg_t *a = (arp_update_msg_t *)dp_msg->data;
    a->op          = ARP_MSG_UPDATE_FROM_PKT;
    a->vrf_id      = vrf->vrf_id;
    a->ip_addr     = sender_ip;
    a->oif_ifindex = iif->port_id;
    a->iif_is_ac   = iif->if_type == DP_INTF_TYPE_AC;
    memcpy(a->src_mac, sender_mac, 6);

    task_create_new_job(EV_DP(dp_ctx), (void *)dp_msg,
                        cp2dp_task_handler,
                        TASK_ONE_SHOT,
                        TASK_PRIORITY_PKT_PROCESSING);
}

/* -------------------------------------------------------------------------
 * CLI/management display helpers.
 *
 * The show commands are registered with CLI_F_DATA_PLANE, hence their handlers
 * already run on dp_ev_dis and print directly. Nothing is freed or modified while
 * dp_ev_dis is printing.
 * ---------------------------------------------------------------------- */

void
dp_show_mac_table_sync(dp_ctx_t *dp_ctx, uint16_t vlan_id)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);
    show_mac_table(dp_ctx, dp_ctx->mac_table, vlan_id);
}

void
dp_show_arp_table_sync(dp_ctx_t *dp_ctx, const char *vrf_name)
{
    ASSERT_ON_DP_EV_DIS(dp_ctx);
    show_arp_table(dp_vrf_get_arp_cache(dp_ctx, (char *)vrf_name));
}

typedef struct arp_cli_resolve_job_data_ {
    dp_vrf_t *vrf;
    uint32_t ip_addr;
} arp_cli_resolve_job_data_t;

static void
arp_cli_resolve_job_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    arp_cli_resolve_job_data_t *d = (arp_cli_resolve_job_data_t *)arg;
    if (!d) return;
    dp_ctx_t *dp_ctx = (dp_ctx_t *)ev_dis->app_data;
    send_arp_broadcast_request(dp_ctx, d->vrf, NULL, d->ip_addr);
    free(d);
}

void
dp_arp_cli_resolve_sync(dp_ctx_t *dp_ctx, dp_vrf_t *vrf, uint32_t ip_addr)
{
    dp_vrf_t *target_vrf = vrf ? vrf : dp_ctx->default_vrf;
    if (!target_vrf) return;
    arp_cli_resolve_job_data_t *data =
        (arp_cli_resolve_job_data_t *)calloc(1, sizeof(*data));
    if (!data) return;
    data->vrf      = target_vrf;
    data->ip_addr  = ip_addr;
    task_create_new_job_synchronous(EV_DP(dp_ctx),
                                    (void *)data,
                                    arp_cli_resolve_job_cbk,
                                    TASK_ONE_SHOT,
                                    TASK_PRIORITY_CP_TO_DP);
}

typedef struct arp_cli_resolve_ex_job_data_ {
    uint32_t target_ip;
    uint32_t src_ip;
    uint32_t ifindex;
    uint8_t  src_mac[6];
} arp_cli_resolve_ex_job_data_t;

static void
arp_cli_resolve_ex_job_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    arp_cli_resolve_ex_job_data_t *d = (arp_cli_resolve_ex_job_data_t *)arg;
    dp_ctx_t *dp_ctx;
    dp_intf_t *oif;
    mac_addr_t src_mac;

    (void)arg_size;

    if (!d) {
        return;
    }

    dp_ctx = (dp_ctx_t *)ev_dis->app_data;
    oif = (d->ifindex < DP_MAX_INTF) ? dp_ctx->intf_table[d->ifindex].load(std::memory_order_acquire) : NULL;
    if (!oif) {
        free(d);
        return;
    }

    memcpy(src_mac.mac, d->src_mac, sizeof(src_mac.mac));
    send_arp_broadcast_request_direct(dp_ctx, oif,
                                      d->target_ip, d->src_ip, &src_mac);
    free(d);
}

void
dp_arp_cli_resolve_ex_sync(dp_ctx_t *dp_ctx,
                           uint32_t target_ip,
                           uint32_t src_ip,
                           const uint8_t src_mac[6],
                           uint32_t ifindex)
{
    arp_cli_resolve_ex_job_data_t *data;

    if (!dp_ctx || !src_mac) {
        return;
    }

    data = (arp_cli_resolve_ex_job_data_t *)calloc(1, sizeof(*data));
    if (!data) {
        return;
    }

    data->target_ip = target_ip;
    data->src_ip = src_ip;
    data->ifindex = ifindex;
    memcpy(data->src_mac, src_mac, sizeof(data->src_mac));

    task_create_new_job_synchronous(EV_DP(dp_ctx),
                                    (void *)data,
                                    arp_cli_resolve_ex_job_cbk,
                                    TASK_ONE_SHOT,
                                    TASK_PRIORITY_CP_TO_DP);
}

#if 0
static cp_pkt_block_t *
dp2cp_convert_pkt_block (struct rte_mbuf *mbuf) {

    pkt_size_t pkt_size = pkt_mbuf_get_data_size(mbuf);
    cp_pkt_block_t *cp_pkt_block = cp_pkt_block_get_new_pkt_buffer(pkt_size);
    uint8_t *pkt = pkt_mbuf_get_pkt(mbuf, NULL);
    memcpy(cp_pkt_block->pkt_start, pkt, pkt_size);
    cp_pkt_block->hdr_type = pkt_mbuf_get_starting_hdr(mbuf);
    return cp_pkt_block;
}
#endif
