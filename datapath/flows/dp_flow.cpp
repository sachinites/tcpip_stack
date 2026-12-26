/*
 * dp_flow.cpp — Flow creation.
 *
 * A packet thread only parses the packet and posts what identifies the flow.  The
 * forwarding decision is resolved on dp_ev_dis : it is the thread which updates the
 * MAC table and FIB, so nexthops cannot be freed while they are being copied.
 *
 * The packet thread resolves it too, but only to not post requests which would fail,
 * else each flooded packet and each packet meant for this router would post one.
 */

#include <arpa/inet.h>
#include <rte_hash.h>
#include <stdio.h>
#include <string.h>

#include "../../libs/Tracer/tracer.h"
#include "../../libs/common/l2_hdrs.h"
#include "../../libs/common/l3_hdrs.h"
#include "../../libs/pkt-block/pkt_mbuf.h"
#include "../../tcp_ip_trace.h"
#include "../../tcpconst.h"
#include "../../utils.h"
#include "../FIB/fib.h"
#include "../FIB/fib_nh.h"
#include "../FIB/fib_route.h"
#include "../Interface/dp_intf.h"
#include "../Interface/dp_intf_store.h"
#include "../Layer2/switching/mac_table.h"
#include "../Vrfs/dp_vrf.h"
#include "../dp_ctx.h"
#include "dp_flow.h"
#include "flow_mgp_ipc.h"
#include "flow_mgr.h"

#define IP_FRAG_OFFSET_MASK  0x1FFF

const char *
dp_flow_key_to_str(dp_flow_type_t flow_type, const void *flow_key,
                   char *buff, size_t size)
{
    if (flow_type == DP_FLOW_TYPE_L2) {
        const l2_flow_key_t *key = (const l2_flow_key_t *)flow_key;
        const uint8_t *src = key->src_mac, *dst = key->dst_mac;

        snprintf(buff, size, "[%02x:%02x:%02x:%02x:%02x:%02x -> "
                 "%02x:%02x:%02x:%02x:%02x:%02x vlan %u]",
                 src[0], src[1], src[2], src[3], src[4], src[5],
                 dst[0], dst[1], dst[2], dst[3], dst[4], dst[5], key->vlan_id);
    } else {
        const l3_flow_key_t *key = (const l3_flow_key_t *)flow_key;
        uint32_t src = key->src_ip, dst = key->dst_ip;

        snprintf(buff, size, "[%u.%u.%u.%u:%u -> %u.%u.%u.%u:%u proto %u]",
                 src >> 24, (src >> 16) & 0xFF, (src >> 8) & 0xFF, src & 0xFF,
                 key->src_port,
                 dst >> 24, (dst >> 16) & 0xFF, (dst >> 8) & 0xFF, dst & 0xFF,
                 key->dst_port, key->ip_protocol);
    }
    return buff;
}

/* NULL if the packet has no (complete) Ethernet header. *eth_type is in host byte
 * order, *l2_size includes the vlan tag */
static ethernet_hdr_t *
dp_flow_locate_eth_hdr(struct rte_mbuf *mbuf, uint16_t *eth_type, uint32_t *l2_size)
{
    pkt_size_t pkt_size;
    uint8_t *pkt = pkt_mbuf_get_pkt(mbuf, &pkt_size);
    ethernet_hdr_t *eth_hdr = (ethernet_hdr_t *)pkt;

    if (pkt_mbuf_get_starting_hdr(mbuf) != ETHERNET_HEADER ||
        pkt_size < sizeof(vlan_ethernet_hdr_t))
        return NULL;

    if (is_pkt_vlan_tagged(eth_hdr)) {
        *eth_type = ntohs(((vlan_ethernet_hdr_t *)pkt)->type);
        *l2_size = sizeof(vlan_ethernet_hdr_t);
    } else {
        *eth_type = ntohs(eth_hdr->type);
        *l2_size = offsetof(ethernet_hdr_t, payload);
    }
    return eth_hdr;
}

/* Locate the IPv4 header, NULL if there is none */
static const ip_hdr_t *
dp_flow_locate_ip_hdr(struct rte_mbuf *mbuf, uint32_t *ip_size)
{
    pkt_size_t pkt_size;
    uint8_t *pkt = pkt_mbuf_get_pkt(mbuf, &pkt_size);
    uint16_t eth_type;
    uint32_t l2_size = 0;

    switch (pkt_mbuf_get_starting_hdr(mbuf)) {

        case ETHERNET_HEADER:
            if (!dp_flow_locate_eth_hdr(mbuf, &eth_type, &l2_size) ||
                eth_type != ETH_TYPE_IPv4)
                return NULL;
            break;

        case IP_PROTO_IP_IN_IP:
            break;

        default:
            return NULL;
    }

    if (pkt_size < l2_size + sizeof(ip_hdr_t))
        return NULL;

    *ip_size = pkt_size - l2_size;
    return (const ip_hdr_t *)(pkt + l2_size);
}

bool
dp_l2_flow_key_from_mbuf(struct rte_mbuf *mbuf, l2_flow_key_t *flow_key)
{
    uint16_t eth_type;
    uint32_t l2_size;
    vlan_8021q_hdr_t *vlan_hdr;
    ethernet_hdr_t *eth_hdr = dp_flow_locate_eth_hdr(mbuf, &eth_type, &l2_size);

    if (!eth_hdr || eth_type == ETH_TYPE_ARP)
        return false;

    memset(flow_key, 0, sizeof(*flow_key));
    memcpy(flow_key->src_mac, eth_hdr->src_mac.mac, sizeof(flow_key->src_mac));
    memcpy(flow_key->dst_mac, eth_hdr->dst_mac.mac, sizeof(flow_key->dst_mac));

    vlan_hdr = is_pkt_vlan_tagged(eth_hdr);
    if (vlan_hdr)
        flow_key->vlan_id = (uint16_t)TCI_VID(vlan_hdr->tci);
    return true;
}

bool
dp_l3_flow_key_from_mbuf(struct rte_mbuf *mbuf, l3_flow_key_t *flow_key)
{
    uint32_t ip_size;
    const ip_hdr_t *ip_hdr = dp_flow_locate_ip_hdr(mbuf, &ip_size);

    if (!ip_hdr || IP_HDR_VERSION(ip_hdr) != 4 ||
        IP_HDR_LEN_IN_BYTES(ip_hdr) < (int)sizeof(ip_hdr_t))
        return false;

    /* Only the first fragment carries the ports */
    if (ntohs(ip_hdr->flags) & IP_FRAG_OFFSET_MASK)
        return false;

    memset(flow_key, 0, sizeof(*flow_key));
    flow_key->src_ip      = ntohl(ip_hdr->src_ip);
    flow_key->dst_ip      = ntohl(ip_hdr->dst_ip);
    flow_key->ip_protocol = (uint8_t)ip_hdr->protocol;

    if (flow_key->ip_protocol == IP_PROTO_TCP ||
        flow_key->ip_protocol == IP_PROTO_UDP) {

        /* Both headers start with the source and destination ports */
        uint16_t ports[2];
        uint32_t ip_hdr_size = (uint32_t)IP_HDR_LEN_IN_BYTES(ip_hdr);

        if (ip_size < ip_hdr_size + sizeof(ports))
            return false;
        memcpy(ports, (const uint8_t *)ip_hdr + ip_hdr_size, sizeof(ports));
        flow_key->src_port = ntohs(ports[0]);
        flow_key->dst_port = ntohs(ports[1]);
    }
    return true;
}

/* ---- Forwarding decision, on dp_ev_dis and on packet threads ----
 *
 * On packet threads these are lock-free lookups, as done by the forwarding path itself.
 * The config may change meanwhile, hence pointers in intf are loaded only once. */

#define DP_FLOW_LOAD(ptr) __atomic_load_n(&(ptr), __ATOMIC_ACQUIRE)

/* Frames received on the interface are switched */
static bool
dp_flow_is_l2_intf(dp_intf_t *intf)
{
    return DP_FLOW_LOAD(intf->ac_intf) ||
           (intf->switchport && intf->l2_mode != DP_LAN_MODE_NONE);
}

/* The lookups below do not select one of the ECMP nexthops, as this would advance the
 * round-robin index which the forwarding path relies on. */

static bool
dp_flow_l2_nh_can_forward(const mac_fwd_object_t *mac_nh)
{
    return mac_nh && mac_nh->fwd_type != L2_FWD_FLOODING;
}

/* The packet is otherwise dropped or meant for this router */
static bool
dp_flow_l3_nh_can_forward(const fib_nh_t *nh)
{
    return nh && !(nh->fwd_info->fwd_flags & (FIB_NH_FWD_F_LOCAL |
                                              FIB_NH_FWD_F_REJECT |
                                              FIB_NH_FWD_F_DISCARD));
}

/* MAC table entry of the frame. NULL if no flow can be created, *reason tells why.
 * Frames which the port does not accept must not have a flow, so the rules of
 * l2_frame_recv_qualify_on_interface() and bd_ac_recv_pkt() are applied here too */
static mac_table_entry_t *
dp_flow_resolve_l2(dp_ctx_t *dp_ctx, dp_intf_t *intf, const l2_flow_key_t *flow_key,
                   const char **reason)
{
    dp_intf_t *ac = DP_FLOW_LOAD(intf->ac_intf);
    mac_table_t *mac_table = dp_ctx->mac_table;
    uint16_t vlan_id = flow_key->vlan_id;
    mac_table_entry_t *entry;

    *reason = "vlan is not accepted on the interface";

    if (ac) {
        dp_intf_t *bd_intf = DP_FLOW_LOAD(ac->bd_intf);

        if (!bd_intf) {
            *reason = "AC is not a BD member";
            return NULL;
        }
        if (!vlan_id || vlan_id != ac->encap_8021q_tag)
            return NULL;
        /* MAC addresses are learnt untagged in a BD */
        mac_table = DP_FLOW_LOAD(bd_intf->mac_table);
        vlan_id = DEFAULT_VLAN_ID;
    }
    else if (intf->switchport && intf->l2_mode == DP_LAN_ACCESS_MODE) {
        dp_intf_t *vlan_intf = DP_FLOW_LOAD(intf->vlan_intf);

        /* Untagged frames take the vlan of the access port */
        if (!vlan_intf || (vlan_id && vlan_id != vlan_intf->vlan_id))
            return NULL;
        vlan_id = vlan_intf->vlan_id;
    }
    else if (intf->switchport && intf->l2_mode == DP_LAN_TRUNK_MODE) {
        if (!vlan_id || !dp_is_vlan_member(intf->vlan_bitmap, vlan_id))
            return NULL;
    }
    else {
        *reason = "not a L2 interface";
        return NULL;
    }

    *reason = "no L2 nexthop";

    entry = mac_table ?
        mac_table_lookup(mac_table, vlan_id, (uint8_t *)flow_key->dst_mac) : NULL;

    /* Frames to unknown and broadcast MAC are flooded */
    if (!entry || mac_table_entry_is_broadcast(entry))
        return NULL;

    const mac_oif_list_t *list = mac_table_entry_get_oifs(entry);

    for (uint16_t i = 0; list && i < list->count; i++) {
        if (dp_flow_l2_nh_can_forward(list->oifs[i]))
            return entry;
    }
    return NULL;
}

/* Route of the packet. NULL if no flow can be created, *reason tells why */
static fib_route_t *
dp_flow_resolve_l3(dp_intf_t *intf, const l3_flow_key_t *flow_key, const char **reason)
{
    dp_vrf_t *vrf = DP_FLOW_LOAD(intf->vrf);
    cmn_prefix_t prefix;
    fib_route_t *route;

    if (dp_flow_is_l2_intf(intf)) {
        *reason = "not a L3 interface";
        return NULL;
    }
    if (!vrf || !vrf->fib_inet0) {
        *reason = "interface has no VRF";
        return NULL;
    }

    *reason = "no L3 nexthop to forward to";

    memset(&prefix, 0, sizeof(prefix));
    cmn_prefix_initialize_v4(&prefix, flow_key->dst_ip, 32);
    route = fib_lookup_route(vrf->fib_inet0, &prefix);
    if (!route)
        return NULL;

    for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
        if (dp_flow_l3_nh_can_forward(DP_FLOW_LOAD(route->nhs[i])))
            return route;
    }
    return NULL;
}

static void
dp_flow_trace_not_created(dp_ctx_t *dp_ctx, const flow_mgr_ipc_create_msg_t *msg,
                          const char *reason)
{
    char key_str[DP_FLOW_KEY_STR_LEN];
    bool is_l2 = (msg->flow_type == DP_FLOW_TYPE_L2);
    const void *flow_key = is_l2 ? (const void *)&msg->l2_key
                                 : (const void *)&msg->l3_key;

    tracer(dp_ctx->dptr, DFLOW_DET,
           "Flow Mgr : %s flow %s on ifindex %u not created, %s\n",
           is_l2 ? "L2" : "L3",
           dp_flow_key_to_str(msg->flow_type, flow_key, key_str, sizeof(key_str)),
           msg->ifindex, reason);
}

/* ---------------- Below functions run on packet threads ---------------- */

/* Post the request, unless the flow exists or cannot be created. Requests which are
 * still queued are not seen here, duplicates are dropped by the flow manager */
static void
dp_flow_send_creation_request(dp_ctx_t *dp_ctx, dp_intf_t *intf,
                              const flow_mgr_ipc_create_msg_t *msg)
{
    char key_str[DP_FLOW_KEY_STR_LEN];
    const char *reason = NULL;
    bool is_l2 = (msg->flow_type == DP_FLOW_TYPE_L2);
    const void *flow_key = is_l2 ? (const void *)&msg->l2_key
                                 : (const void *)&msg->l3_key;
    struct rte_hash *flow_db = is_l2 ? DP_FLOW_LOAD(intf->l2_flow_db)
                                     : DP_FLOW_LOAD(intf->l3_flow_db);
    bool resolved;

    if (flow_db) {
        void *flow = NULL;

        if (rte_hash_lookup_data(flow_db, flow_key, &flow) >= 0) {
            dp_flow_mark_used(is_l2 ? &((l2_flow_t *)flow)->used
                                    : &((l3_flow_t *)flow)->used);
            return;
        }
        if (dp_flow_db_is_full(flow_db)) {
            dp_flow_trace_not_created(dp_ctx, msg, "flow table is full");
            return;
        }
    }

    resolved = is_l2 ? dp_flow_resolve_l2(dp_ctx, intf, &msg->l2_key, &reason) != NULL
                     : dp_flow_resolve_l3(intf, &msg->l3_key, &reason) != NULL;
    if (!resolved) {
        dp_flow_trace_not_created(dp_ctx, msg, reason);
        return;
    }

    tracer(dp_ctx->dptr, DFLOW_DET, "Flow Mgr : %s flow %s on ifindex %u requested\n",
           is_l2 ? "L2" : "L3",
           dp_flow_key_to_str(msg->flow_type, flow_key, key_str, sizeof(key_str)),
           msg->ifindex);

    dp_flow_mgr_ipc_send_flow_create(dp_ctx, msg);
}

void
dp_intf_send_l2_flow_creation_request(dp_ctx_t *dp_ctx,
                                      dp_intf_t *intf,
                                      struct rte_mbuf *mbuf)
{
    flow_mgr_ipc_create_msg_t msg;

    if (!dp_ctx || !intf || !mbuf)
        return;

    memset(&msg, 0, sizeof(msg));
    if (!dp_l2_flow_key_from_mbuf(mbuf, &msg.l2_key))
        return;

    msg.flow_type = DP_FLOW_TYPE_L2;
    msg.ifindex = intf->port_id;
    dp_flow_send_creation_request(dp_ctx, intf, &msg);
}

void
dp_intf_send_l3_flow_creation_request(dp_ctx_t *dp_ctx,
                                      dp_intf_t *intf,
                                      struct rte_mbuf *mbuf)
{
    flow_mgr_ipc_create_msg_t msg;

    if (!dp_ctx || !intf || !mbuf)
        return;

    memset(&msg, 0, sizeof(msg));
    if (!dp_l3_flow_key_from_mbuf(mbuf, &msg.l3_key))
        return;

    msg.flow_type = DP_FLOW_TYPE_L3;
    msg.ifindex = intf->port_id;
    dp_flow_send_creation_request(dp_ctx, intf, &msg);
}

/* ---------------- Below functions run on dp_ev_dis ---------------- */

bool
dp_l2_flow_is_valid(dp_ctx_t *dp_ctx, dp_intf_t *intf, const l2_flow_t *flow)
{
    const char *reason;
    mac_table_entry_t *entry = dp_flow_resolve_l2(dp_ctx, intf, &flow->flow_key, &reason);

    const mac_oif_list_t *list = entry ? mac_table_entry_get_oifs(entry) : NULL;

    for (uint16_t i = 0; list && i < list->count; i++) {
        if (list->oifs[i]->idx == flow->fdata.mac_nh.idx)
            return true;
    }
    return false;
}

bool
dp_l3_flow_is_valid(dp_intf_t *intf, const l3_flow_t *flow)
{
    const char *reason;
    fib_route_t *route = dp_flow_resolve_l3(intf, &flow->flow_key, &reason);

    for (int i = 0; route && i < FIB_MAX_ECMP_NH; i++) {
        if (route->nhs[i] && route->nhs[i]->cnhidx == flow->fdata.nh.cnhidx)
            return true;
    }
    return false;
}

bool
dp_flow_process_creation_request(dp_ctx_t *dp_ctx, flow_mgr_ipc_create_msg_t *msg)
{
    const char *reason = "no such interface";
    dp_intf_t *intf;

    /* The interface may be gone by now, or its config changed */
    intf = (msg->ifindex < DP_MAX_INTF) ? dp_ctx->intf_table[msg->ifindex] : NULL;

    /* Shallow copies are fine below, the flow manager makes its own deep copy */
    if (intf && msg->flow_type == DP_FLOW_TYPE_L2) {

        /* One of the ECMP nexthops, all packets of the flow will use it */
        mac_fwd_object_t *mac_nh = mac_table_get_forwarding_nh(
            dp_flow_resolve_l2(dp_ctx, intf, &msg->l2_key, &reason));

        if (dp_flow_l2_nh_can_forward(mac_nh)) {
            l2_flow_data_t fdata;

            memset((void *)&fdata, 0, sizeof(fdata));
            fdata.mac_nh = *mac_nh;
            return dp_flow_mgr_create_l2_flow(dp_ctx, msg->ifindex, msg->l2_key, &fdata);
        }
    }
    else if (intf) {

        fib_route_t *route = dp_flow_resolve_l3(intf, &msg->l3_key, &reason);
        fib_nh_t *nh = route ? fib_route_get_forwarding_nh(route) : NULL;

        if (dp_flow_l3_nh_can_forward(nh)) {
            l3_flow_data_t fdata;

            memset((void *)&fdata, 0, sizeof(fdata));
            fdata.nh = *nh;
            return dp_flow_mgr_create_l3_flow(dp_ctx, msg->ifindex, msg->l3_key, &fdata);
        }
    }

    dp_flow_trace_not_created(dp_ctx, msg, reason);
    return false;
}
