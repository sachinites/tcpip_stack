#include <stdlib.h>
#include <memory.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <fcntl.h>
#include <dirent.h>
#include <assert.h>
#include <poll.h>
#include <linux/if_tun.h>

#include "../../libs/pkt-block/pkt_mbuf.h"
#include "../../libs/c-hashtable/hashtable.h"
#include "../../libs/c-hashtable/hashtable_itr.h"
#include "../../libs/Tracer/tracer.h"
#include "../../libs/common/l2_hdrs.h"
#include "../../libs/common/l3_hdrs.h"
#include "../../libs/Numa/Numa.h"

// Firewall Lib
#include "../../FireWall/acl/acldb.h"

#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_malloc.h>

#include "dp_intf.h"
#include "dp_intf_log.h"
#include "dp_intf_store.h"
#include "../Vrfs/dp_vrf.h"
#include "../dp_const.h"

#include "../Layer2/l2fwd/ipv4-l2fwd.h"
#include "../Layer3/layer3.h"
#include "../Layer2/vxlan/vxlan_dp.h"
#include "../Layer2/arp/arp.h"

#include "../dp_ctx.h"
#include "../dp_utils.h"
#include "../dp_uapi.h"
#include "../dp_ctrl.h"
#include "../Layer3/Gre/gre-fwd.h"
#include "../Layer3/SRv6/srv6-endpoint.h"
#include "../Layer2/switching/mac_table.h"

typedef int (*SendPacketOut_fptr)(
            dp_ctx_t *, 
            dp_intf_t *, struct rte_mbuf *, uint32_t);

extern bool LinuxRtr;
extern int cprintf (const char* format, ...);

#define RX_RING_SIZE DP_DPDK_RX_RING_SIZE
#define TX_RING_SIZE DP_DPDK_TX_RING_SIZE

extern void
dp_promote_pkt_to_layer3(dp_ctx_t *dp_ctx,
                      dp_vrf_t *vrf,
                      dp_intf_t *interface, 
                      struct rte_mbuf *mbuf);

extern int 
AC_SendPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *intf, 
        struct rte_mbuf *mbuf, uint32_t ctx);

extern int 
BD_SendPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *bd_intf, 
        struct rte_mbuf *mbuf, uint32_t ctx);

extern int 
BD_FloodPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *intf, 
        struct rte_mbuf *mbuf, uint32_t ctx);

extern void
bd_ac_recv_pkt (dp_ctx_t *dp_ctx, dp_intf_t *ac, struct rte_mbuf *mbuf);

extern bool
l2_switch_forward_frame(
                        dp_ctx_t *dp_ctx,
                        mac_table_t *mac_table,
                        dp_intf_t *vlan_bd_intf,
                        dp_intf_t *recv_intf,
                        struct rte_mbuf *mbuf);
extern void
l2_prepare_arp_reply_msg(ethernet_hdr_t *eth_reply,
                         mac_addr_t *dst_mac, uint32_t dst_ip,
                         mac_addr_t *src_mac, uint32_t src_ip);

extern void
send_arp_reply_msg(dp_ctx_t *dp_ctx, 
                   ethernet_hdr_t *eth_in, 
                   dp_intf_t *oif, 
                   mac_addr_t *src_mac);

static int
linux_send_xmit_out (dp_intf_t *dp_intf, struct rte_mbuf *mbuf) {

    pkt_size_t pkt_size;

    assert (LinuxRtr);
        
    int sockfd = dp_intf->LinuxRtr_sockfd;

    if (sockfd < 0) {

        cprintf ("%s : Error : Failed to create raw socket for Intf %s: errno : %d\n",
            dp_intf->if_name, strerror(errno));

        return -1;
    }

    char *pkt = (char *)pkt_mbuf_get_pkt (mbuf, &pkt_size);

    if (pkt_size <= 0 || pkt_size > MAX_MTU) { 

        cprintf ("%s : Error : Invalid packet length recvd on Intf %s : %dB\n",
            dp_intf->if_name, pkt_size);

        return -1;
    }
    
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = dp_intf->port_id;
    sll.sll_halen = 6; // MAC address length

    memcpy(sll.sll_addr, dp_intf->mac_add.mac, 6);
    
    ssize_t bytes_sent = sendto(sockfd, pkt, pkt_size, 0, 
                               (struct sockaddr*)&sll, sizeof(sll));
    
    assert (bytes_sent > 0);
    DP_INTF_STAT_INC(dp_intf, pkt_sent);
    return (int)bytes_sent;
}

static int 
dpdk_send_xmit_out(dp_intf_t *dp_intf, struct rte_mbuf *mbuf) {

    int rc = 0;
    assert (pkt_mbuf_get_starting_hdr (mbuf) == ETHERNET_HEADER);

    #ifdef USE_DPDK

    /* Atomically claim a ticket from a free-running counter, then derive
       the queue locally. Every thread gets its own private qid, which is
       used for lock, tx and unlock alike. The counter is never wrapped
       explicitly; uint32 overflow is well-defined and harmless here. */
    uint16_t qid = (uint16_t)(__atomic_fetch_add(&dp_intf->tx_queue_selector,
                                1, __ATOMIC_RELAXED) % dp_intf->dpdk_max_tx_queues);

    /* Encapsulation is over by now. The driver may do the last free of this
       mbuf, and it knows nothing about our private area, so release it here. */
    pkt_mbuf_free_encap_data(mbuf);

    /* rte_eth_tx_burst() consumes one reference, which the driver drops once
       it reclaims the Tx descriptor. Caller still owns its own reference, so
       take one more for the driver, before the driver can see the mbuf. */
    pkt_mbuf_ref_inc(mbuf);

    rte_spinlock_lock(dp_intf->tx_q_spinlock[qid]);

    rc = rte_eth_tx_burst(dp_intf_get_dpdk_port_id(dp_intf),
                     qid, &mbuf, 1);

    rte_spinlock_unlock(dp_intf->tx_q_spinlock[qid]);

    if (unlikely(rc == 0)) {
        /* Tx ring is full, driver did not take the mbuf. Take back its reference */
        pkt_mbuf_dereference(mbuf);
        DP_INTF_STAT_INC(dp_intf, xmit_pkt_dropped);
        return 0;
    }
    
    #endif

    /* Multiple DP threads may xmit on the same interface concurrently */
    DP_INTF_STAT_INC(dp_intf, pkt_sent);

    return rc;
}


/* Helper APIs */

int
send_xmit_out (dp_intf_t *intf, struct rte_mbuf *mbuf)
{
    pkt_size_t pkt_size;
    ev_dis_pkt_data_t *ev_dis_pkt_data;

    dp_ctx_t *local_dp_ctx = intf->dp_ctx;

    if (!(intf->is_up))
    {
        cprintf("Error : DCTX : %s, Interface %s is not up\n", 
            local_dp_ctx->ctx_name, intf->if_name);
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return -1;
    }

    if (pkt_mbuf_get_data_size(mbuf) > MAX_PACKET_BUFFER_SIZE)
    {
        cprintf("Error : DCTX : %s, Pkt Size exceeded\n", local_dp_ctx->ctx_name);
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return -1;
    }    

    tcp_dump_send_logger(local_dp_ctx, intf,
                         mbuf, pkt_mbuf_get_starting_hdr(mbuf));

    if (LinuxRtr) {

        #ifndef USE_DPDK
            return linux_send_xmit_out (intf, mbuf);
        #else 
            return dpdk_send_xmit_out (intf, mbuf);
        #endif
    }

    dp_ctx_t *peer_dp_ctx = intf->nbr_intf->dp_ctx;
    dp_intf_t *peer_end = intf->nbr_intf;

    uint8_t *pkt = pkt_mbuf_get_pkt(mbuf, &pkt_size);

    ev_dis_pkt_data = (ev_dis_pkt_data_t *)calloc(1, sizeof(ev_dis_pkt_data_t));

    ev_dis_pkt_data->ifindex = peer_end->port_id;
    ev_dis_pkt_data->pkt = (unsigned char *)XCALLOC_BUFF(0, pkt_size);
    memcpy(ev_dis_pkt_data->pkt, pkt, pkt_size);
    ev_dis_pkt_data->pkt_size = pkt_size;

    if (!pkt_q_enqueue(EV_DP(peer_dp_ctx), 
                       DP_PKT_Q(peer_dp_ctx),
                       (char *)ev_dis_pkt_data, sizeof(ev_dis_pkt_data_t)))
    {
        cprintf("%s : Fatal : Ingress Pkt QueueExhausted\n", peer_dp_ctx->ctx_name);
        XFREE(ev_dis_pkt_data->pkt);
        free (ev_dis_pkt_data);
    }

    DP_INTF_STAT_INC(intf, pkt_sent);
    return pkt_size;
}

static int
SendPacketOutSwitchport(dp_ctx_t *dp_ctx, dp_intf_t *Intf, struct rte_mbuf *mbuf)
{

    pkt_size_t pkt_size;

    DP_IntfL2Mode intf_l2_mode = Intf->l2_mode;

    if (intf_l2_mode == DP_LAN_MODE_NONE)
    {
        return 0;
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), Intf->if_name);    

    ethernet_hdr_t *ethernet_hdr =
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    vlan_8021q_hdr_t *vlan_8021q_hdr = is_pkt_vlan_tagged(ethernet_hdr);

    switch (intf_l2_mode)
    {

    case DP_LAN_ACCESS_MODE:
    {
        /* Read once, dp_ev_dis may unbind the vlan at any time */
        dp_intf_t *access_vlan_intf = 
            __atomic_load_n(&Intf->vlan_intf, __ATOMIC_ACQUIRE);

        if (!access_vlan_intf)
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2SW_DET | DERR, 
                "Pkt %s Dropped : Reason : Access port %s is not bound to a vlan\n", 
                pkt_mbuf_str(mbuf), Intf->if_name);
            return 0;
        }

        uint16_t intf_vlan_id = access_vlan_intf->vlan_id;

        /*Case 1 : If interface is operating in ACCESS mode, but
         not in any vlan, and pkt is also untagged, then simply
         forward it. This is default Vlan unaware case*/
        if (!intf_vlan_id && !vlan_8021q_hdr)
        {
            return send_xmit_out(Intf, mbuf);
        }

        /*Case 2 : if oif is VLAN aware, but pkt is untagged, simply
         drop the packet. This is not an error, it is a L2 switching
         behavior*/
        if (intf_vlan_id && !vlan_8021q_hdr)
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2SW_DET | DERR, 
                "Pkt %s Dropped : Reason : Access port %s dropped outgoing untagged packet\n", 
                pkt_mbuf_str(mbuf), Intf->if_name);
            return 0;
        }

        /*Case 3 : If oif is VLAN AWARE, and pkt is also tagged,
          forward the frame only if vlan IDs matches after untagging
          the frame*/
        if (vlan_8021q_hdr &&
            (intf_vlan_id == GET_802_1Q_VLAN_ID(vlan_8021q_hdr)))
        {
            untag_pkt_with_vlan_id(mbuf);
            return send_xmit_out(Intf, mbuf);
        }

        /* case 4 : if vlan id in pkt do not matches with the vlan id of
            the interface*/
        if (vlan_8021q_hdr &&
            (intf_vlan_id != GET_802_1Q_VLAN_ID(vlan_8021q_hdr)))
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2SW_DET | DERR, 
                "Pkt %s Dropped : Reason : Access port dropped %s outgoing tagged packet with mismatched vlan id\n", 
                pkt_mbuf_str(mbuf), Intf->if_name);
            return 0;
        }

        /*case 5 : if oif is vlan unaware but pkt is vlan tagged,
         simply drop the packet.*/
        if (!intf_vlan_id && vlan_8021q_hdr)
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2SW_DET | DERR, 
                "Pkt %s Dropped : Reason : Vlan unaware Access port %s dropped outgoing tagged packet\n", 
                pkt_mbuf_str(mbuf), Intf->if_name);
            return 0;
        }
    }
    break;
    case DP_LAN_TRUNK_MODE:
    {
        uint16_t pkt_vlan_id = 0;

        if (vlan_8021q_hdr)
        {
            pkt_vlan_id = GET_802_1Q_VLAN_ID(vlan_8021q_hdr);
        }

        if (pkt_vlan_id &&
            dp_is_vlan_member(Intf->vlan_bitmap, pkt_vlan_id))
        {
            return send_xmit_out(Intf, mbuf);
        }

        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW_DET | DERR, 
            "Pkt %s Dropped : Reason : Trunk port %s dropped outgoing packet\n", 
            pkt_mbuf_str(mbuf), Intf->if_name);

        /*Do not send the pkt in any other case*/
        return 0;
    }
    break;
    case DP_LAN_MODE_NONE:
        break;
    default:;
    }
    return 0;
}

static void
vlan_send_pkt_out_all_trunk_ports(dp_intf_t *vlan_intf,
                                  struct rte_mbuf *mbuf,
                                  dp_intf_t *exempt_intf,
                                  bool only_trunk_ports)
{
    int i;
    dp_intf_t *member_port;
    for (i = 0; i < MAX_VLAN_MEMBER_PORTS; i++)
    {
        member_port = vlan_intf->mports[i];
        if (!member_port || member_port == exempt_intf)
            continue;
        if (!member_port->is_up)
            continue;
        if (member_port->l2_mode == DP_LAN_MODE_NONE) continue;

        if (only_trunk_ports && (member_port->l2_mode == DP_LAN_TRUNK_MODE)) 
             send_xmit_out(member_port, mbuf);
        else if (!only_trunk_ports && (member_port->l2_mode == DP_LAN_ACCESS_MODE))
             send_xmit_out(member_port, mbuf);
    }
}

static void
dp_VlanPacketFlood (dp_intf_t *vlan_intf, 
                    struct rte_mbuf *mbuf, 
                    dp_intf_t *exempt_intf) {

    ethernet_hdr_t *eth_hdr = pkt_mbuf_get_ethernet_hdr(mbuf);
    bool is_tagged = is_pkt_vlan_tagged (eth_hdr) != NULL;

    /* Ports which want the frame as it is : trunk ports if the frame is
       tagged, access ports otherwise */
    vlan_send_pkt_out_all_trunk_ports (vlan_intf, mbuf, exempt_intf, is_tagged);

    /* Rest of the ports want the opposite tagging. NIC may still be reading
       the frame sent above, so change the tag on a private copy only */
    struct rte_mbuf *dup_mbuf = PKT_MBUF_DUP(mbuf);

    if (!dup_mbuf) {
        DP_INTF_STAT_INC(vlan_intf, xmit_pkt_dropped);
        return;
    }

    if (is_tagged) {
        untag_pkt_with_vlan_id(dup_mbuf);
    }
    else {
        tag_pkt_with_vlan_id(dup_mbuf, vlan_intf->vlan_id);
    }

    vlan_send_pkt_out_all_trunk_ports (vlan_intf, dup_mbuf, exempt_intf, !is_tagged);
    pkt_mbuf_dereference(dup_mbuf);
}

static int 
PhysicalInterface_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name); 
        
    if (intf->ac_intf) {
        /* Dont do any vlan checks if this is AC underlying interface */
        return send_xmit_out(intf, mbuf);
    }

    if (intf->switchport)
    {
        return SendPacketOutSwitchport(dp_ctx, intf, mbuf);
    }
    else
    {
        return send_xmit_out(intf, mbuf);
    }
}

static int 
VlanInterface_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){

    (void)ctx;

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name);

    l2_switch_forward_frame(dp_ctx, dp_ctx->mac_table, NULL, intf, mbuf);
    DP_INTF_STAT_INC(intf, pkt_sent);
    return 0;
}

static int 
GRETunnelInterface_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_size_t pkt_size;
    bool no_modify = false;
    struct rte_mbuf *mbuf_copy;
    cmn_prefix_t src_ip, dst_ip;

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name); 

    if (!intf->is_up) { return 0; }
    
    bool pkt_no_modify = pkt_mbuf_get_no_modify_value(mbuf);
    
    if (pkt_no_modify) {
        no_modify = pkt_no_modify;
        mbuf_copy = PKT_MBUF_DUP(mbuf);
        mbuf = mbuf_copy;
    }

    cmn_prefix_initialize_v4(&src_ip, intf->gre_tunnel_src_ip, 32);
    cmn_prefix_initialize_v4(&dst_ip, intf->gre_tunnel_dst_ip, 32);
    gre_encasulate (mbuf, &src_ip, &dst_ip);
    
    dp_send_ip_data (dp_ctx, intf->vrf, mbuf);

    DP_INTF_STAT_INC(intf, pkt_sent);
    pkt_mbuf_get_pkt (mbuf, &pkt_size);

    if (no_modify) {
        pkt_mbuf_dereference(mbuf);
    }

    return pkt_size;
}


static int 
VirtualPort_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_size_t pkt_size;

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name); 

    if (!intf->olay_tunnel_intf || !intf->is_up) {
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return 0;
    }
    
    assert (pkt_mbuf_get_starting_hdr(mbuf) == ETHERNET_HEADER);

    ethernet_hdr_t *ethernet_hdr = 
        ( ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    vlan_8021q_hdr_t *vlan_8021q_hdr = 
        is_pkt_vlan_tagged(ethernet_hdr);
    
    assert (vlan_8021q_hdr );

    /* If vport is in trunk mode, then check if vlan id is part of trunk*/
    if (!dp_is_vlan_member (intf->vlan_bitmap, (
        GET_802_1Q_VLAN_ID(vlan_8021q_hdr)))) return 0;

    DP_INTF_STAT_INC(intf, pkt_sent);

    dp_send_pkt_out(dp_ctx, intf->olay_tunnel_intf, mbuf, (uint32_t)0);
    return 0;
}

static dp_intf_t *
dp_xmit_ingress_bd_intf(dp_ctx_t *dp_ctx, struct rte_mbuf *mbuf)
{
    dp_intf_t *ingress = pkt_mbuf_get_ingress_intf(dp_ctx, mbuf);

    if (!ingress)
        return NULL;

    if (ingress->if_type == DP_INTF_TYPE_AC) {
        /* Read once, dp_ev_dis may remove the AC from its BD at any time */
        dp_intf_t *bd_intf = DP_INTF_PTR_LOAD(ingress->bd_intf);
        if (bd_intf)
            return bd_intf;
    }

    if (ingress->if_type == DP_INTF_TYPE_BD)
        return ingress;

    return NULL;
}


static const char *
bdrmac_path_str(bool recvd_on_overlay)
{
    return recvd_on_overlay ? "overlay" : "underlay";
}

static int
BDRmacInterface_SendPacketOut(dp_ctx_t *dp_ctx,
                              dp_intf_t *intf,  // BDRMAC intf
                              struct rte_mbuf *mbuf,
                              uint32_t ctx)     // bd port
{
    dp_vrf_t *vrf;
    dp_intf_t *bd_intf;
    pkt_size_t pkt_size;
    bool recvd_on_overlay = false;
    dp_intf_t *recv_intf = NULL;
    char ip_addr_str[IPV4_ADDR_LEN_STR];

    assert(pkt_mbuf_verify_pkt(mbuf, ETHERNET_HEADER));

    recv_intf = pkt_mbuf_get_ingress_intf(dp_ctx, mbuf);

    if (recv_intf == intf)
    {
        /* Self Generated pkt bounced back, ignore . For example, ARP-B request
            generated by the Router itself would feed ingress interface as
            RMAC interface in pkt's pvt data, and then flooding would bounce 
            back it to RMAC interface again */
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
            "BDRmac %s : Ignoring self-generated pkt %s bounced back from flood\n",
            intf->if_name, pkt_mbuf_str(mbuf));
        return 0;
    }

    bd_intf = dp_ctx->intf_table[ctx];
    assert(bd_intf);

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s, recv_intf:%s BD:%s\n", 
        pkt_mbuf_str(mbuf), 
        intf->if_name, 
        recv_intf ? recv_intf->if_name : "None", bd_intf->if_name);

    ethernet_hdr_t *eth_hdr =
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    if (is_pkt_vlan_tagged(eth_hdr)) {
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD|DERR,
            "Pkt:%s Intf:%s, recv_intf:%s: Dropped vlan tagged pkt\n", 
            pkt_mbuf_str(mbuf), intf->if_name, 
            recv_intf ? recv_intf->if_name : "None");
        DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
        return 0;
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD_DET,
        "BD %s BDRmac Interface %s : Recvd untagged pkt %s\n",
        bd_intf->if_name, 
        recv_intf ? recv_intf->if_name : "None", pkt_mbuf_str(mbuf));

    vrf = bd_intf->vrf;

    /* recv_intf can be NULL when pkt is routed from BD1 to BD2 on same Router 
        (recv_intf is cleared on routing), 
        and ARP is resolved for destination already 
        and MAC is not learned for destination then pkt is flooded
        in BD2 (as Unknown unicast) and therefore, bdrmacif would going to recv 
        pkt without recv_intf. There is no MAC learning without BGP-EVPN control 
        plane when MPLS/SRv6 Transport is used in core !
    */

    if (recv_intf)
    {
        switch (recv_intf->port_id)
        {
            case MPLS_TO_BD_INTF_STEER_IFINDEX:
            case SRv6_TO_BD_STEER_IFINDEX:
                recvd_on_overlay = true;
                break;
            default:
                break;
        }
    }

    if (!recvd_on_overlay && recv_intf) {
        /* NULL if the AC has just been deleted, the packet is dropped below */
        recv_intf = DP_INTF_PTR_LOAD(recv_intf->ac_intf);
    }

    if (!recv_intf) {

        /* This happens when pkt traverse down from L3 to L2 and if it is 
            unknown unicast */
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
            "BDRmac BD %s : recvd Pkt with no recv-intf, pkt dropped\n", 
            bd_intf->if_name);
        return 0;
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "BDRmac BD %s : path=%s recv_intf=%s eth_type=0x%04x\n",
        bd_intf->if_name,
        bdrmac_path_str(recvd_on_overlay),
        recv_intf ? recv_intf->if_name : "None",
        (unsigned)ntohs(eth_hdr->type));

    /*
     * Validate pkts generated by RMAC interface from other PE routers.
     * Check for Duplicate IPs on SVI without distributed anycast gateway MAC.
     * Implemented line-by-line per case — do not merge subcases.
     */

    if (ntohs(eth_hdr->type) == ETH_TYPE_ARP) {

        arp_hdr_t *arp_hdr_in = (arp_hdr_t *)GET_ETHERNET_HDR_PAYLOAD(eth_hdr);
        uint16_t arp_op = ntohs(arp_hdr_in->op_code);
        uint32_t arp_src_ip = ntohl(arp_hdr_in->src_ip);
        uint32_t arp_dst_ip = ntohl(arp_hdr_in->dst_ip);

        /* Case 1 : ARP-B */
        if (arp_op == ARP_BROAD_REQ && recvd_on_overlay) {

            /* case 1.1 : Recvd over Overlay */

            /* if Src ip == My IP → Duplicate IP Address, drop the pkt */
            if (bd_intf->ip_addr && arp_src_ip == bd_intf->ip_addr) {
                cprintf("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n",
                        dp_ctx->ctx_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str),
                        bd_intf->if_name);

                pkt_tracer(mbuf, dp_ctx->dptr, DARP_DET,
                    "BDRmac BD %s : Some Remote PE is Impersonating me, ARP-B pkt dropped for duplicate IP Address %s\n",
                    bd_intf->if_name,
                    ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));

                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            /* ARP Learning */
            arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, recv_intf);

            /* If Dst ip == My ip → drop (do not reply over overlay broadcasts) */
            if (bd_intf->ip_addr && arp_dst_ip == bd_intf->ip_addr) {

                pkt_tracer(mbuf, dp_ctx->dptr, DARP | DERR,
                    "BDRmac BD %s : Somebody is trying to resolve ARP for me, But on overlay, Cannot be replied on MPLS fabric, Pkt dropped\n",
                    bd_intf->if_name,
                    ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));

                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            return 0;
        }

        if (arp_op == ARP_BROAD_REQ && !recvd_on_overlay && recv_intf) {

            /* case 1.2 : Recvd over Underlay */

            /* if Src ip == My IP → Duplicate IP Address, drop the pkt */
            if (bd_intf->ip_addr && arp_src_ip == bd_intf->ip_addr) {

                cprintf("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n",
                        dp_ctx->ctx_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str),
                        bd_intf->if_name);

                pkt_tracer(mbuf, dp_ctx->dptr, DERR,
                            "BDRmac BD %s : Someone on local ACs is Impersonating me, pkt dropped for duplicate IP Address %s\n",
                            bd_intf->if_name,
                            ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));

                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            /* ARP learning */
            arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, recv_intf);

            /* If Dst ip == My ip → Reply with ARP reply */
            if (bd_intf->ip_addr && arp_dst_ip == bd_intf->ip_addr) {

                if (recv_intf) {

                    pkt_tracer(mbuf, dp_ctx->dptr, DARP,
                        "BDRmac BD %s : case 1.2 — ARP reply for SVI IP %s\n",
                        bd_intf->if_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));

                    send_arp_reply_msg(dp_ctx, eth_hdr, recv_intf,
                                       (mac_addr_t *)&bd_intf->mac_add);
                }
            }

            return 0;
        }

        /* Case 2 : ARP-Reply pkt */
        if (arp_op == ARP_REPLY && recvd_on_overlay) {

            /* case 2.1 : Recvd over Overlay */

            /* if Src ip == My IP → Duplicate IP Address, drop the pkt */
            if (bd_intf->ip_addr && arp_src_ip == bd_intf->ip_addr) {
                cprintf("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n",
                        dp_ctx->ctx_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str),
                        bd_intf->if_name);
                pkt_tracer(mbuf, dp_ctx->dptr, DARP | DERR,
                            "BDRmac BD %s : Some Remote PE is Impersonating me, ARP-REPLY pkt dropped for duplicate IP Address %s\n",
                            bd_intf->if_name,
                            ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));
                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            /* If Dst ip == My ip */
            if (bd_intf->ip_addr && arp_dst_ip == bd_intf->ip_addr) {

                /* If Dst Mac == My Mac → drop (stay silent) */
                if (mac_address_compare(arp_hdr_in->dst_mac.mac, bd_intf->mac_add.mac) ||
                    mac_address_compare (dp_ctx->anycast_gw_mac.mac, arp_hdr_in->dst_mac.mac)) {
                    
                    /* ARP Learning*/
                    arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, recv_intf);

                    pkt_tracer(mbuf, dp_ctx->dptr, DARP,
                        "BDRmac BD %s : Recvd ARP Reply for Self, Pkt Dropped\n",
                        bd_intf->if_name);
                     
                    DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                    return 0;
                }

                /* Duplicate IP Address, drop the pkt */
                cprintf("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n",
                        dp_ctx->ctx_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str),
                        bd_intf->if_name);

                pkt_tracer(mbuf, dp_ctx->dptr, DARP | DERR,
                    "BDRmac BD %s : Recvd ARP Reply for Self, but with a mis-matched Dst-MAC, Pkt Dropped\n",
                    bd_intf->if_name,
                    ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));

                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            return 0;
        }

        if (arp_op == ARP_REPLY && !recvd_on_overlay && recv_intf) {

            /* case 2.2 : Recvd over Underlay */

            /* if Src ip == My IP → Duplicate IP Address, drop the pkt */
            if (bd_intf->ip_addr && arp_src_ip == bd_intf->ip_addr) {
                cprintf("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n",
                        dp_ctx->ctx_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str),
                        bd_intf->if_name);

                pkt_tracer(mbuf, dp_ctx->dptr, DARP | DERR,
                    "BDRmac BD %s : Someone on local ACs is Impersonating me, ARP-REPLY pkt dropped for duplicate IP Address %s\n",
                    bd_intf->if_name,
                    ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));
                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            /* If Dst ip == My ip */
            if (bd_intf->ip_addr && arp_dst_ip == bd_intf->ip_addr) {

                /* If Dst Mac == My Mac → drop (stay silent) */
                if (mac_address_compare(arp_hdr_in->dst_mac.mac, bd_intf->mac_add.mac) ||
                    mac_address_compare (dp_ctx->anycast_gw_mac.mac, arp_hdr_in->dst_mac.mac)) {

                    /* ARP Learning */
                    arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, recv_intf);

                    return 0;
                }

                /* Duplicate IP Address, drop the pkt */
                cprintf("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n",
                        dp_ctx->ctx_name,
                        ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str),
                        bd_intf->if_name);

                pkt_tracer(mbuf, dp_ctx->dptr, DARP | DERR,
                    "BDRmac BD %s : Recvd Arp Reply as if I generated ARP-B, but Dst Mac not matching, pkt dropped\n",
                    bd_intf->if_name,
                    ip_ntop(bd_intf->ip_addr, (c_string)ip_addr_str));
                
                /* ARP Learning */
                arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, recv_intf);
                DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
                return 0;
            }

            return 0;
        }

        pkt_tracer(mbuf, dp_ctx->dptr, DARP | DERR,
            "BDRmac BD %s : unsupported ARP op=%u, drop\n",
            bd_intf->if_name, (unsigned)arp_op);
        DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
        return 0;
    }

    /* Case 3 : Any other unicast ethernet pkt */
    if (recvd_on_overlay) {

        /* case 3.1 : Recvd over Overlay */

        /* if dst mac == my mac → promote to L3 */
        if (mac_address_compare((unsigned char *)bd_intf->mac_add.mac,
                                (unsigned char *)eth_hdr->dst_mac.mac)||
            mac_address_compare ((unsigned char *)dp_ctx->anycast_gw_mac.mac, 
                                (unsigned char *)eth_hdr->dst_mac.mac)) {

            gen_proto_id_t proto = ntohs(eth_hdr->type);
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
                "BDRmac BD %s : Recvd unicast ethernet packet on overlay tunnel, Promote to L3\n",
                bd_intf->if_name, (unsigned)proto);
            pkt_mbuf_slide(mbuf, -1, 1, sizeof(ethernet_hdr_t));
            pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
            switch (proto) {
                case ETH_TYPE_IPv4:
                    pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IP_IN_IP);
                    break;
                case ETH_TYPE_IPv6:
                    pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IPv6);
                    break;
                case ETH_TYPE_MPLS_UC:
                    pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_MPLS_IN_IP);
                    break;
                default:
                    assert(0);
            }
            dp_promote_pkt_to_layer3(dp_ctx, vrf, bd_intf, mbuf);
            return 0;
        }

        /* else → Drop the pkt */
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DERR,
            "BDRmac BD %s : case 3.1 — overlay dropped pkt %s (dst mac != rmac)\n",
            bd_intf->if_name, pkt_mbuf_str(mbuf));
        DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
        return 0;
    }

    /* case 3.2 : Recvd over Underlay */

    /* if dst mac == my mac → promote to L3 */
    if (recv_intf &&
        (mac_address_compare((unsigned char *)bd_intf->mac_add.mac,
                            (unsigned char *)eth_hdr->dst_mac.mac) ||
         mac_address_compare((unsigned char *)dp_ctx->anycast_gw_mac.mac,
                            (unsigned char *)eth_hdr->dst_mac.mac))) {

        gen_proto_id_t proto = ntohs(eth_hdr->type);
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
            "BDRmac BD %s : Recvd unicast ethernet packet on local AC, Promote to L3\n",
            bd_intf->if_name, (unsigned)proto);

        pkt_mbuf_slide(mbuf, -1, 1, sizeof(ethernet_hdr_t));
        pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
        switch (proto) {
            case ETH_TYPE_IPv4:
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IP_IN_IP);
                break;
            case ETH_TYPE_IPv6:
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IPv6);
                break;
            case ETH_TYPE_MPLS_UC:
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_MPLS_IN_IP);
                break;
            default:
                assert(0);
        }
        dp_promote_pkt_to_layer3(dp_ctx, vrf, bd_intf, mbuf);
        return 0;
    }

    /* else → Drop the pkt */
    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DERR,
        "BDRmac BD %s : Unrecognized pkt recvd, dropped\n",
        bd_intf->if_name, pkt_mbuf_str(mbuf));
    DP_INTF_STAT_INC(intf, recvd_pkt_dropped);
    return 0;
}

/* ================== Host Path ========================

    TUN device HOST_PATH_INTF_NAME connects the datapath with the Linux TCP/IP
    stack. It carries bare IP packets, there is no ethernet hdr. The device, its
    addresses and routes are configured on Linux by the user. */

/* -1 if the datapath is not attached to the TUN device */
static int host_path_fd = -1;

/* Datapath -> Linux. The pkt must start with the IPv4 hdr */
static int
HostPathInterface_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx)
{
    (void)ctx;
    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name);

    if (host_path_fd < 0) return 0;

    pkt_size_t pkt_size;
    ip_hdr_t *ip_hdr = (ip_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    /* Do not use pkt_size, short frames are followed by ethernet padding */
    uint16_t ip_len = ntohs(ip_hdr->total_length);

    tcp_dump_send_logger(dp_ctx, intf, mbuf, ETH_TYPE_IPv4);

    if (ip_len > pkt_size || write(host_path_fd, ip_hdr, ip_len) != ip_len) {
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return -1;
    }

    DP_INTF_STAT_INC(intf, pkt_sent);
    return ip_len;
}

/* Linux -> Datapath. Pkts sent by Linux are routed in the default VRF */
static void *
host_path_rx_thread(void *arg)
{
    dp_ctx_t *dp_ctx = (dp_ctx_t *)arg;
    dp_intf_t *hpif = DP_HOST_PATH_INTF(dp_ctx);

    while (1) {

        struct rte_mbuf *mbuf = pkt_mbuf_alloc(dp_uapi_get_current_socket_mpool(dp_ctx));

        if (!mbuf) {
            usleep(1000);
            continue;
        }

        uint8_t *pkt = rte_pktmbuf_mtod(mbuf, uint8_t *);
        ssize_t n = read(host_path_fd, pkt, MAX_MTU);
        dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, DEFAULT_VRF);

        /* Linux also sends IPv6 pkts (ex : router solicitation), ignore them */
        if (n >= (ssize_t)sizeof(ip_hdr_t) && (pkt[0] >> 4) == 4 && vrf) {

            rte_pktmbuf_append(mbuf, (uint16_t)n);
            pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IP_IN_IP);
            pkt_mbuf_assign_pkt_id(mbuf);
            DP_INTF_STAT_INC(hpif, pkt_recv);
            tcp_dump_recv_logger(dp_ctx, hpif, mbuf, ETH_TYPE_IPv4);
            layer3_ip_route_pkt(dp_ctx, vrf, hpif, mbuf);
        }

        pkt_mbuf_dereference(mbuf);
    }

    return NULL;
}

extern "C" void
host_path_start(dp_ctx_t *dp_ctx)
{
    pthread_t thread;
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, HOST_PATH_INTF_NAME, IFNAMSIZ - 1);

    if (fd < 0 || ioctl(fd, TUNSETIFF, &ifr) < 0) {

        cprintf("Host path : Error : Failed to attach to %s : %s\n",
            HOST_PATH_INTF_NAME, strerror(errno));
        if (fd >= 0) close(fd);
        return;
    }

    /* Log the pkts by default, same as physical interfaces */
    dp_intf_t *hpif = DP_HOST_PATH_INTF(dp_ctx);
    char log_file_name[128];

    snprintf(log_file_name, sizeof(log_file_name), "logs/%s-%s.txt",
        dp_ctx->ctx_name, hpif->if_name);
    hpif->log_info.log_file = fopen(log_file_name, "w");
    hpif->log_info.all = true;
    hpif->log_info.recv = true;
    hpif->log_info.send = true;

    host_path_fd = fd;

    if (pthread_create(&thread, NULL, host_path_rx_thread, (void *)dp_ctx)) {

        cprintf("Host path : Error : Failed to create the Rx thread\n");
        host_path_fd = -1;
        close(fd);
        return;
    }

    pthread_detach(thread);
    cprintf("Host path : Attached to %s\n", HOST_PATH_INTF_NAME);
}

static int 
RmacInterface_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){

    dp_vrf_t *vrf;
    pkt_size_t pkt_size;
    dp_intf_t *vlan_intf;
    char ip_addr_str[IPV4_ADDR_LEN_STR];
    vlan_8021q_hdr_t *vlan_8021q_hdr = NULL;

    assert(pkt_mbuf_verify_pkt(mbuf, ETHERNET_HEADER));

    DP_INTF_STAT_INC(intf, pkt_recv);
    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name);  

    ethernet_hdr_t *eth_hdr = 
        ( ethernet_hdr_t  *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
    
    /* Rmac interface never recvs untagged pkt */
    assert ((vlan_8021q_hdr = is_pkt_vlan_tagged (eth_hdr)));
    /* Get the vlan interface from Context */
    vlan_intf = (ctx < DP_MAX_INTF) ? dp_ctx->intf_table[ctx] : NULL;
    if (!vlan_intf || vlan_intf->if_type != DP_INTF_TYPE_VLAN) {
        vlan_intf = dp_look_up_interface_by_vlan_id(
                        dp_ctx,
                        (uint16_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr));
    }
    if (!vlan_intf) {
        /* The vlan interface has just been deleted */
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DERR,
            "Pkt:%s Intf:%s : No interface for vlan %u, dropping\n",
            pkt_mbuf_str(mbuf), intf->if_name, GET_802_1Q_VLAN_ID(vlan_8021q_hdr));
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return 0;
    }
    /* Validate that we are processing right pkt */
    assert (GET_802_1Q_VLAN_ID(vlan_8021q_hdr) == vlan_intf->vlan_id);
    
    vrf = vlan_intf->vrf;

    vlan_ethernet_hdr_t *vlan_eth_hdr = (vlan_ethernet_hdr_t *)eth_hdr;

    if (ntohs(vlan_eth_hdr->type) == ETH_TYPE_ARP) {

        arp_hdr_t *arp_hdr_in = (arp_hdr_t *)GET_ETHERNET_HDR_PAYLOAD(eth_hdr);

        /* Case 1 : Rmac Interface has recvd ARP B pkt (for anybody, including self) */
            // Action : Over hear and populate ARP cache , goto Case 2
        if (ntohs(arp_hdr_in->op_code) == ARP_BROAD_REQ) {

            arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, vlan_intf);

            /* Case 2 : Rmac Interface has recvd ARP B pkt requesting IP for Rmac interface*/
                // Action : Rmac reply with ARP reply        
            if (vlan_intf->ip_addr == ntohl(arp_hdr_in->dst_ip)) {

                pkt_size_t arp_reply_pkt_size = sizeof(vlan_ethernet_hdr_t) + 
                                                ETH_FCS_SIZE +
                                                (pkt_size_t)sizeof(arp_hdr_t);

                struct rte_mbuf *mbuf2 = dp_pkt_mbuf_get_new(dp_ctx, arp_reply_pkt_size);
                vlan_ethernet_hdr_t *vlan_ethernet_hdr_reply =
                        (vlan_ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf2, 0);
                
                mac_addr_t *reply_src_mac =
                    dp_arp_gateway_reply_src_mac(dp_ctx, &vlan_intf->mac_add);

                vlan_ethernet_hdr_reply->vlan_8021q_hdr.tpid = htons(ETH_TYPE_VLAN_8021Q);
                vlan_ethernet_hdr_reply->vlan_8021q_hdr.tci  = MAKE_TCI(0, 0, vlan_intf->vlan_id);
                l2_prepare_arp_reply_msg((ethernet_hdr_t *)vlan_ethernet_hdr_reply,
                                        &arp_hdr_in->src_mac, 
                                        ntohl(arp_hdr_in->src_ip),
                                        reply_src_mac, 
                                        vlan_intf->ip_addr);

                pkt_mbuf_update_new_hdr_type(mbuf2, ETHERNET_HEADER);
                arp_hdr_t *arp_hdr_reply = (arp_hdr_t *)(GET_ETHERNET_HDR_PAYLOAD(
                                                (ethernet_hdr_t *)vlan_ethernet_hdr_reply));

                pkt_tracer(mbuf2, dp_ctx->dptr, DARP,
                    "Sending ARP Reply [%s : %02x:%02x:%02x:%02x:%02x:%02x] out of Rmac interface %s, vlan %s%s\n",
                    ip_ntop(arp_hdr_reply->dst_ip, (c_string)ip_addr_str),
                    arp_hdr_reply->dst_mac.mac[0],
                    arp_hdr_reply->dst_mac.mac[1],
                    arp_hdr_reply->dst_mac.mac[2],
                    arp_hdr_reply->dst_mac.mac[3],
                    arp_hdr_reply->dst_mac.mac[4],
                    arp_hdr_reply->dst_mac.mac[5],
                    intf->if_name, vlan_intf->if_name,
                    (reply_src_mac == &dp_ctx->anycast_gw_mac) ? " (anycast-gw)" : "");

                dp_intf_t *recv_sw_intf = pkt_mbuf_get_ingress_intf(dp_ctx, mbuf);
                dp_send_pkt_out(dp_ctx, recv_sw_intf, mbuf2, 0);
                pkt_mbuf_dereference(mbuf2);
            }
        }

        /* Case 3 : Rmac Interface has recvd reply packet for itself */
            // populate ARP cache
        else if (ntohs(arp_hdr_in->op_code) == ARP_REPLY &&
                 ntohl(arp_hdr_in->dst_ip) == vlan_intf->ip_addr)
        {
            if (mac_address_compare(arp_hdr_in->dst_mac.mac, vlan_intf->mac_add.mac) || 
                mac_address_compare((unsigned char *)dp_ctx->anycast_gw_mac.mac, 
                                    (unsigned char *)arp_hdr_in->dst_mac.mac))
            {
                arp_learn_from_arp_pkt(dp_ctx, vrf, arp_hdr_in, vlan_intf);
            }
            else
            {
                cprintf ("CTX : %s : Warning : Duplicate IP Address %s Detected for intf %s\n", 
                        dp_ctx->ctx_name,
                        ip_ntop(ntohl(arp_hdr_in->dst_ip), (c_string)ip_addr_str),
                        vlan_intf->if_name);
            }
        }
    }   
    else {

        /* Case 4 : Rmac has recvd ethernet pkt destined to RMAC mac address*/
        // promote to L3
        gen_proto_id_t proto = ntohs(vlan_eth_hdr->type);
        pkt_mbuf_slide(mbuf, -1, 1, sizeof (vlan_ethernet_hdr_t));
        pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
        switch (proto) {
            case ETH_TYPE_IPv4:
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IP_IN_IP);
                break;
            case ETH_TYPE_IPv6:
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IPv6);
                break;
            case ETH_TYPE_MPLS_UC:
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_MPLS_IN_IP);
                break;
            default: 
                assert(0);
        }
        dp_promote_pkt_to_layer3 (dp_ctx, vrf, vlan_intf, mbuf);       
    }

    return 0;
}

static int 
LoopbackInterface_SendPacketOut(dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){
    
    /* black hole the pkt */
    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name);     
    return 0;
}

static int 
NVEInterface_SendPacketOut (dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_size_t pkt_size;
    pkt_mbuf_pvt_data_t *pvt_data;
    unsigned char ipv4_addr_str1[IPV4_ADDR_LEN_STR] = {0};
    unsigned char ipv4_addr_str2[IPV4_ADDR_LEN_STR] = {0};
    
    if (!intf->is_up) {
        pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DERR, 
            "VxLAN Encapsulation : Error : NVE Interface %s is down\n", intf->if_name);
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return -1;
    }

    pvt_data = pkt_mbuf_get_pvt_data(mbuf);

    if (!pvt_data->encap_data) {
        pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DERR, 
            "VxLAN Encapsulation : Error : Pkt Block has no encap data\n");
        DP_INTF_STAT_INC(intf, xmit_pkt_dropped);
        return -1;
    }

    /* We may come here from L2 land, clear the ingress cache interface before
        going to L3 Layer*/
    pkt_mbuf_clear_ingress_intf(mbuf);

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name); 

    vxlan_encapsulate (dp_ctx, mbuf);

 /* Now attach outer IP Hdr and send the pkt*/
    assert (pkt_mbuf_expand_buffer_left (mbuf, sizeof (ip_hdr_t)));
    pkt_mbuf_update_new_hdr_type (mbuf, IP_PROTO_IP_IN_IP);
    ip_hdr_t *ip_hdr = (ip_hdr_t *) pkt_mbuf_get_pkt(mbuf, &pkt_size);
    initialize_ip_hdr (ip_hdr);
    ip_hdr->src_ip = htonl(dp_ctx->rtr_id);
    ip_hdr->dst_ip = htonl(pvt_data->encap_data->u.vxlan.remote_vtep_ip);
    ip_hdr->protocol = IP_PROTO_UDP;
    ip_hdr->total_length = htons(IP_HDR_DEFAULT_SIZE + pkt_size);

    pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL, 
        "VxLAN Encapsulation : Outer IP Hdr Header Attached with Src : %s, Dst %s, Proto = %x\n",
        ip_ntop ( ntohl(ip_hdr->src_ip), ipv4_addr_str1),
        ip_ntop ( ntohl(ip_hdr->dst_ip), ipv4_addr_str2),
        ip_hdr->protocol );

    dp_send_ip_data (dp_ctx, intf->vrf, mbuf);
    DP_INTF_STAT_INC(intf, pkt_sent);
    return 0;    
}

static int
VlanFloodInterface_SendPacketOut(
    dp_ctx_t *dp_ctx,
    dp_intf_t *vfif_intf,
    struct rte_mbuf *mbuf, uint32_t ctx)
{

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), vfif_intf->if_name); 

    dp_intf_t *exempt_intf = pkt_mbuf_get_ingress_intf(dp_ctx, mbuf);

    // Exempt interface can be NULL here, reason : Consider LEAF reacvs 
    // VxLAN encapsulated pkt
    // L2 --> (clear ingress ) L3 --> VxLAN DECAP --> L2 --> (this fn)
    //assert (exempt_intf);

    assert (pkt_mbuf_get_starting_hdr(mbuf) == ETHERNET_HEADER);

    ethernet_hdr_t *eth_hdr = pkt_mbuf_get_ethernet_hdr(mbuf);

    vlan_8021q_hdr_t *vlan_8021q_hdr = is_pkt_vlan_tagged(eth_hdr);
    assert (vlan_8021q_hdr);
    uint16_t vlan_id = (uint16_t)TCI_VID(vlan_8021q_hdr->tci);

    dp_intf_t *vlan_intf  = dp_look_up_interface_by_vlan_id (
                            dp_ctx, vlan_id);

    if (!vlan_intf) return -1;

    dp_VlanPacketFlood (vlan_intf, mbuf, exempt_intf);
    DP_INTF_STAT_INC(vfif_intf, pkt_sent);
    
    return 0;
}

/* Algorithm 
    1. Remove the outer ethernet header if Data layer passed it
    2. Decap the pkt, and remove ipv6 header + SRH header
    3. Underneath must be ipv4 header, if not drop the pkt
    4. Using ipv4 header, lool up vrf.inet.0 fib where vrf is obtained from 
        intf->srv6_data.steered_dt4_vrf
    5. forward the pkt using fib entry.
*/
static int 
SRv6_Xconnect_VRF_SendPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *intf, 
        struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_size_t pkt_size;

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name); 

    /* Step 1: Strip outer ethernet header if the data layer included it */
    if (pkt_mbuf_get_starting_hdr(mbuf) == ETHERNET_HEADER) {
        uint8_t *pkt = pkt_mbuf_get_pkt(mbuf, &pkt_size);
        ethernet_hdr_t *eth_hdr = (ethernet_hdr_t *)pkt;
        uint16_t eth_hdr_size = is_pkt_vlan_tagged(eth_hdr)
            ? (uint16_t)sizeof(vlan_ethernet_hdr_t)
            : (uint16_t)sizeof(ethernet_hdr_t);
        pkt_mbuf_slide(mbuf, -1, 1, eth_hdr_size);
        pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
        pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IPv6);
    }

    /* Step 2: Decapsulate: strip the outer IPv6 header and SRH */
    Srv6_decapsulate(mbuf);

    /* Step 3: Inner payload must be IPv4; drop anything else */
    if (pkt_mbuf_get_starting_hdr(mbuf) != IP_PROTO_IP_IN_IP) {
        pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD | DERR,
            "Pkt:%s SRv6 END.DT4: inner packet is not IPv4, dropping\n", pkt_mbuf_str(mbuf));
        return 0;
    }

    /* Step 4: Resolve the VRF for the IPv4 FIB lookup */
    dp_vrf_t *steered_vrf = dp_look_up_vrf(dp_ctx, ctx);

    if (!steered_vrf) {
        pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD | DERR,
            "Pkt:%s SRv6 END.DT4: no steered VRF configured on interface %s, dropping\n",
            pkt_mbuf_str(mbuf), intf->if_name);
        return 0;
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD | DERR,
        "SRv6 END.DT4: Pkt:%s VRF Context Switched from Default-VRF to VRF:%s\n",
        pkt_mbuf_str(mbuf), steered_vrf->vrf_name);

    if (steered_vrf == dp_ctx->dp_vrf_table[0]) {

        pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD | DERR,
            "SRv6 END.DT4: Pkt:%s Destination VRF:%s cannot be default vrf for VPNv4oSRv6 traffic, pkt dropped\n",
            pkt_mbuf_str(mbuf), steered_vrf->vrf_name);
        return 0;
    }

    /* Step 5: Forward the inner IPv4 packet using the steered VRF FIB */
    layer3_ip_route_pkt(dp_ctx, steered_vrf, NULL, mbuf);
    DP_INTF_STAT_INC(intf, pkt_sent);
    
    return 0;
}

/* This interface is used to steer the MPLS traffic from Default VRF 
    ( ISP Core Side ) to Customer VRF 
    The packet recvd must have already popped out all MPLS Labels and
    top hde of the packet would be IP HDR ( but dont expect )    
    pkt_mbuf_get_starting_hdr () Would return IP_PROTO_IP_IN_IP, because
    we are inferring the top of the pkt SHOULD be IP HDR based on MPLS
    label context ( we land here from LFIB ).

    Algorithm : 
    Route the packet in Customer VRF (intf->steered_vpnv4_vrf)
*/
static int 
MPLS_XConnect_VRF_SendPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *intf, 
        struct rte_mbuf *mbuf, uint32_t ctx){

    char ip_addr_str[IPV4_ADDR_LEN_STR];

    /* Since we are going to lookup next in vrf.inet.0 table by virtue
    of mpls route, it is guaranteed that next hdr in the pkt has to
    be IP Hdr.*/
    pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IP_IN_IP);

    pkt_tracer(mbuf, dp_ctx->dptr, DMPLS_DET | DL3FWD_DET,
        "Pkt:%s Intf:%s\n", pkt_mbuf_str(mbuf), intf->if_name); 

    assert (intf->if_type == DP_INTF_TYPE_MPLS_TO_VRF_STEER);
    
    dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, ctx);

    if (!vrf) return 0;

    DP_INTF_STAT_INC(intf, pkt_recv);
    pkt_tracer(mbuf, dp_ctx->dptr, DMPLS_DET | DL3FWD_DET, 
        "Pkt:%s Context Switched from Def-vrf to VPN VRF %s\n",
        pkt_mbuf_ip(mbuf, ip_addr_str),
	    vrf->vrf_name);

    layer3_ip_route_pkt(dp_ctx, vrf, NULL, mbuf);
    return 0;
}

static int 
MPLS_XConnect_BD_SendPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *intf, 
        struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_size_t pkt_size;

    /* POP-from-MPLS into BD exposes an Ethernet payload (mirror VRF xconnect). */
    pkt_mbuf_update_new_hdr_type(mbuf, ETHERNET_HEADER);

    assert(pkt_mbuf_verify_pkt(mbuf, ETHERNET_HEADER));

    /* BDs are not vlan aware, pkt must not be vlan tagged*/
    ethernet_hdr_t *ethernet_hdr =
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    vlan_8021q_hdr_t *vlan_8021q_hdr = is_pkt_vlan_tagged(ethernet_hdr);
    assert (!vlan_8021q_hdr);

    /* GEt BD */
    dp_intf_t *bd_intf = dp_ctx->intf_table[ctx];

    if (!bd_intf) {

        pkt_tracer(mbuf, dp_ctx->dptr, DERR | DL2FWD,
            "Pkt:%s, No BD exist against ifindex %u, pkt dropped\n", pkt_mbuf_str(mbuf), ctx);
        dp_ctx->pkt_dropped++;
        return 0;
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DMPLS | DL2FWD,
        "MPLS→BD steer: intf %s → BD %s (ctx=%u) size=%u\n",
        intf->if_name, bd_intf->if_name, ctx, (unsigned)pkt_size);

    DP_INTF_STAT_INC(intf, pkt_recv);
    DP_INTF_STAT_INC(bd_intf, pkt_recv);
    // prevent Split-Horizon, SH is the problem if BUM traffic at L2.
    pkt_mbuf_set_ingress_ifindex(mbuf, intf->port_id);
    BD_SendPacketOut(dp_ctx, bd_intf, mbuf, 0);
    return 0;
}

static int 
SRv6_Xconnect_BD_SendPacketOut(
        dp_ctx_t *dp_ctx, 
        dp_intf_t *intf, 
        struct rte_mbuf *mbuf, uint32_t ctx){

    pkt_size_t pkt_size;

    assert(pkt_mbuf_verify_pkt(mbuf, ETHERNET_HEADER));

    /* BDs are not vlan aware, pkt must not be vlan tagged*/
    ethernet_hdr_t *ethernet_hdr =
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    vlan_8021q_hdr_t *vlan_8021q_hdr = is_pkt_vlan_tagged(ethernet_hdr);
    assert (!vlan_8021q_hdr);

    /* GEt BD */
    dp_intf_t *bd_intf = dp_ctx->intf_table[ctx];

    if (!bd_intf) {

        pkt_tracer(mbuf, dp_ctx->dptr, DERR | DL2FWD,
            "Pkt:%s, No BD exist, pkt dropped\n", pkt_mbuf_str(mbuf));
        dp_ctx->pkt_dropped++;
        return 0;
    }
    DP_INTF_STAT_INC(intf, pkt_recv);
    DP_INTF_STAT_INC(bd_intf, pkt_recv);
    // prevent Split-Horizon, SH is the problem if BUM traffic at L2.
    pkt_mbuf_set_ingress_ifindex(mbuf, intf->port_id); 
    BD_SendPacketOut(dp_ctx, bd_intf, mbuf, 0);
    return 0;
}

/* This array is arranged in sequence of these enums : InterfaceType_t */
static SendPacketOut_fptr intf_xmit_cbk[] = 
{
    PhysicalInterface_SendPacketOut, 
    VlanInterface_SendPacketOut,
    GRETunnelInterface_SendPacketOut,
    LoopbackInterface_SendPacketOut,
    VirtualPort_SendPacketOut,
    RmacInterface_SendPacketOut,
    VlanFloodInterface_SendPacketOut,
    NVEInterface_SendPacketOut,
    AC_SendPacketOut,
    BD_SendPacketOut,
    BD_FloodPacketOut,
    BDRmacInterface_SendPacketOut,
    MPLS_XConnect_BD_SendPacketOut,
    MPLS_XConnect_VRF_SendPacketOut,
    /* SRv6 xconnect interfaces are not required since xxonnect interfaces
        represent mere alogorithms, and for SRv6 same is repsresented by
        end point function alone. How ever, we maintain ifindex for these
        interface for unified implementation across control plane / RTM.
    */
    0, /*SRv6_Xconnect_BD_SendPacketOut*/ 
    0, /*SRv6_Xconnect_VRF_SendPacketOut*/
    HostPathInterface_SendPacketOut,
    0,
};


void 
dp_send_pkt_out (dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf, uint32_t ctx) {

    /* Locally generated pkts (ARP/ICMP/etc) may never hit dp_pkt_entry_point. */
    pkt_mbuf_assign_pkt_id(mbuf);

    if (intf->l3_acl_egress) {

        if (access_list_evaluate_mbuf (
            intf->l3_acl_egress.load(std::memory_order_acquire), mbuf) != ACL_PERMIT) 
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD_DET,
                "Egress L3 ACL Denied on intf %s, Pkt %s Dropped\n", 
                intf->if_name, pkt_mbuf_str(mbuf));

            return;
        }

    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD_DET | DL2FWD_DET | DL2SW_DET,
        "Sending out frame %s out of interface %s\n", 
        pkt_mbuf_str(mbuf), intf->if_name);

    (intf_xmit_cbk[intf->if_type])(dp_ctx, intf, mbuf, ctx);
}

/* -------------------------------------------------- */

/* Pkt Reception APIs */

void 
dp_pkt_entry_point(dp_ctx_t *dp_ctx, 
                    dp_vrf_t *vrf,
                    dp_intf_t *interface,
                    struct rte_mbuf *mbuf,
                    uint8_t *raw_pkt)
{

    vlan_id_t vlan_id_to_tag = 0;

    /* Assign unique pkt_id once per datapath insertion (kept on re-entry/clone). */
    pkt_mbuf_assign_pkt_id(mbuf);
  
    if (!interface->is_up){
        return;
    }
    
    if (interface->l3_acl_ingress.load(std::memory_order_acquire)) {

        if (access_list_evaluate_mbuf (
            interface->l3_acl_ingress.load(std::memory_order_acquire), mbuf) != ACL_PERMIT) 
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD_DET,
                "Ingress L3 ACL Denied on intf %s, Pkt %s Dropped\n", 
                interface->if_name, pkt_mbuf_str(mbuf));

            return;
        }

    }

    DP_INTF_STAT_INC(interface, pkt_recv);
    tcp_dump_recv_logger(dp_ctx, interface, mbuf, ETHERNET_HEADER);

    if (l2_frame_recv_qualify_on_interface(dp_ctx,
                                          vrf,
                                          interface, 
                                          mbuf,
                                          &vlan_id_to_tag) == false){
        
        cprintf("Error : L2 Frame Rejected on node %s(%s)\n", 
            dp_ctx->ctx_name, interface->if_name);
            
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DERR, 
            "Pkt : %s : L2 Frame Rejected in Interface %s, qualification Test Failed\n", 
            pkt_mbuf_str(mbuf), interface->if_name);

        return;
    }

    /* Frame is going to be switched. The flow is keyed by the frame as received, so do it
        before the vlan tag is added or removed */
    dp_intf_t *ac_intf = DP_INTF_PTR_LOAD(interface->ac_intf);

    if (ac_intf) {

        pkt_mbuf_set_ingress_intf(mbuf, ac_intf);
        bd_ac_recv_pkt(dp_ctx, ac_intf, mbuf);
        return;
    }

    pkt_mbuf_set_ingress_intf(mbuf, interface);

    if ((interface->switchport &&
            interface->l2_mode != DP_LAN_MODE_NONE)) {

        if (vlan_id_to_tag) {
           
            tag_pkt_with_vlan_id (mbuf, vlan_id_to_tag);
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD, "Pkt : %s : Tagged with VLAN ID %d\n", 
                pkt_mbuf_str(mbuf), vlan_id_to_tag);
        }

        if (vlan_id_to_tag == 0) {

            /* We did not tag the pkt because pkt was already tagged.*/
            vlan_8021q_hdr_t *vlan_8021q_hdr;

            assert ((vlan_8021q_hdr = 
                is_pkt_vlan_tagged ((ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, NULL))));

            vlan_id_to_tag = (vlan_id_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr);
        }

        l2_switch_recv_frame(dp_ctx,
                    vlan_id_to_tag,
                    interface, 
                    mbuf);
    }

    /* If packet is Recvd on GRE interface and pkt is vlan tagged, 
        it means GRE is being used for VLAN extension */
    else if (interface->if_type == DP_INTF_TYPE_GRE_TUNNEL &&
                is_pkt_vlan_tagged (pkt_mbuf_get_ethernet_hdr(mbuf))) {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD, "Pkt : %s : Being recieved on GRE Interface %s\n", 
            pkt_mbuf_str(mbuf), interface->if_name);  

        dp_pkt_entry_point (dp_ctx, interface->virtual_port->vrf,
                            interface->virtual_port, 
                            mbuf, 0);
    }

    else if (interface->ip_addr){

        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD, 
            "Pkt : %s : Recvd on L3 Interface %s, being protmoted to L2 Switching\n", 
            pkt_mbuf_str(mbuf), interface->if_name);
            
        promote_pkt_to_layer2(dp_ctx, interface->vrf, interface, mbuf);
    }

    else {
        /* We dont know what to do with the pkt*/
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DERR, 
            "Pkt : %s : pkt dropped, Unknown pkt recvd on Interface %s\n", 
            pkt_mbuf_str(mbuf), interface->if_name);
        DP_INTF_STAT_INC(interface, recvd_pkt_dropped);
    }
}

/* This fn is a data path thread which is NON DPDK (share same CPU as control
    plane.)*/
extern void
dp_pkt_recvr_job_cbk (event_dispatcher_t *ev_dis, void *pkt, uint32_t pkt_size){

    dp_ctx_t *dp_ctx;
    uint8_t *pkt_start;
    struct rte_mbuf *mbuf;
	dp_intf_t *recv_intf;

	ev_dis_pkt_data_t *ev_dis_pkt_data  = 
			(ev_dis_pkt_data_t *)task_get_next_pkt(ev_dis, &pkt_size);

	if(!ev_dis_pkt_data) {
		return;
	}

    dp_ctx = (dp_ctx_t *)(ev_dis->app_data);

	for ( ; ev_dis_pkt_data; 
			ev_dis_pkt_data = (ev_dis_pkt_data_t *) task_get_next_pkt(ev_dis, &pkt_size)) {

        recv_intf = dp_ctx->intf_table[ev_dis_pkt_data->ifindex];
        assert(recv_intf);

		pkt_start = (uint8_t *)ev_dis_pkt_data->pkt;		

        /* Socket lift the packet without Ethernet FCS. To compensate, pretend
            that we have FCS in the end of ethernet pkt*/
        mbuf = PKT_MBUF_WRAP(
                    dp_ctx->mbuf_pools[0], /* default Mem-pool as it is Non DPDK mode flow */
                    pkt_start,
                    ev_dis_pkt_data->pkt_size + (LinuxRtr ? ETH_FCS_SIZE : 0));
    
        pkt_mbuf_update_new_hdr_type(mbuf, ETHERNET_HEADER);

		dp_pkt_entry_point(dp_ctx, recv_intf->vrf,
                    recv_intf, 
                    mbuf, pkt_start);

        pkt_mbuf_dereference(mbuf);
        XFREE (ev_dis_pkt_data->pkt);
		XFREE (ev_dis_pkt_data);
		ev_dis_pkt_data = NULL;
	}
}

int
send_pkt_flood(dp_ctx_t *dp_ctx, 
               dp_intf_t *exempted_intf, 
               struct rte_mbuf *mbuf) {

    dp_intf_t *intf; 

    DP_FOR_ALL_INTF(dp_ctx, intf) {

        if (intf == exempted_intf) {
            continue;
        }
        dp_send_pkt_out(dp_ctx, intf, mbuf, (uint32_t)0);

    } DP_FOR_ALL_INTF_END;
    
    return 0;
}

void dp_pkt_xmit_intf_job_cbk(event_dispatcher_t *ev_dis,
                              void *pkt, uint32_t pkt_size)
{

    dp_intf_t *dp_intf;
    struct rte_mbuf *mbuf;

    dp_ctx_t *dp_ctx = (dp_ctx_t *)ev_dis->app_data;

    ev_dis_pkt_data_t *ev_dis_pkt_data =
        (ev_dis_pkt_data_t *)task_get_next_pkt(ev_dis, &pkt_size);

    if (!ev_dis_pkt_data) return;
    
    for (; ev_dis_pkt_data;
         ev_dis_pkt_data = (ev_dis_pkt_data_t *)task_get_next_pkt(ev_dis, &pkt_size))
    {
        dp_intf = dp_ctx->intf_table[ev_dis_pkt_data->ifindex];
        mbuf = (struct rte_mbuf *)ev_dis_pkt_data->pkt;

        if (!dp_intf)
        {
            pkt_mbuf_dereference(mbuf);
            free(ev_dis_pkt_data);
            continue;
        }
        dp_send_pkt_out(dp_ctx, dp_intf, mbuf, (uint32_t)0);
        pkt_mbuf_dereference(mbuf);
        free(ev_dis_pkt_data);
    }
}

void 
dp_uapi_xmit_pkt(dp_ctx_t *dp_ctx, uint32_t ifindex, struct rte_mbuf *mbuf) {

    ev_dis_pkt_data_t *ev_dis_pkt_data = (ev_dis_pkt_data_t *)
        calloc(1, sizeof(ev_dis_pkt_data_t));

    ev_dis_pkt_data->ifindex = ifindex;

    ev_dis_pkt_data->pkt = (unsigned char *)mbuf;

    pkt_mbuf_ref_inc(mbuf);

    pkt_q_enqueue(EV_DP(dp_ctx),
                  &dp_ctx->cp_to_dp_xmit_intf_pkt_q,
                  (char *)ev_dis_pkt_data, sizeof(ev_dis_pkt_data_t));
}

/*================== LinuxInterface ========================*/

/*  Start a single thread which will listen on all interfaces for the 
    Raw packet in infinite loop. Use select ( ) to multiplex on all interface
    sockets. When pkt is recvd successfully, create a new mbuf
    structure and post the packet using dp_pkt_entry_point( ) */

static bool listener_running = false;
static pthread_t listener_thread;
static char buffer[2048];

static void* 
linux_listener_thread(void* arg) {

    int sock_fd;
    int nfds;
    int poll_idx;
    dp_intf_t *dp_intf;
    struct rte_mbuf *mbuf;
    ev_dis_pkt_data_t *ev_dis_pkt_data;
    struct pollfd pollfds[DP_MAX_INTF];
    dp_intf_t *poll_intfs[DP_MAX_INTF];

    dp_ctx_t *dp_ctx = (dp_ctx_t *)arg;

    /* Early exit if no interfaces are registered */
    bool has_intf = false;
    for (int _i = 0; _i < DP_MAX_INTF && !has_intf; _i++) {
        if (dp_ctx->intf_table[_i]) has_intf = true;
    }
    if (!has_intf) return NULL;

    while (listener_running) {

        nfds = 0;

        for (int _i = 0; _i < DP_MAX_INTF; _i++) {
            dp_intf = dp_ctx->intf_table[_i];
            if (!dp_intf) continue;
            sock_fd = dp_intf->LinuxRtr_sockfd;
            if (sock_fd <= 0) continue;

            pollfds[nfds].fd = sock_fd;
            pollfds[nfds].events = POLLIN;
            pollfds[nfds].revents = 0;
            poll_intfs[nfds] = dp_intf;
            nfds++;
        }

        if (!nfds) {
            usleep(100000);
            continue;
        }

        if (poll(pollfds, nfds, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (poll_idx = 0; poll_idx < nfds; poll_idx++) {

            if (!(pollfds[poll_idx].revents & POLLIN))
                continue;

            dp_intf = poll_intfs[poll_idx];
            sock_fd = pollfds[poll_idx].fd;

                struct sockaddr_ll from_addr;
                socklen_t from_len = sizeof(from_addr);

                ssize_t bytes_received = recvfrom(sock_fd,
                        buffer,
                        sizeof(buffer), 0,
                        (struct sockaddr*)&from_addr, &from_len);

                if (bytes_received <= 0) continue;

                ev_dis_pkt_data = (ev_dis_pkt_data_t *)XCALLOC2(0, 1, ev_dis_pkt_data_t);
                ev_dis_pkt_data->ifindex = dp_intf->port_id;
                ev_dis_pkt_data->pkt = (unsigned char *)XCALLOC_BUFF(0, bytes_received);
                memcpy(ev_dis_pkt_data->pkt, buffer, bytes_received);
                ev_dis_pkt_data->pkt_size = bytes_received;

                pkt_q_enqueue(EV_DP(dp_ctx),
                              DP_PKT_Q(dp_ctx),
                              (char *)ev_dis_pkt_data,
                              sizeof(ev_dis_pkt_data_t));
        }
    }

    return NULL;
}

void
Linux_listen_interfaces (dp_ctx_t *dp_ctx) {
    
    dp_intf_t *dp_intf;

    if (listener_running) {
        return;
    }

    for (int _i = 0; _i < DP_MAX_INTF; _i++) {

        dp_intf = dp_ctx->intf_table[_i];
        if (!dp_intf) continue;

        if (dp_intf->if_type != DP_INTF_TYPE_PHY) continue;

        dp_intf->LinuxRtr_sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex = dp_intf->port_id;
        
        if (bind(dp_intf->LinuxRtr_sockfd,
                (struct sockaddr*)&sll, sizeof(sll)) < 0) {

            cprintf ("%s : Error : Failed to bind socket : "
                     "if-name : %s , errno : %s\n",
                      __FUNCTION__, dp_intf->if_name, strerror(errno));
            close(dp_intf->LinuxRtr_sockfd);
            dp_intf->LinuxRtr_sockfd = 0;
        }
    }

    listener_running = true;

    if (listener_running) {
        pthread_create(&listener_thread, 
                       NULL, 
                       linux_listener_thread, dp_ctx);
    }
}

/* ================== DPDK CPU port mapping ========================*/
/* NUMA topology helpers live in libs/Numa/Numa.h */

#define MAX_PORTS_PER_CPU   16

typedef struct cpu_port_map_ {

    uint8_t  cpu_id;
    uint8_t  numa_node_id;
    uint16_t port_ids[MAX_PORTS_PER_CPU];
    uint8_t  port_count;

} cpu_port_map_t;

typedef struct numa_cpu_info_ {

    uint8_t cpu_ids[MAX_CPUS_PER_NUMA];
    uint8_t cpu_count;

} numa_cpu_info_t;

/*
 * Build a mapping of CPU -> assigned port IDs.
 *
 * Algorithm:
 *   1. Discover NUMA topology: which CPUs sit on which NUMA node.
 *   2. Exclude core 0 (reserved for control plane) from port assignment.
 *      On a single-core machine, core 0 is kept as a fallback since there
 *      is no other core available.
 *   3. For every physical port, look up its NUMA node.
 *   4. Assign the port to the least-loaded CPU on that NUMA node
 *      (fewest ports so far), guaranteeing uniform distribution.
 *   5. Return the resulting cpu_port_map_t array (caller must free it).
 *
 * Out-params:
 *   map_count_out  – number of entries in the returned array (one per CPU
 *                    that has at least one port assigned).
 *
 * Returns NULL on allocation failure or when there are no physical ports.
 */
cpu_port_map_t *
Linux_dpdk_build_cpu_port_map(dp_ctx_t *dp_ctx, uint8_t *map_count_out) {

    *map_count_out = 0;

    /* ---- 1. Discover NUMA topology ---- */
    uint8_t numa_count = system_get_max_numa_node_count();
    if (numa_count == 0) return NULL;

    numa_cpu_info_t *numa_info =
        (numa_cpu_info_t *)calloc(numa_count, sizeof(numa_cpu_info_t));
    if (!numa_info) return NULL;

    for (uint8_t n = 0; n < numa_count; n++) {
        uint8_t cpus[MAX_CPUS_PER_NUMA];
        numa_info[n].cpu_count =
            system_get_cpus_per_numa_nodes(n, cpus);
        memcpy(numa_info[n].cpu_ids, cpus, numa_info[n].cpu_count);
    }

    /* ---- 2. Count total CPUs to size the output map ---- */
    uint16_t total_cpus = 0;
    for (uint8_t n = 0; n < numa_count; n++)
        total_cpus += numa_info[n].cpu_count;

    if (total_cpus == 0) { free(numa_info); return NULL; }

    /* Reserve core 0 for control plane unless this is a single-core machine */
    if (total_cpus > 1) {
        for (uint8_t n = 0; n < numa_count; n++) {
            numa_cpu_info_t *ni = &numa_info[n];
            for (uint8_t c = 0; c < ni->cpu_count; c++) {
                if (ni->cpu_ids[c] == 0) {
                    memmove(&ni->cpu_ids[c], &ni->cpu_ids[c + 1],
                            (ni->cpu_count - c - 1) * sizeof(ni->cpu_ids[0]));
                    ni->cpu_count--;
                    total_cpus--;
                    break;
                }
            }
        }
        if (total_cpus == 0) { free(numa_info); return NULL; }
    }

    cpu_port_map_t *map =
        (cpu_port_map_t *)calloc(total_cpus, sizeof(cpu_port_map_t));
    if (!map) { free(numa_info); return NULL; }

    /* Pre-fill CPU IDs and their NUMA node into the map */
    uint16_t idx = 0;
    for (uint8_t n = 0; n < numa_count; n++) {
        for (uint8_t c = 0; c < numa_info[n].cpu_count; c++) {
            map[idx].cpu_id = numa_info[n].cpu_ids[c];
            map[idx].numa_node_id = n;
            map[idx].port_count = 0;
            idx++;
        }
    }

    /* Build a fast cpu_id -> map index lookup (sparse, indexed by cpu_id) */
    uint8_t max_cpu_id = 0;
    for (uint16_t i = 0; i < total_cpus; i++) {
        if (map[i].cpu_id > max_cpu_id) max_cpu_id = map[i].cpu_id;
    }
    uint16_t *cpu_to_map_idx =
        (uint16_t *)calloc(max_cpu_id + 1, sizeof(uint16_t));
    if (!cpu_to_map_idx) { free(numa_info); free(map); return NULL; }
    for (uint16_t i = 0; i < total_cpus; i++)
        cpu_to_map_idx[map[i].cpu_id] = i;

    /* ---- 3. Assign each physical port to the least-loaded CPU on its NUMA node ---- */
    for (int _i = 0; _i < DP_MAX_INTF; _i++) {

        dp_intf_t *dp_intf = dp_ctx->intf_table[_i];
        if (!dp_intf) continue;

        if (dp_intf->if_type != DP_INTF_TYPE_PHY)
            continue;

        uint8_t port_numa = system_port_get_numa_node(dp_intf->port_id);
        if (port_numa >= numa_count) continue;

        numa_cpu_info_t *ni = &numa_info[port_numa];
        if (ni->cpu_count == 0) continue;

        /* Pick the CPU on this NUMA node that currently has the fewest ports */
        uint16_t best_mi = cpu_to_map_idx[ni->cpu_ids[0]];
        for (uint8_t c = 1; c < ni->cpu_count; c++) {
            uint16_t candidate = cpu_to_map_idx[ni->cpu_ids[c]];
            if (map[candidate].port_count < map[best_mi].port_count)
                best_mi = candidate;
        }

        if (map[best_mi].port_count < MAX_PORTS_PER_CPU) {
            map[best_mi].port_ids[map[best_mi].port_count] = dp_intf->port_id;
            map[best_mi].port_count++;
        }
    }
    free(cpu_to_map_idx);
    free(numa_info);

    /* ---- 4. Compact: keep only CPUs that have ports assigned ---- */
    uint8_t used = 0;
    for (uint16_t i = 0; i < total_cpus; i++) {
        if (map[i].port_count > 0) {
            if (i != used)
                map[used] = map[i];
            used++;
        }
    }

    *map_count_out = used;
    return map;  /* caller frees with free() */
}

#define BURST_SIZE 32

typedef struct datapath_pkt_entry_thread_data_ {

    uint8_t n_ports;
    dp_intf_t **ports_array;
    struct rte_mempool *mempool;

} datapath_pkt_entry_thread_data_t;

static void *
dpdk_dp_pkt_entry_thread_function(void *arg){

    uint8_t p;
    uint16_t nb_rx, i;
    dp_intf_t *dp_intf;
    struct rte_mbuf *mbuf;
    struct rte_ether_hdr *eth;
    
    datapath_pkt_entry_thread_data_t *th_data = 
        (datapath_pkt_entry_thread_data_t *)arg;
    
    struct rte_mbuf *bufs[BURST_SIZE];

    while (1) {

        for (p = 0; p < th_data->n_ports; p++) {

            dp_intf = th_data->ports_array[p];

            for (uint16_t q_id = 0; q_id < dp_intf->dpdk_max_rx_queues; q_id++) {

                nb_rx = rte_eth_rx_burst(
                            dp_intf->port_id - 1, 
                            q_id,
                            bufs, BURST_SIZE);
                
                if (unlikely(nb_rx == 0)) continue;

                /* Now process the Burst of packets */
                for (i = 0; i < nb_rx; i++) {
                    
                    mbuf = bufs[i];
                    /* DPDK lift the packet without Ethernet FCS. 
                    To compensate, pretend that we have FCS in the end of 
                    ethernet pkt */
                    pkt_mbuf_slide (mbuf, 1, 1, ETH_FCS_SIZE);
                    pkt_mbuf_update_new_hdr_type (mbuf, ETHERNET_HEADER);
                    /* Fresh ingress: drop any stale priv from a recycled mbuf. */
                    pkt_mbuf_set_pkt_id(mbuf, 0);
                    pkt_mbuf_clear_ingress_intf(mbuf);
                    dp_pkt_entry_point (dp_intf->dp_ctx, dp_intf->vrf, dp_intf, mbuf, 0);
                    pkt_mbuf_dereference(mbuf);
                }
            }
        }
    }
}

void
DPDK_PollInterfaces(dp_ctx_t *dp_ctx) {

    dp_intf_t *dp_intf;
    cpu_set_t cpu_set;
    char thread_name[32];
    cpu_port_map_t *entry;
    uint8_t map_count = 0;
    pthread_attr_t thread_attr;
    datapath_pkt_entry_thread_data_t *th_data;

    cpu_port_map_t *map = Linux_dpdk_build_cpu_port_map(dp_ctx, &map_count);

    if (!map || map_count == 0) return;

    for (uint8_t i = 0; i < map_count; i++) {

        entry = &map[i];

        cprintf("NUMA %u : CPU %u  ->  port IDs: ",
               entry->numa_node_id, entry->cpu_id);

        for (uint8_t p = 0; p < entry->port_count; p++) {
            cprintf("%u%s", entry->port_ids[p],
                   (p + 1 < entry->port_count) ? ", " : "");
        }
        cprintf("\n");
    }

    pthread_attr_init(&thread_attr);
    pthread_attr_setdetachstate(&thread_attr, PTHREAD_CREATE_DETACHED);
    
    for (uint8_t i = 0; i < map_count; i++) {

        entry = &map[i];
        
        pthread_t *dp_thread = (pthread_t *)calloc (1, sizeof (pthread_t));
        CPU_ZERO(&cpu_set);
        CPU_SET(entry->cpu_id, &cpu_set);

        pthread_attr_setaffinity_np(&thread_attr, sizeof(cpu_set_t), &cpu_set);

        th_data = (datapath_pkt_entry_thread_data_t *)
                    calloc (1, sizeof (datapath_pkt_entry_thread_data_t));
        th_data->n_ports = entry->port_count;
        th_data->ports_array = (dp_intf_t **)
                    calloc (entry->port_count, sizeof (dp_intf_t *));

        for (uint8_t p = 0; p < entry->port_count; p++) {

            /* Note : map contains the exact port id which are used in data-path*/
            dp_intf = dp_ctx->intf_table[entry->port_ids[p]];
            assert(dp_intf);
            th_data->ports_array[p] = dp_intf;
        }

        th_data->mempool = dp_ctx->mbuf_pools[entry->numa_node_id];

        memset (thread_name, 0, sizeof (thread_name));
        snprintf (thread_name, sizeof (thread_name), "DPDK-C-%u", entry->cpu_id);
        pthread_create(dp_thread, &thread_attr, 
                dpdk_dp_pkt_entry_thread_function, (void *)th_data);
        pthread_setname_np(*dp_thread, (const char *)thread_name);
    }

    free(map);
}

void
DPDK_PollInterfaces_load_balancing (dp_ctx_t *dp_ctx) {

    
}

/* Initialize spinlocks per Tx Queue */
static void 
dp_init_tx_q_spinlocks (dp_intf_t *dp_intf,
                        int port_numa_node, 
                        uint16_t max_tx_queues) {

    uint16_t i;
    assert (dp_intf->tx_q_spinlock == NULL);

    /* Allocate an Array */
    dp_intf->tx_q_spinlock = (rte_spinlock_t **)rte_calloc_socket(
                    NULL,  
                    max_tx_queues, 
                    sizeof (rte_spinlock_t *),
                    RTE_CACHE_LINE_SIZE, port_numa_node);

    assert (dp_intf->tx_q_spinlock);

    /* Now allocate actual spinlocks*/
    for (i = 0; i <  max_tx_queues; i++) {

        dp_intf->tx_q_spinlock[i] = (rte_spinlock_t *)rte_malloc_socket(
                    NULL,
                    sizeof (rte_spinlock_t ),
                    RTE_CACHE_LINE_SIZE, port_numa_node);
        
        assert (dp_intf->tx_q_spinlock[i]);
        rte_spinlock_init(dp_intf->tx_q_spinlock[i]);
    }
}

/*
 * dpdk_port_configure - Initialize and start a single DPDK-managed Ethernet port.
 *
 * Follows the standard DPDK port initialization lifecycle:
 *   1. Validate port existence
 *   2. Query hardware capabilities (max queues, offloads, etc.)
 *   3. Configure the device with the desired number of RX/TX queues
 *   4. Clamp descriptor ring sizes to hardware-supported values
 *   5. Resolve NUMA node affinity for memory allocation
 *   6. Allocate RX queues (each backed by the shared mbuf_pool)
 *   7. Allocate TX queues
 *   8. Start the device (NIC begins receiving/transmitting)
 *   9. Enable promiscuous mode so all wire traffic is visible
 *
 * @dp_intf   : datapath interface object (used for logging)
 * @port_id   : DPDK port identifier
 * @mbuf_pool : pre-allocated packet buffer pool shared across all RX queues
 */
static void 
dpdk_port_configure(dp_intf_t *dp_intf,
                    uint16_t port_id, 
                    struct rte_mempool *mbuf_pool) {

    int rc;
    uint16_t port_numa_node;
    uint16_t nb_rxd = RX_RING_SIZE;
    uint16_t nb_txd = TX_RING_SIZE;
    struct rte_eth_conf port_conf;
    struct rte_eth_dev_info dev_info;

    assert (mbuf_pool);

    cprintf ("%s: Configuring NIC:%s(%u) ...\n",  __FUNCTION__, dp_intf->if_name, port_id);

    /* Step 1: Sanity check — confirm port_id maps to a recognized DPDK device */
    assert (rte_eth_dev_is_valid_port(port_id));

    /* Zero-initialize configs; a zeroed port_conf selects driver defaults
       (no RSS, no offloads, no VLAN filtering) */
    memset (&port_conf, 0, sizeof(port_conf));
    memset (&dev_info, 0, sizeof(dev_info));

    /* Step 2: Query NIC/driver capabilities — we need max_rx_queues and
       max_tx_queues to know how many queues the hardware supports */
    rte_eth_dev_info_get(port_id, &dev_info);

    /* Step 3: Device-level configuration. Tells the driver how many RX/TX
       queues to allocate (we request the hardware maximum) and applies
       the global port settings from port_conf. Must be called before any
       queue setup. Transitions port state: UNUSED -> CONFIGURED */
    rc = rte_eth_dev_configure(port_id, 
                            dev_info.max_rx_queues, 
                            dev_info.max_tx_queues, &port_conf);
    assert (!rc);

    dp_intf->dpdk_max_rx_queues = dev_info.max_rx_queues;
    dp_intf->dpdk_max_tx_queues = dev_info.max_tx_queues;

    /* Step 4: The requested ring sizes (RX_RING_SIZE / TX_RING_SIZE) may
       not be exactly supported by the hardware. This call clamps nb_rxd
       and nb_txd to the nearest valid values the driver accepts */
    rc = rte_eth_dev_adjust_nb_rx_tx_desc(port_id, &nb_rxd, &nb_txd);
    assert(!rc);
    cprintf ("Intf : %s, Rx Ring Size : %u, Tx Ring Size : %u\n", 
        dp_intf->if_name, nb_rxd, nb_txd);

    /* Step 5: Determine NUMA node the NIC is attached to. Allocating ring
       buffers on the same NUMA node avoids expensive cross-socket memory
       access. Falls back to node 0 if the socket cannot be determined */
    int socket_id = rte_eth_dev_socket_id(port_id);
    port_numa_node = socket_id < 0 ? 0 : socket_id;

    /* Step 6: Set up all RX queues. Each queue gets a descriptor ring of
       nb_rxd entries on the port's NUMA node. The mbuf_pool supplies
       packet buffers where the NIC will DMA incoming frames */
    for (int i = 0; i < dev_info.max_rx_queues; i++)
    {
        rc = rte_eth_rx_queue_setup(port_id, i, nb_rxd,
                                    port_numa_node, 
                                    NULL, mbuf_pool);
        assert(!rc);
    }

    /* Step 7: Set up all TX queues. Same NUMA-aware allocation, but no
       mbuf_pool is needed — the application provides mbufs at send time */
    for (int i = 0; i < dev_info.max_tx_queues; i++)
    {
        rc = rte_eth_tx_queue_setup(port_id, i, nb_txd,
                                    port_numa_node, 
                                    NULL);
        assert(!rc);
    }

    dp_init_tx_q_spinlocks (dp_intf,
                            port_numa_node, 
                            dev_info.max_tx_queues);

    /* Step 8: Start the device. Programs the hardware with all queue and
       config info from above. After this the NIC is live — it can receive
       and transmit packets. Transitions port state: CONFIGURED -> STARTED */
    rc = rte_eth_dev_start(port_id);
    assert(!rc);

    /* Step 9: Enable promiscuous mode — NIC accepts all packets on the
       wire, not just those matching its MAC address. Required for a
       TCP/IP stack that may handle traffic for multiple addresses,
       perform bridging, or need full wire visibility for debugging */
    rc = rte_eth_promiscuous_enable(port_id);
    assert(!rc);
}

void
DPDK_ConfigureInterfaces(dp_ctx_t *dp_ctx) {

    dp_intf_t *dp_intf;

    uint16_t port_cnt = 0;

    for (int _i = 0; _i < DP_MAX_INTF; _i++) {
        if (dp_ctx->intf_table[_i]) port_cnt++;
    }

    if (!port_cnt) return;

    for (int _i = 0; _i < DP_MAX_INTF; _i++) {

        dp_intf = dp_ctx->intf_table[_i];
        if (!dp_intf) continue;

        if (dp_intf->if_type != DP_INTF_TYPE_PHY) continue;

        uint16_t dpdk_port_id = dp_intf_get_dpdk_port_id(dp_intf);
        int socket_id = rte_eth_dev_socket_id(dpdk_port_id);
        uint16_t port_numa_node = socket_id < 0 ? 0 : socket_id;

        dpdk_port_configure(dp_intf, dpdk_port_id,
            dp_ctx->mbuf_pools[port_numa_node]);
    }
}

