#include <assert.h>
#include "../../dp_ctx.h"
#include "../../Interface/dp_intf.h"
#include "../../Interface/dp_intf_store.h"
#include "../../Vrfs/dp_vrf.h"
#include "../../../libs/pkt-block/pkt_mbuf.h"
#include "../../../libs/common/l2_hdrs.h"
#include "ipv4-l2fwd.h"
#include "../arp/arp.h"
#include "../../../libs/Tracer/tracer.h"
#include "../../dp_utils.h"
#include "../../dp_uapi.h"
#include "../../classifier/pkt_classifier.h"
#include "../../Layer3/layer3.h"
#include "../../../libs/common/mpls_lstack.h"

extern void
dp_promote_pkt_to_layer3(dp_ctx_t *dp_ctx,
                      dp_vrf_t *vrf,
                      dp_intf_t *interface, 
                      struct rte_mbuf *mbuf);

extern void
cp_punt_pkt_from_layer2_to_layer5(
					  void *node,
					  uint32_t recv_intf_ifindex,
        			  struct rte_mbuf *mbuf,
					  gen_proto_id_t hdr_code);
                  
static void
l2_forward_ip_packet(dp_ctx_t *dp_ctx, 
                     dp_vrf_t *vrf,
                     uint32_t next_hop_ip,
                     dp_intf_t *oif,
                     struct rte_mbuf *mbuf)
{
    bool is_tagged = false;
    pkt_size_t pkt_size;
    ethernet_hdr_t *ethernet_hdr;
    arp_entry_t * arp_entry = NULL;
    byte next_hop_ip_str[IPV4_ADDR_LEN_STR];

    ethernet_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
    
    pkt_size_t ethernet_payload_size = 
        pkt_size - sizeof(ethernet_hdr_t) - ETH_FCS_SIZE;

    /* Handling L2 forwarding for any payload other than ipv4. Simply,
        encap the pkt within ethernet hdr with dst mac as broadcast mac */
    if (ethernet_hdr->type != htons(ETH_TYPE_IPv4) && 
        ethernet_hdr->type != htons(ETH_TYPE_MPLS_UC)) {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD_DET,
            "L2 fwd: non-IP/MPLS ethertype 0x%x → broadcast out %s\n",
            ntohs(ethernet_hdr->type), oif ? oif->if_name : "-");

        layer2_fill_with_broadcast_mac (ethernet_hdr->dst_mac.mac);
        memcpy(ethernet_hdr->src_mac.mac, oif->mac_add.mac, MAC_ADDR_SIZE);

        if (oif->if_type == DP_INTF_TYPE_VLAN) {
            is_tagged = true;
            tag_pkt_with_vlan_id(mbuf, oif->vlan_id);      
        }

        ethernet_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
        ethernet_payload_size = pkt_size -  \
            (is_tagged ? sizeof(vlan_ethernet_hdr_t) : sizeof(ethernet_hdr_t)) - ETH_FCS_SIZE;
        SET_COMMON_ETH_FCS(ethernet_hdr, ethernet_payload_size, 0);
        dp_send_pkt_out(dp_ctx, oif, mbuf, 0);
        return;
    }

    ip_ntop(next_hop_ip, (c_string)next_hop_ip_str);

    if(oif) {

        /* L3 has resolved the nexthop; L2-forward out of oif. */
        arp_entry = arp_table_lookup(vrf->arp_table, next_hop_ip);

        if (!arp_entry || arp_entry_sane(arp_entry)) {

            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD, 
                "VRF %s: Nexthop : %s : ARP not yet resolved, posting ARP_RESOLVE job\n",
                vrf->vrf_name, next_hop_ip_str);
            /*
             * ARP not yet resolved (or pending).  Post an ARP_RESOLVE job to
             * dp_ev_dis.  dp_ev_dis will:
             *  1. Create the sane entry.
             *  2. Send an ARP broadcast request.
             * The packet is black holed, it is not queued by design.
             */
            dp_post_arp_resolve_job(dp_ctx, vrf, oif->port_id,
                                    next_hop_ip);
            return;
        }

        goto l2_frame_prepare;
    }
   
    /* if outgoing_intf is NULL, then two cases possible : 
       1. L2 has to forward the frame to self(destination is local interface ip address
        including loopback address)
       2. L2 has to forward the frame to machine on local connected subnet*/

    /*case 1 */
    
    oif = dp_intf_get_matching_subnet_interface(dp_ctx, vrf, next_hop_ip);
   
    /*If the destination IP address do not match any local subnet Nor
     * is it a self loopback address*/
    if(!oif && (next_hop_ip != dp_ctx->rtr_id)) {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DERR,
            "Error : Local matching subnet for IP:%s could not be found\n",
                    next_hop_ip_str);
        return;
    }

    /*if the destination ip address is exact match to local interface
     * ip address*/
    if (oif && (next_hop_ip == oif->ip_addr)) {
        /*send to self*/

        memset(ethernet_hdr->src_mac.mac, 0, MAC_ADDR_SIZE);
        memcpy(ethernet_hdr->dst_mac.mac, oif->mac_add.mac, MAC_ADDR_SIZE);
        SET_COMMON_ETH_FCS(ethernet_hdr, ethernet_payload_size, 0);
        dp_pkt_entry_point(dp_ctx,oif->vrf, oif, mbuf, 0);
        return;
    }

    /*If the destination ip address is exact match to self loopback address, 
     * rebounce the pkt to Network Layer again*/
    if(next_hop_ip == dp_ctx->rtr_id) {

        pkt_mbuf_slide(mbuf, -1, 1, (uint16_t)sizeof(ethernet_hdr_t));
        pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
        pkt_mbuf_update_new_hdr_type (mbuf, IP_PROTO_IP_IN_IP);
        dp_promote_pkt_to_layer3(dp_ctx, vrf, 0, mbuf);
        return;
    }

    arp_entry = arp_table_lookup(vrf->arp_table, next_hop_ip);

    if ((!arp_entry || arp_entry_sane(arp_entry))) {
        /* ARP not yet resolved — post resolve job to dp_ev_dis. The packet
         * is black holed, it is not queued by design. */
        dp_post_arp_resolve_job(dp_ctx, vrf,
                                oif ? oif->port_id : 0,
                                next_hop_ip);
        return;
    }

    l2_frame_prepare:
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD_DET,
            "L2 fwd: ARP hit nh %s oif %s ethertype 0x%x → xmit\n",
            next_hop_ip_str, oif->if_name, ntohs(ethernet_hdr->type));

        memcpy(ethernet_hdr->dst_mac.mac, arp_entry->mac_addr.mac, MAC_ADDR_SIZE);
        memcpy(ethernet_hdr->src_mac.mac, oif->mac_add.mac, MAC_ADDR_SIZE);

        if (oif->if_type == DP_INTF_TYPE_VLAN) {
            is_tagged = true;
            tag_pkt_with_vlan_id(mbuf, oif->vlan_id);      
        }

        ethernet_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
        ethernet_payload_size = pkt_size -  \
            (is_tagged ? sizeof(vlan_ethernet_hdr_t) : sizeof(ethernet_hdr_t)) - ETH_FCS_SIZE;
        SET_COMMON_ETH_FCS(ethernet_hdr, ethernet_payload_size, 0);
        dp_send_pkt_out(dp_ctx, oif, mbuf, 0);
        arp_entry_touch(arp_entry);  /* cheap timestamp store; timer checks this */
        return;      
}

/* An API to be used by Layer 3 or higher to push the pkt
 * down the TCP IP Stack to L2. Note that, though most of the time
 * this API shall be used by L3, but any Higher Layer API can use
 * this API. For example, An application can run directly on L2 bypassing
 * L3 altogether.*/
void dp_demote_pkt_to_layer2(dp_ctx_t *dp_ctx,
                          dp_vrf_t *vrf,
                          uint32_t next_hop_ip,
                          dp_intf_t *oif,
                          struct rte_mbuf *mbuf,
                          gen_proto_id_t hdr_type)
{

    gen_proto_id_t starting_hdr_type = pkt_mbuf_get_starting_hdr(mbuf);
    char gw_str[IPV4_ADDR_LEN_STR];
    char wire_buf[128] = {0};
    pkt_size_t pkt_size = 0;

    ip_ntop(next_hop_ip, (c_string)gw_str);

    if (starting_hdr_type == IP_PROTO_MPLS_IN_IP) {
        mpls_label_wire_t *lbl =
            (mpls_label_wire_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
        mpls_format_wire_stack(lbl, (size_t)pkt_size, wire_buf, sizeof(wire_buf));
    } else {
        pkt_mbuf_get_pkt(mbuf, &pkt_size);
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD_DET | DMPLS_DET,
        "demote→L2: vrf=%s oif=%s gw=%s start_hdr=%u demote_as=%u size=%u wire=[%s]\n",
        vrf ? vrf->vrf_name : "-",
        oif ? oif->if_name : "-",
        gw_str,
        (unsigned)starting_hdr_type,
        (unsigned)hdr_type,
        (unsigned)pkt_size,
        wire_buf[0] ? wire_buf : "-");

    pkt_mbuf_tcp_ip_expand_buffer_ethernet_hdr(mbuf);

    ethernet_hdr_t *empty_ethernet_hdr =
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, NULL);

    switch (hdr_type) {
        case IP_PROTO_IP_IN_IP:
            SET_COMMON_ETH_HDR_TYPE(empty_ethernet_hdr, ETH_TYPE_IPv4);
            break;
        case IP_PROTO_IPv6:
            SET_COMMON_ETH_HDR_TYPE(empty_ethernet_hdr, ETH_TYPE_IPv6);
            break;
        case IP_PROTO_MPLS_IN_IP:
            SET_COMMON_ETH_HDR_TYPE(empty_ethernet_hdr, ETH_TYPE_MPLS_UC);
            pkt_tracer(mbuf, dp_ctx->dptr, DMPLS | DL2FWD,
                "demote→L2: ethertype MPLS_UC OIF %s Gw %s\n",
                oif ? oif->if_name : "-", gw_str);
            break;
        default:
            assert(0);
    }

    l2_forward_ip_packet(dp_ctx,
                         vrf,
                         next_hop_ip,
                         oif,
                         mbuf);
}

/*Vlan Management Routines*/

/* Return new packet size if pkt is tagged with new vlan id*/
void
tag_pkt_with_vlan_id (
                     struct rte_mbuf *mbuf,
                     int vlan_id ) {

    pkt_size_t total_pkt_size;

    ethernet_hdr_t *ethernet_hdr = 
        ( ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &total_pkt_size);

    uint32_t payload_size  = 0 ;

    /*If the pkt is already tagged, replace it*/
    vlan_8021q_hdr_t *vlan_8021q_hdr = 
        is_pkt_vlan_tagged(ethernet_hdr);
    
    if(vlan_8021q_hdr){
        payload_size = total_pkt_size - sizeof (vlan_ethernet_hdr_t) - ETH_FCS_SIZE;
        vlan_8021q_hdr->tci = MAKE_TCI(TCI_PCP(vlan_8021q_hdr->tci),
                                        TCI_DEI(vlan_8021q_hdr->tci),
                                        vlan_id);
        SET_COMMON_ETH_FCS(ethernet_hdr, payload_size, 0);
        return;
    }

    /*If the pkt is not already tagged, tag it*/
    ethernet_hdr_t ethernet_hdr_old;
    memcpy((char *)&ethernet_hdr_old, (char *)ethernet_hdr, sizeof (ethernet_hdr_t));
    
    payload_size = total_pkt_size - sizeof (ethernet_hdr_t) - ETH_FCS_SIZE;

    /* Create room for 802.1Q vlan hdr*/
    pkt_mbuf_slide(mbuf, -1, -1, (uint16_t)sizeof(vlan_8021q_hdr_t));

    vlan_ethernet_hdr_t *vlan_ethernet_hdr = 
            (vlan_ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &total_pkt_size);

    memset((char *)vlan_ethernet_hdr, 0, sizeof (vlan_ethernet_hdr_t));
    memcpy(vlan_ethernet_hdr->dst_mac.mac, 
        ethernet_hdr_old.dst_mac.mac, MAC_ADDR_SIZE);
    memcpy(vlan_ethernet_hdr->src_mac.mac, 
        ethernet_hdr_old.src_mac.mac, MAC_ADDR_SIZE);

    /*Come to 802.1Q vlan hdr*/
    vlan_ethernet_hdr->vlan_8021q_hdr.tpid = htons(ETH_TYPE_VLAN_8021Q);
    vlan_ethernet_hdr->vlan_8021q_hdr.tci  = MAKE_TCI(0, 0, vlan_id);

    /*Type field*/
    vlan_ethernet_hdr->type = ethernet_hdr_old.type;

    /*No need to copy data*/

    /*Update checksum, however not used*/
    SET_COMMON_ETH_FCS((ethernet_hdr_t *)vlan_ethernet_hdr, payload_size, 0 );
}

/* Return new packet size if pkt is untagged with the existing
 * vlan 801.1q hdr*/
void
untag_pkt_with_vlan_id(struct rte_mbuf *mbuf) {

    pkt_size_t pkt_size;
    vlan_ethernet_hdr_t vlan_ethernet_hdr_old;

    ethernet_hdr_t *ethernet_hdr = 
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    vlan_8021q_hdr_t *vlan_8021q_hdr =
        is_pkt_vlan_tagged(ethernet_hdr);
    
    /*Not tagged already, do nothing*/    
    if(!vlan_8021q_hdr){
        return;
    }


    memcpy((char *)&vlan_ethernet_hdr_old, 
           (char *)ethernet_hdr, 
            sizeof(vlan_ethernet_hdr_t));

    pkt_mbuf_slide(mbuf, -1, 1, (uint16_t)sizeof(vlan_8021q_hdr_t));

    ethernet_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
   
    memcpy(ethernet_hdr->dst_mac.mac, vlan_ethernet_hdr_old.dst_mac.mac, MAC_ADDR_SIZE);
    memcpy(ethernet_hdr->src_mac.mac, vlan_ethernet_hdr_old.src_mac.mac, MAC_ADDR_SIZE);

    ethernet_hdr->type = vlan_ethernet_hdr_old.type;
    
    /*No need to copy data*/
    uint32_t payload_size = pkt_size - sizeof(ethernet_hdr_t) - ETH_FCS_SIZE;

    /*Update checksum, however not used*/
    SET_COMMON_ETH_FCS(ethernet_hdr, payload_size, 0);
}

void
promote_pkt_to_layer2(dp_ctx_t *dp_ctx,
                    dp_vrf_t *vrf,
                    dp_intf_t *iif, 
                    struct rte_mbuf *mbuf) {

    bool is_vlan_tagged;
    uint16_t eth_type;
    pkt_size_t pkt_size;

    assert(pkt_mbuf_verify_pkt(mbuf, ETHERNET_HEADER));

    ethernet_hdr_t *ethernet_hdr = 
        (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    is_vlan_tagged = is_pkt_vlan_tagged(ethernet_hdr );

    dp_pkt_trap_l3(dp_ctx, &iif->trap_rule_table, mbuf);
    
     /* Unconditionally distribute pkt-copy to interested applications */
    cp_punt_pkt_from_layer2_to_layer5(
                     dp_ctx->ctx_pvt_data, 
                     iif->port_id, 
                     mbuf,
                     ETHERNET_HEADER);

    eth_type = ntohs(ethernet_hdr->type);

    switch(eth_type){

        case ETH_TYPE_ARP:
            {
                /*Can be ARP Broadcast or ARP reply*/
                arp_hdr_t *arp_hdr = (arp_hdr_t *)(GET_ETHERNET_HDR_PAYLOAD(ethernet_hdr));

                switch(htons(arp_hdr->op_code))
                {
                    case ARP_BROAD_REQ:
                        process_arp_broadcast_request(dp_ctx, vrf, iif, mbuf, ethernet_hdr);
                        return;
                    case ARP_REPLY:
                        process_arp_reply_msg(dp_ctx, vrf, iif, mbuf, ethernet_hdr);
                        return;
                    default:
                        assert(0);
                }
            }
            break;

        case ETH_TYPE_IPv4:

            /* Strip the ethernet header to expose the IP payload. */
            pkt_mbuf_slide(mbuf, -1, 1, 
                    is_vlan_tagged ? (uint16_t)sizeof(vlan_ethernet_hdr_t) : \
                    (uint16_t)sizeof(ethernet_hdr_t));

            pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
            pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IP_IN_IP);
            dp_promote_pkt_to_layer3(
                    dp_ctx,
                    vrf, iif, 
                    mbuf);
            break;

        case ETH_TYPE_IPv6:
            pkt_mbuf_slide(mbuf, -1, 1, 
                    is_vlan_tagged ? (uint16_t)sizeof(vlan_ethernet_hdr_t) : \
                    (uint16_t)sizeof(ethernet_hdr_t));
            pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
            pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_IPv6);
            dp_promote_pkt_to_layer3(
                    dp_ctx,
                    vrf, iif, 
                    mbuf);
            break;

        case ETH_TYPE_MPLS_UC:
            {
                char wire_buf[128] = {0};
                mpls_label_wire_t *lbl;
                pkt_size_t rem;

                pkt_tracer(mbuf, dp_ctx->dptr, DMPLS | DL2FWD,
                    "Pkt Type Recvd ETH_TYPE_MPLS_UC on iif %s, Pkt:%s Subjectd to LFIB Routing\n",
                    iif ? iif->if_name : "-", pkt_mbuf_str(mbuf));

                pkt_mbuf_slide(mbuf, -1, 1, 
                        is_vlan_tagged ? (uint16_t)sizeof(vlan_ethernet_hdr_t) : \
                        (uint16_t)sizeof(ethernet_hdr_t));
                pkt_mbuf_slide(mbuf, 1, -1, ETH_FCS_SIZE);
                pkt_mbuf_update_new_hdr_type(mbuf, IP_PROTO_MPLS_IN_IP);

                lbl = (mpls_label_wire_t *)pkt_mbuf_get_pkt(mbuf, &rem);
                mpls_format_wire_stack(lbl, (size_t)rem, wire_buf, sizeof(wire_buf));
                pkt_tracer(mbuf, dp_ctx->dptr, DMPLS_DET | DL2FWD_DET,
                    "promote→L3: MPLS wire=[%s] size=%u → dp_mpls_fwd_pkt\n",
                    wire_buf, (unsigned)rem);

                dp_mpls_fwd_pkt (dp_ctx, vrf, iif, mbuf);
            }
            break;

        default: ;
    }
}

bool 
l2_frame_recv_qualify_on_interface( dp_ctx_t *dp_ctx,
                                    dp_vrf_t *vrf,
                                    dp_intf_t *interface, 
                                    struct rte_mbuf *mbuf,
                                    uint16_t *output_vlan_id){

    pkt_size_t pkt_size;
    ethernet_hdr_t *ethernet_hdr;

    *output_vlan_id = 0;

    ethernet_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    vlan_8021q_hdr_t *vlan_8021q_hdr = 
                        is_pkt_vlan_tagged(ethernet_hdr);

    /* Presence of IP address on interface makes it work in L3 mode,
     * while absence of IP-address automatically make it work in
     * L2 mode provided that it is operational either in ACCESS mode or TRUNK mode.*/

    /* case 10 : If receiving interface is neither working in L3 mode
     * nor in L2 mode, then reject the packet*/

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW, 
        "Pkt : %s received on interface %s being tested for "
        "RECV-Qualification test\n", pkt_mbuf_str(mbuf), interface->if_name);

    if (!interface->ip_addr &&
        !interface->switchport) {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, "Pkt : %s received on interface %s "
            "failed RECV-Qualification test : Interface is neither L3 interface or L2 switchport\n",
            pkt_mbuf_str(mbuf), interface->if_name);

        return false;
    }

    if (!interface->is_up) {

        DP_INTF_STAT_INC(interface, recvd_pkt_dropped);
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR,
            "Error : Pkt : %s dropped. Reciepient AC %s is not admin up.\n",
            pkt_mbuf_str(mbuf), interface->if_name);        
        return false;
    }

    /* Handle Reception on Attachment Circuits ACs*/
    /* Read once, dp_ev_dis may delete the AC at any time */
    dp_intf_t *ac = DP_INTF_PTR_LOAD(interface->ac_intf);
    if (ac) {

        dp_intf_t *bd_intf = DP_INTF_PTR_LOAD(ac->bd_intf);

        if (!bd_intf) {

            DP_INTF_STAT_INC(ac, recvd_pkt_dropped);
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR,
                "Error : Pkt : %s dropped. Reciepient AC %s is not BD member.\n",
                pkt_mbuf_str(mbuf), ac->if_name);            
            return false;
        }

        if (!bd_intf->is_up) {

            DP_INTF_STAT_INC(bd_intf, recvd_pkt_dropped);
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR,
                "Error : Pkt : %s dropped. Reciepient BD %s is not admin up.\n",
                pkt_mbuf_str(mbuf), bd_intf->if_name);
            return false;
        }

        if (!ac->encap_8021q_tag)
        {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR,
                   "Error : Pkt : %s dropped. Reciepient AC %s is not dot1q enabled.\n",
                   pkt_mbuf_str(mbuf), ac->if_name);
        }

        return true;
    }


    /* Read once, dp_ev_dis may change the mode or unbind the vlan at any time */
    DP_IntfL2Mode l2_mode = __atomic_load_n(&interface->l2_mode, __ATOMIC_ACQUIRE);
    dp_intf_t *access_vlan_intf = 
        __atomic_load_n(&interface->vlan_intf, __ATOMIC_ACQUIRE);

    /* Access mode is configured, but the interface is not bound to its
     * vlan yet, or not anymore */
    if (l2_mode == DP_LAN_ACCESS_MODE && !access_vlan_intf) {

        DP_INTF_STAT_INC(interface, recvd_pkt_dropped);
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR,
            "Error : Pkt : %s dropped. Access interface %s is not bound to a vlan.\n",
            pkt_mbuf_str(mbuf), interface->if_name);
        return false;
    }

    /* If interface is working in ACCESS mode but at the
     * same time not operating within a vlan, then it must
     * accept untagged packet only*/

    if (l2_mode == DP_LAN_ACCESS_MODE &&
         access_vlan_intf->vlan_id == 0) {

        if(!vlan_8021q_hdr)
            return true;    /*case 3*/
        
        else {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, 
                "Pkt : %s received on interface %s "
                "failed RECV-Qualification test : Tagged pkt "
                "recvd on Access interface not operating in any vlan\n",
                pkt_mbuf_str(mbuf), interface->if_name);
            return false;   /*case 4*/
        }
    }

    /* if interface is working in ACCESS mode and operating with in
     * vlan, then :
     * 1. it must accept untagged frame and tag it with a vlan-id of an interface
     * 2. Or  it must accept tagged frame but tagged with same vlan-id as interface's vlan operation*/

    uint16_t intf_vlan_id = 0,
                 pkt_vlan_id = 0;

    if (l2_mode == DP_LAN_ACCESS_MODE){
        
        intf_vlan_id = access_vlan_intf->vlan_id;

        if(!vlan_8021q_hdr && intf_vlan_id){
            *output_vlan_id = intf_vlan_id;
            return true; /*case 6*/
        }

        if(!vlan_8021q_hdr && !intf_vlan_id){
            /*case 3*/
            return true;
        }

        pkt_vlan_id = (uint16_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr);

        if(pkt_vlan_id == intf_vlan_id){
            return true;    /*case 5*/
        }
        else{
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, 
                "Pkt : %s received on interface %s "
                "failed RECV-Qualification test : Vlan Mismatch, "
                "802.1Q vlan  %d != Interface vlan %d\n", 
                pkt_mbuf_str(mbuf), interface->if_name,  
                pkt_vlan_id, intf_vlan_id);
            return false;   /*case 5*/
        }
    }

    /* if interface is operating in a TRUNK mode, then it must discard all untagged
     * frames*/
    
    if(l2_mode == DP_LAN_TRUNK_MODE){
       
        if(!vlan_8021q_hdr){
            /*case 7 & 8*/
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, 
                "Pkt : %s received on interface %s "
                "failed RECV-Qualification test : Untagged "
                "pkt recvd on Trunk Interface\n", 
                pkt_mbuf_str(mbuf), interface->if_name);
            return false;
        }
    }

    /* if interface is operating in a TRUNK mode, then it must accept the frame
     * which are tagged with any vlan-id in which interface is operating.*/

    if((l2_mode == DP_LAN_TRUNK_MODE) && 
            vlan_8021q_hdr){
        
        pkt_vlan_id = (uint16_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr);

        if (dp_is_vlan_member(interface->vlan_bitmap, pkt_vlan_id)) {
            return true;    /*case 9*/
        }
        else{
            pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, 
                "Pkt : %s received on interface %s "
                "failed RECV-Qualification test : Trunk Interface is "
                "not configured with Pkt vlan %d\n", 
                pkt_mbuf_str(mbuf), interface->if_name,  pkt_vlan_id);
            return false;   /*case 9*/
        }
    }

    /* Tagged Ethernet pkt is allowed on GRE interface due to Vlan
    Extension*/
    if (interface->if_type == DP_INTF_TYPE_GRE_TUNNEL &&
            vlan_8021q_hdr) {
                
        *output_vlan_id = (uint16_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr);
        return true;
    }


    /*If the interface is operating in L3 mode, and recv vlan tagged frame, drop it*/
    if(interface->ip_addr && vlan_8021q_hdr){
        /*case 2*/
        pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, 
            "Pkt : %s received on interface %s "
            "failed RECV-Qualification test : Vlan tagged pkt recvd on L3 interface\n", 
            pkt_mbuf_str(mbuf), interface->if_name);
        return false;
    }

    /* If interface is working in L3 mode, then accept the frame only when
     * its dst mac matches with receiving interface MAC*/
    if(interface->ip_addr  && 
            memcmp(interface->mac_add.mac, 
            ethernet_hdr->dst_mac.mac, 
            MAC_ADDR_SIZE) == 0){
            /*case 1*/
            return true;
    }

    /*If interface is working in L3 mode, then accept the frame with
     * broadcast MAC*/
    if(interface->ip_addr  &&
        IS_MAC_BROADCAST_ADDR(ethernet_hdr->dst_mac.mac)){
        /*case 1*/
        return true;
    }

    pkt_tracer(mbuf, dp_ctx->dptr, DL2FWD | DFLOW | DERR, 
        "Pkt : %s received on interface %s "
        "failed RECV-Qualification test : Unknown Reason\n", 
        pkt_mbuf_str(mbuf), interface->if_name);    

    DP_INTF_STAT_INC(interface, recvd_pkt_dropped);
    return false;
}