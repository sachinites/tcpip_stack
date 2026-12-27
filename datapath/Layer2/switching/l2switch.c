/*
 * =====================================================================================
 *
 *       Filename:  l2switch.c
 *
 *    Description:  This file defines routines and structues to implement L2 Switch Functionality
 *
 *        Version:  1.0
 *        Created:  Sunday 22 September 2019 05:31:06  IST
 *       Revision:  1.0
 *       Compiler:  gcc
 *
 *         Author:  Er. Abhishek Sagar, Networking Developer (AS), sachinites@gmail.com
 *        Company:  Brocade Communications(Jul 2012- Mar 2016), Current : Juniper Networks(Apr 2017 - Present)
 *        
 *        This file is part of the NetworkGraph distribution (https://github.com/sachinites).
 *        Copyright (c) 2017 Abhishek Sagar.
 *        This program is free software: you can redistribute it and/or modify
 *        it under the terms of the GNU General Public License as published by  
 *        the Free Software Foundation, version 3.
 *
 *        This program is distributed in the hope that it will be useful, but 
 *        WITHOUT ANY WARRANTY; without even the implied warranty of 
 *        MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU 
 *        General Public License for more details.
 *
 *        You should have received a copy of the GNU General Public License 
 *        along with this program. If not, see <http://www.gnu.org/licenses/>.
 *
 * =====================================================================================
 */

#include <stdlib.h>
#include <stdio.h>
#include <arpa/inet.h>
#include "../../../libs/common/l2_hdrs.h"
#include "../../../libs/gluethread/glthread.h"
#include "../../../libs/LinuxMemoryManager/uapi_mm.h"
#include "../../../libs/pkt-block/pkt_mbuf.h"
#include "../../../tcpconst.h"
#include "../../../libs/Tracer/tracer.h"
#include "mac_table.h"
#include "../../Layer2/vxlan/vlan_vni_ht.h"
#include "../../../lmm_enums.h"
#include "../../Layer2/vxlan/vxlan_dp.h"
#include "../../dp_ctx.h"
#include "../../Interface/dp_intf.h"
#include "../../dp_uapi.h"
#include "../../classifier/pkt_classifier.h"
#include "../MacNexthop/L2FwdObject.h"
#include "../../flows/dp_flow_ips.h"

extern void
dp_promote_pkt_to_layer3(dp_ctx_t *dp_ctx,
                      dp_vrf_t *vrf,
                      dp_intf_t *interface, 
                      struct rte_mbuf *mbuf);

/* For the traces. The MAC may not be known, and its port may change or be deleted
 * at any time, hence the entry and the interface table are read only once. */
static const char *
l2_switch_cached_intf_name(dp_ctx_t *dp_ctx, const mac_table_entry_t *entry)
{
    dp_intf_t *intf;
    uint32_t ifindex = entry ?
        __atomic_load_n(&entry->lcl_ifindex, __ATOMIC_RELAXED) : 0;

    if (!ifindex || ifindex >= DP_MAX_INTF)
        return "Nil";

    intf = __atomic_load_n(&dp_ctx->intf_table[ifindex], __ATOMIC_ACQUIRE);
    return intf ? intf->if_name : "Nil";
}

void
l2_switch_perform_mac_learning(dp_ctx_t *dp_ctx,
                               vlan_id_t vlan_id,
                               c_string src_mac,
                               dp_intf_t *oif, 
                               uint32_t src_ip)
{
    if (memcmp(src_mac, "\x00\x00\x00\x00\x00\x00", sizeof(mac_addr_t)) == 0)
        return;

    /*
     * Fast-path pre-check (lock-free rte_hash lookup, safe from any thread):
     * if an entry already exists for this MAC+VLAN, skip posting a job.
     * New OIF additions for the same MAC are handled via the CP path or will
     * be re-triggered on the next packet for an unknown OIF.
     * The dp_ev_dis handler deduplicates concurrent learn posts.
     */
    mac_table_entry_t *existing =
        mac_table_lookup(dp_ctx->mac_table, vlan_id, (uint8_t *)src_mac);

    if (existing) {
        if (mac_table_entry_skip_mac_learning(existing, oif->port_id)) {

            tracer(dp_ctx->dptr, DL2SW, 
                "Mac Table : Mac Learning Skipped, rec_intf:%s, cached intf:%s\n", 
                oif->if_name, l2_switch_cached_intf_name(dp_ctx, existing));

            if (!(existing->flags & MAC_STATIC))
                mac_table_entry_touch(existing);
            return;
        }

        /* MAC moved to a different local port — post update job. */
        dp_post_mac_learn_job(dp_ctx, (uint8_t *)src_mac, vlan_id,
                              oif->port_id, src_ip);
        return;
    }

    /* Post MAC learn job to dp_ev_dis (single-writer thread). */
    dp_post_mac_learn_job(dp_ctx, (uint8_t *)src_mac, vlan_id,
                          oif->port_id, src_ip);
}

static void 
mac_table_entry_xmit_frame (dp_ctx_t *dp_ctx,
                            mac_table_entry_t *mac_entry, 
                            struct rte_mbuf *mbuf) 
{
    struct rte_mbuf *mbuf2;
    mac_fwd_object_t *fwd_obj;
    const mac_oif_list_t *list;
    uint16_t i;

    if (mac_table_entry_is_broadcast(mac_entry)) {

        list = mac_table_entry_get_oifs(mac_entry);

        for (i = 0; list && i < list->count; i++) {

            fwd_obj = list->oifs[i];

            if (i + 1 < list->count) {
                /* Still more ports after this — must clone. */
                mbuf2 = PKT_MBUF_DUP(mbuf);
                dp_l2fwd(dp_ctx, fwd_obj, mbuf2);
                pkt_mbuf_dereference(mbuf2);
            } else {
                /* Last (or only) MacFwdObject — send original. */
                dp_l2fwd(dp_ctx, fwd_obj, mbuf);
            }
        }
        return;
    }

    /* Unicast: one ECMP path — no clone needed. */
    fwd_obj = mac_table_get_forwarding_nh(mac_entry);
    if (!fwd_obj)
        return;

    dp_l2fwd(dp_ctx, fwd_obj, mbuf);
}

static void
l2_switch_flood_unknown_unicast(dp_ctx_t *dp_ctx,
                                dp_intf_t *vlan_bd_intf,
                                mac_table_t *mac_table,
                                dp_intf_t *exempted_intf,
                                struct rte_mbuf *mbuf)
                                
{

    vlan_8021q_hdr_t *vlan_8021q_hdr;
    mac_table_entry_t *mac_flood_entry = NULL;

    (void)exempted_intf;

    bool bd_processing = (vlan_bd_intf && (vlan_bd_intf->if_type == DP_INTF_TYPE_BD)) ;

    mac_flood_entry =
        mac_table_lookup(mac_table,
                         DEFAULT_VLAN_ID,
                         BROADCAST_MAC);

    if (!mac_flood_entry) {
         pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Mac Table : Flooding Disabled ");
        return;
    }

    if (!bd_processing ) {

        assert ((vlan_8021q_hdr = 
            is_pkt_vlan_tagged ((ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, NULL))));

        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Pkt : %s : Layer 2 Flooding in vlan %d\n",  
            pkt_mbuf_str (mbuf), 
            TCI_VID(vlan_8021q_hdr->tci));
    }
    else {
        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Pkt : %s : Layer 2 Flooding in BD %s\n",  
            pkt_mbuf_str (mbuf), vlan_bd_intf->if_name);
    }

    mac_table_entry_xmit_frame (dp_ctx, mac_flood_entry, mbuf);
}

/* L2 flows are only for frames received on a L2 port or AC. Frames which this router sends
    itself, or routes into a vlan / BD, come from the RMAC, BD RMAC or vlan interface. These
    are shared by all worker threads, unlike their rate limit cache which has no lock */
static bool
l2_switch_is_flow_eligible (const dp_intf_t *recv_intf)
{
    if (!recv_intf)
        return false;

    switch (recv_intf->if_type) {
        case DP_INTF_TYPE_RMAC:
        case DP_INTF_TYPE_BD_RMAC:
        case DP_INTF_TYPE_VLAN:
            return false;
        default:
            return true;
    }
}

/* Return true if the pkt is unicast-ed */
bool
l2_switch_forward_frame(
                        dp_ctx_t *dp_ctx,
                        mac_table_t *mac_table,
                        /* This is either vlan or BD interface, for vlans it is NULL*/
                        dp_intf_t *vlan_bd_intf,
                        /* Underlying Vlan physical interface or AC . For locally generated 
                            this interface would be RMAC interface */
                        dp_intf_t *recv_intf,  
                        /* Pkt , which */
                        struct rte_mbuf *mbuf) {

    uint16_t vlan_id;
    pkt_size_t pkt_size;
    dp_intf_t *bd_intf = NULL;
    ethernet_hdr_t *ethernet_hdr;
    mac_table_entry_t *mac_table_entry = NULL;
    vlan_8021q_hdr_t *vlan_8021q_hdr = NULL;
    
    /* Request the L2 flow before the frame is switched. Nothing is sent to the flow mgr if
        the flow is in the rate limit cache of recv_intf already */
    if (l2_switch_is_flow_eligible (recv_intf)) {
        dp_wkr_th_send_flow_creation_request (dp_ctx, recv_intf, mbuf);
    }

    /* For BD, recv_intf is BD intf, while AC is hidden in pkt pvt data*/
    bool bd_processing = (vlan_bd_intf && (vlan_bd_intf->if_type == DP_INTF_TYPE_BD)) ;

    ethernet_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    if (!bd_processing) {

        assert ((vlan_8021q_hdr = is_pkt_vlan_tagged (ethernet_hdr))) ;  

        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Pkt : %s : Layer 2 Forwarding in vlan %d\n",  
            pkt_mbuf_str (mbuf), 
            GET_802_1Q_VLAN_ID(vlan_8021q_hdr));
    }
    else {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Pkt : %s : Layer 2 Forwarding in BD %s\n",  
            pkt_mbuf_str (mbuf), vlan_bd_intf->if_name);
    }

     vlan_id = (!bd_processing) ? (uint16_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr) : DEFAULT_VLAN_ID;

     mac_table_entry = mac_table_lookup(mac_table, 
                                      vlan_id,
                                      ethernet_hdr->dst_mac.mac);

    if (mac_table_entry) {

        mac_table_entry_xmit_frame (dp_ctx, mac_table_entry, mbuf);

        if (!(mac_table_entry->flags & MAC_STATIC))
            mac_table_entry_touch(mac_table_entry); /* cheap timestamp store */

        return (!IS_MAC_BROADCAST_ADDR(mac_table_entry->mac.mac));
    }

    if (IS_MAC_BROADCAST_ADDR(ethernet_hdr->dst_mac.mac)) {

            /* Handle BUM traffic for EVPN case */
            mac_table_entry = mac_table_lookup(mac_table,
                                        vlan_id,
                                        BROADCAST_MAC);

            if (mac_table_entry) {
                mac_table_entry_xmit_frame (dp_ctx, mac_table_entry, mbuf);
                return false;
            }        

            mac_table_entry = mac_table_lookup(mac_table, 
                                        DEFAULT_VLAN_ID,
                                        BROADCAST_MAC);

            if (!mac_table_entry) {
                pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Mac Table : Flooding Disabled for Broadcast MAC");
                return false;
            }
       
            mac_table_entry_xmit_frame (dp_ctx, mac_table_entry, mbuf);
            return false;
    }

    /* Check if the pkt matches the anycast gateway MAC (RMAC is in MAC table) */
    if (mac_address_compare (dp_ctx->anycast_gw_mac.mac, ethernet_hdr->dst_mac.mac)) {

        uint16_t rmac_vlan_id = (!bd_processing) ?
            (uint16_t)GET_802_1Q_VLAN_ID(vlan_8021q_hdr) : DEFAULT_VLAN_ID;

        mac_table_entry =
            mac_table_lookup(mac_table,
                                      rmac_vlan_id,
                                      ethernet_hdr->dst_mac.mac);

        if (!mac_table_entry) {
            pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, "Mac Table : Anycast GW MAC not programmed, Dropping the frame\n");
            return false;
        }

        mac_table_entry_xmit_frame (dp_ctx, mac_table_entry, mbuf);
        return true;
    }

    /* Handle Unknown Unicast */
    pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, 
            "Mac Table Lookup Failed for vlan = %d, "
            "Mac = %02x:%02x:%02x:%02x:%02x:%02x\n",
            (!bd_processing) ? GET_802_1Q_VLAN_ID(vlan_8021q_hdr) : DEFAULT_VLAN_ID,
            ethernet_hdr->dst_mac.mac[0],
            ethernet_hdr->dst_mac.mac[1],
            ethernet_hdr->dst_mac.mac[2],
            ethernet_hdr->dst_mac.mac[3],
            ethernet_hdr->dst_mac.mac[4],
            ethernet_hdr->dst_mac.mac[5]);

    l2_switch_flood_unknown_unicast(dp_ctx, vlan_bd_intf, mac_table, recv_intf, mbuf);
    return false;
}

void l2_switch_recv_frame(dp_ctx_t *dp_ctx,
                          uint16_t vlan_id,
                          dp_intf_t *interface,
                          struct rte_mbuf *mbuf)
{
    pkt_size_t pkt_size;

    if (pkt_mbuf_get_starting_hdr (mbuf) != ETHERNET_HEADER){
        return;
    }

    dp_pkt_trap_l2(dp_ctx, &interface->trap_rule_table, mbuf);

    vlan_ethernet_hdr_t *vlan_ethernet_hdr = 
        (vlan_ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, 
        "Pkt : %s : Layer 2 Frame Received on Interface %s in vlan %d\n", 
        pkt_mbuf_str (mbuf), interface->if_name, vlan_id);

    mac_table_entry_t *existing = mac_table_lookup(
                                    dp_ctx->mac_table,
                                    vlan_id,
                                    (uint8_t *)vlan_ethernet_hdr->src_mac.mac);

    /* perform mac learning */
    if (!existing || 
        !mac_table_entry_skip_mac_learning(existing, interface->port_id)) {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, 
                "Mac Table : Mac Learning, rec_intf:%s, cached intf:%s\n", 
                interface->if_name, 
                l2_switch_cached_intf_name(dp_ctx, existing));

        l2_switch_perform_mac_learning(dp_ctx, vlan_id,
            vlan_ethernet_hdr->src_mac.mac, interface, 0);
    }
    else {

        pkt_tracer(mbuf, dp_ctx->dptr, DL2SW, 
                "Mac Table : Mac Learning Skipped, rec_intf:%s, cached intf:%s\n", 
                interface->if_name, l2_switch_cached_intf_name(dp_ctx, existing));

        mac_table_entry_touch(existing);
    }

    l2_switch_forward_frame(dp_ctx, dp_ctx->mac_table, NULL, interface, mbuf);
}
