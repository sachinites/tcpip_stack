#include <netinet/in.h>  // for htonl
#include "vxlan_dp.h"
#include "../../../libs/common/l2_hdrs.h"
#include "../../../libs/pkt-block/pkt_mbuf.h"
#include "../../../libs/common/l4_hdrs.h"
#include "../../../libs/Tracer/tracer.h"
#include "../../../Interface/InterfaceUApi.h"
#include "../../Layer2/l2fwd/ipv4-l2fwd.h"
#include "vlan_vni_ht.h"
#include "../../Interface/dp_intf.h"
#include "../../Interface/dp_intf_store.h"

extern void
l2_switch_perform_mac_learning (dp_ctx_t *dp_ctx,
                                uint16_t vlan_id, 
                                c_string src_mac, 
                                dp_intf_t *oif, uint32_t src_ip) ;
extern bool
l2_switch_forward_frame(
                        dp_ctx_t *dp_ctx,
                        mac_table_t *mac_table,
                        dp_intf_t *vlan_bd_intf,
                        dp_intf_t *recv_intf, 
                        struct rte_mbuf *mbuf);

void
vxlan_encapsulate (dp_ctx_t *dp_ctx, struct rte_mbuf *mbuf) {

    pkt_size_t pkt_size;
    pkt_mbuf_pvt_data_t *pvt_data;
    pkt_mbuf_encap_meta_data_t *encap_data;

    /* Vxlan is MAC/IP encapsulation inside VxLAN */
    assert (pkt_mbuf_get_starting_hdr (mbuf) == ETHERNET_HEADER);

    /* Expland the size of the pkt by VxLAN HDR size */
    pkt_mbuf_expand_buffer_left (mbuf, sizeof (vxlan_hdr_t) + sizeof (udp_hdr_t)); 
    pkt_mbuf_update_new_hdr_type (mbuf, IP_PROTO_UDP);

    udp_hdr_t *udp_hdr = (udp_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);
    udp_hdr->src_port_no = 0;
    udp_hdr->dst_port_no = htons(PORT_VXLAN);
    udp_hdr->udp_length = htons(sizeof (udp_hdr_t));
    udp_hdr->udp_checksum = 0;

    vxlan_hdr_t *vxlan_hdr = (vxlan_hdr_t *)(udp_hdr + 1);
    
    /* Fill VxLAN packet Hdr contents*/
    memset (vxlan_hdr, 0, sizeof (vxlan_hdr_t));
    vxlan_hdr->flags = 0;
    vxlan_hdr->reserved[0] = 0;
    vxlan_hdr->reserved[1] = 0;
    vxlan_hdr->reserved[2] = 0;
    
    pvt_data = pkt_mbuf_get_pvt_data(mbuf);
    encap_data = pvt_data->encap_data;

    /* Convert VNI to network byte order for VXLAN header */
    uint32_t temp_vni = htonl(encap_data->u.vxlan.vni);
    vxlan_hdr->vni[0] = (temp_vni >> 24) & 0xFF;  /* MSB */
    vxlan_hdr->vni[1] = (temp_vni >> 16) & 0xFF;  /* Middle byte */
    vxlan_hdr->vni[2] = (temp_vni >> 8) & 0xFF;   /* LSB */
    vxlan_hdr->reserved2 = 0;

    pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DFLOW, 
        "VxLAN Encapsulation : VNI %u for pkt:%s\n", encap_data->u.vxlan.vni, pkt_mbuf_str(mbuf));    
}

void vxlan_decapsulate (dp_ctx_t *dp_ctx, struct rte_mbuf *mbuf, uint32_t src_vtep_ip) 
{
    pkt_size_t pkt_size;
    dp_intf_t *nve_intf = DP_NVE_INTF(dp_ctx);

    if (!nve_intf) {

        pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DFLOW | DERR,
            "VxLAN Decapsulation : Error : NVE Interface not found, Vxlan pkt:%s dropped\n",
            pkt_mbuf_str(mbuf));
        return;
    }

     assert ( pkt_mbuf_get_starting_hdr(mbuf) == IP_PROTO_UDP );

     udp_hdr_t *udp_hdr = (udp_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

     assert (ntohs(udp_hdr->dst_port_no) == PORT_VXLAN);

     vxlan_hdr_t *vxlan_hdr = (vxlan_hdr_t *)(udp_hdr + 1);

     uint32_t vni = 0;
     uint8_t *vni_ptr = (uint8_t *)&vni;
     vni_ptr[3] = vxlan_hdr->vni[0];
     vni_ptr[2] = vxlan_hdr->vni[1];
     vni_ptr[1] = vxlan_hdr->vni[2];

     vni = ntohl (vni);

     pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DFLOW, 
        "VxLAN Decapsulation : VNI %u for pkt:%s\n", vni, pkt_mbuf_str(mbuf));

    ethernet_hdr_t *eth_hdr = (ethernet_hdr_t *)(vxlan_hdr + 1); 
    uint16_t strip = (uint16_t)((char *)eth_hdr - (char *)udp_hdr);

    /* Strip UDP + VxLAN headers to expose the inner ethernet header. */
    pkt_mbuf_slide (mbuf, -1, 1, strip);
    pkt_mbuf_update_new_hdr_type (mbuf, ETHERNET_HEADER);

    uint16_t vlan_id = vlan_vni_ht_vni_to_vlan_lookup (dp_ctx, vni);

    if (!vlan_id) {

        pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DFLOW | DERR,
              "VxLAN Decapsulation : Error : VNI %u not found in vlan_vni_ht, Vxlan pkt:%s dropped\n", 
              vni, pkt_mbuf_str(mbuf));
              DP_INTF_STAT_INC(nve_intf, recvd_pkt_dropped);

        return;
    }

    tag_pkt_with_vlan_id (mbuf, vlan_id);

    l2_switch_perform_mac_learning (dp_ctx, vlan_id,
                            eth_hdr->src_mac.mac,
                            nve_intf,
                            src_vtep_ip) ;

    pkt_tracer(mbuf, dp_ctx->dptr, DTUNNEL | DFLOW, 
        "VxLAN Decapsulation : Forwarding pkt:%s to L2 Switching\n", pkt_mbuf_str(mbuf));
    
    /* Set to prevent Split-Horizon*/
    pkt_mbuf_set_ingress_ifindex(mbuf, nve_intf->port_id);

    l2_switch_forward_frame (dp_ctx, dp_ctx->mac_table, NULL, nve_intf,  mbuf);
    DP_INTF_STAT_INC(nve_intf, pkt_recv);
}
