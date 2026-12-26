#include <assert.h>

#include "layer3.h"
#include "../../tcpconst.h"
#include "../../libs/pkt-block/pkt_mbuf.h"

#include "../../libs/common/l2_hdrs.h"
#include "../../libs/Tracer/tracer.h"

#include "../dp_ctx.h"
#include "../Interface/dp_intf.h"
#include "ipv4/ipv4-fwd.h"
#include "../Vrfs/dp_vrf.h"
#include "../classifier/pkt_classifier.h"
#include "../flows/dp_flow.h"

extern void
layer3_ipv6_route_pkt(dp_ctx_t *dp_ctx,
                      dp_vrf_t *vrf,
                      dp_intf_t *interface,
                      struct rte_mbuf *mbuf,
                      fib_nh_t *nh);

static void
layer3_pkt_recv_from_layer2(dp_ctx_t *dp_ctx,
                             dp_vrf_t *vrf,
                             dp_intf_t *interface,
                             struct rte_mbuf *mbuf) {

    pkt_size_t pkt_size;
    char ip_addr_str[IPV4_ADDR_LEN_STR];
    gen_proto_id_t hdr_type = pkt_mbuf_get_starting_hdr (mbuf);

    //dp_pkt_trap_l3(dp_ctx, &interface->trap_rule_table, mbuf);

    switch(hdr_type){
        
        case IP_PROTO_IP_IN_IP:

            pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD, 
                "VRF:%s: Dest : %s :  Pkt Arrived in L3-land from Layer 2\n",
	            vrf->vrf_name,
                pkt_mbuf_ip(mbuf, ip_addr_str));

            layer3_ip_route_pkt(dp_ctx, vrf, interface, mbuf);
            break;


        case IP_PROTO_IPv6:

            pkt_tracer(mbuf, dp_ctx->dptr, DL3FWD, 
                "VRF:%s: Dest : %s :  V6Pkt Arrived in L3-land from Layer 2\n",
	            vrf->vrf_name, pkt_mbuf_str(mbuf));
            layer3_ipv6_route_pkt(dp_ctx, vrf, interface, mbuf, NULL);            
            break;

        default:
            assert(0);
    }
}


/* A public API to be used by L2 or other lower Layers to promote
 * pkts to Layer 3 in TCP IP Stack*/
void dp_promote_pkt_to_layer3(dp_ctx_t *dp_ctx,
                              dp_vrf_t *vrf,        /*Current node on which the pkt is received*/
                              dp_intf_t *interface, /*ingress interface*/
                              struct rte_mbuf *mbuf)
{ 
    /* If the pkt is promoted to L3, then clear the L2 interface if cached
        in the pkt. L3 routing never push the pkt out of same interface
        in the same context */
    pkt_mbuf_clear_ingress_intf(mbuf);

    /* interface is the L3 interface : routed port, SVI or BD. It is NULL for pkts which
        the router sends to itself, these have no flow */
    dp_intf_send_l3_flow_creation_request(dp_ctx, interface, mbuf);

    layer3_pkt_recv_from_layer2(dp_ctx, vrf, interface, mbuf);
}
