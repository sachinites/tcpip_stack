#ifndef __MACVRF__
#define __MACVRF__

#include "vrf.h"
#include "../tcpconst.h"

typedef  struct hashtable hashtable_t;

#pragma pack(push, 8)

/* Type-2 RIB key: MAC + host IP (IP may be 0 for MAC-only routes). */
typedef struct mac_vrf_type2_key_ {
    mac_addr_t mac;
    uint16_t _pad;
    uint32_t ip_addr;
} mac_vrf_type2_key_t;

typedef struct mac_vrf_ {

    uint16_t mac_vrf_id;

    /* This MAC VRF is housed under this L3 VRF*/
    vrf_t *vrf;

    /* Owning VPN instance*/
    evpn_inst_t *evpn_inst;

    // RIB for type 2 routes (keyed by MAC + IP).
    hashtable_t *type2_rib;
    /* IP → MAC bindings from Type-2 routes (key: uint32_t ip, value: mac_addr_t). */
    hashtable_t *mac_ip_binding;

    // RIB for type 3 (IMET) routes, keyed by originating router IP.
    hashtable_t *type3_rib;

    // RTM to install Type 2 routes. Though RTM is specially designed for
    // for IP routes, it can be used to install MAC routes as well. Doing
    // so will help us view MAC Type 2 EVPN routes using common RTM clis, 
    // and primary reason would be to resolve the indirect Nexthop in default VRF.
    rtm_t *mac_rtm;
    
} mac_vrf_t;

#pragma pack(pop)

typedef struct evpn_inst_ evpn_inst_t;

mac_vrf_t *
mac_vrf_create (vrf_t *vrf, uint16_t mac_vrf_id);

void
mac_vrf_destroy (mac_vrf_t *mac_vrf);


void 
mac_vrf_evpn_route_type2_local_import (
        node_t *node,
        mac_vrf_t *mac_vrf, 
        mac_addr_t *mac_addr,
        uint32_t ip_addr);

void
mac_vrf_evpn_route_type2_delete (
        node_t *node,
        mac_vrf_t *mac_vrf,
        mac_addr_t *mac_addr,
        uint32_t ip_addr);

/* Withdraw/delete every Type-2 entry for this MAC (all IP variants). */
void
mac_vrf_evpn_route_type2_delete_by_mac (
        node_t *node,
        mac_vrf_t *mac_vrf,
        mac_addr_t *mac_addr);

void
mac_vrf_evpn_route_type2_remote_import(
        mac_vrf_t *mac_vrf,
        mac_addr_t *mac_addr,
        uint32_t ip_addr,
        uint32_t vtep_ip,
        uint32_t label,
        uint32_t seq_no);

#define MAC_VRF_TYPE2_WITHDRAW_SEQ_FORCE  ((uint32_t)-1)

/* vtep_ip : PE whose route is withdrawn, MAC_VRF_VTEP_ANY to delete the remote
    route no matter which PE it was learnt from */
#define MAC_VRF_VTEP_ANY  0

void
mac_vrf_evpn_route_type2_remote_delete(
        mac_vrf_t *mac_vrf,
        mac_addr_t *mac_addr,
        uint32_t ip_addr,
        uint32_t vtep_ip,
        uint32_t withdraw_seq,
        bool withdraw_seq_present);

void
mac_vrf_evpn_route_type3_local_import(
        node_t *node,
        mac_vrf_t *mac_vrf);

void
mac_vrf_evpn_route_type3_delete(
        node_t *node,
        mac_vrf_t *mac_vrf);

void
mac_vrf_evpn_route_type3_remote_import(
        mac_vrf_t *mac_vrf,
        uint32_t pe_addr,
        uint32_t vtep_ip,
        uint32_t label);

void
mac_vrf_evpn_route_type3_remote_delete(
        mac_vrf_t *mac_vrf,
        uint32_t pe_addr);

void
mac_vrf_delete_all_remote_evpn_routes(mac_vrf_t *mac_vrf);

/* Delete local Type-2/3 from MAC VRF and withdraw them from BGP.
 * Local routes are never installed in RTM. */
void
mac_vrf_delete_all_local_evpn_routes(node_t *node, mac_vrf_t *mac_vrf);

void 
mac_vrf_export_evpn_local_evpn_routes_to_bgp(node_t *node, evpn_inst_t *evpn);

void 
mac_vrf_export_all_local_evpn_routes_to_bgp(node_t *node);

rtm_t *
mac_vrf_get_rtm (node_t *node, uint16_t mac_vrf_id);

#endif 
