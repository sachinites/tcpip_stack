/*
 * =============================================================================
 * File: dp_intf.h
 * Description: Datapath interface (dp_intf_t) - per-interface forwarding state.
 * =============================================================================
 *
 * Design:
 *   - One dp_intf_t per logical interface in the datapath (physical, VLAN,
 *     GRE, loopback, virtual, etc.). Mirrors control-plane interface config.
 *   - Holds identifiers (port_id, if_type, if_name), L3 (vrf, IPv4/IPv6, mask),
 *     L2 (MAC, switchport, vlan_intf, vlan_id, vni_id, l2_mode, mports,
 *     vlan_bitmap), tunnel (gre_tunnel_dst_ip, virtual_port, olay_tunnel_intf),
 *     stats, logging, and dp_ctx/nbr_intf for topology.
 * =============================================================================
 */

#ifndef __DP_INTF__
#define __DP_INTF__

#include <stdint.h>
#include <atomic>
#include "../../tcp_ip_trace.h"
#include "intf_cons.h"
#include "../../libs/common/cmn_struct.h"

typedef struct rte_mbuf pkt_mbuf_t;
typedef struct dp_vrf_ dp_vrf_t;
typedef struct node_ node_t;
typedef struct bitmap_ bitmap_t;
typedef struct dp_ctx_ dp_ctx_t;
typedef struct mtrie_ mtrie_t;
typedef struct trap_rule_ trap_rule_t;
typedef struct mac_table_ mac_table_t;
typedef struct pkt_q_ pkt_q_t;
typedef struct flow_mgr_ flow_mgr_t;

/* For the links between interfaces (ac_intf, bd_intf, underlying_intf, mports ...).
 * dp_ev_dis may change or clear them at any time, so packet threads must load a link
 * once, check the result, and use only that. The interface itself stays valid, it is
 * freed DP_INTF_DELETE_GRACE_MS after it has been unlinked. */
#define DP_INTF_PTR_LOAD(link)          __atomic_load_n(&(link), __ATOMIC_ACQUIRE)
#define DP_INTF_PTR_STORE(link, intf)   __atomic_store_n(&(link), intf, __ATOMIC_RELEASE)

#pragma pack(push, 8)

#define DP_INTF_COMMON_FIELDS   \
    /* Identifiers */           \
    DP_InterfaceType_t if_type; \
    uint32_t port_id;           \
    char if_name[DP_INTF_NAME]; \
    /* Stats */                 \
    uint64_t pkt_recv;          \
    uint64_t pkt_sent;          \
    uint64_t xmit_pkt_dropped;  \
    uint64_t recvd_pkt_dropped;

/* Atomically increment a per-interface stats counter. Interfaces are shared
   across DP threads, so a plain ++ would lose updates. Relaxed ordering is
   sufficient: counters are not used to synchronize any other memory.
   Works with any struct embedding DP_INTF_COMMON_FIELDS. */
#define DP_INTF_STAT_INC(intf_ptr, field) \
    __atomic_fetch_add(&((intf_ptr)->field), 1, __ATOMIC_RELAXED)

/* Atomically read a per-interface stats counter (e.g. from CLI threads)
   while DP threads may be concurrently updating it. */
#define DP_INTF_STAT_GET(intf_ptr, field) \
    __atomic_load_n(&((intf_ptr)->field), __ATOMIC_RELAXED)

typedef struct dp_intf_ {

    DP_INTF_COMMON_FIELDS

    /* L3 properties */
    dp_vrf_t *vrf;
    uint8_t v6addr_link_local[16];
    uint8_t v6addr[16];
    uint8_t v6mask;
    uint32_t ip_addr;
    uint8_t mask;
    std::atomic<mtrie_t *> l3_acl_ingress;
    std::atomic<mtrie_t *> l3_acl_egress;

    /* L2 Properties */
    mac_addr_t mac_add;
    bool switchport;
    std::atomic<mtrie_t *> l2_acl_ingress;
    std::atomic<mtrie_t *> l2_acl_egress;

    /* Pointer to parent vlan if this interface is switchport
        in access mode , 
        if this is VFIF interface, this field is temporarily used to 
        cache vlan interface     
    */
    struct dp_intf_ *vlan_intf;

    /* If this is a physical interface under AC, then this is the
        pointer to owning AC */
    struct dp_intf_ *ac_intf;

    /* Attachment Circuit */
    struct dp_intf_ *bd_intf;       /* Pointer to parent BD  */
    uint16_t encap_8021q_tag;
    mpls_lstack_t *lbl_stack;       /* If this AC is MPLS tunnel bridging domains */
    struct dp_intf_ *underlying_intf;


    /* If this interface is vlan interface, then vlan id */
    uint16_t vlan_id;
    uint32_t vni_id;
    DP_IntfL2Mode l2_mode;

    /* If it is a vlan interface, then array of member ports*/
    /* If it is a BD interface, then array of AC member ports */
    struct dp_intf_ *mports[MAX_VLAN_MEMBER_PORTS];

    /* If it is a switchport operating in a trunk node, then
        bitmap of vlans of sizeof 4096 (512B) which it is a member of.
    */
    bitmap_t *vlan_bitmap;

    /* Physical Properties */
    bool is_up;

    /* If this is GRE tunnel intf, then its dest ip and virtual port*/
    uint32_t gre_tunnel_src_ip;
    uint32_t gre_tunnel_dst_ip;
    bool is_tunnel_up;
    struct dp_intf_ *virtual_port;

    /* If this is Virtual port, then overlay tunnel interface */
    struct dp_intf_ *olay_tunnel_intf;

    /* If it is a BD interface, then it owns a mac table and mac learning
        queue, and ARP Suppression Cache */
    mac_table_t *mac_table;
    pkt_q_t *lmac_queue;
    struct arp_sup_cache_ *arp_sup_cache_db;

    /* Flows of the pkts received on this interface. L2 flows exist on L2 ports,
        L3 flows on L3 interfaces (routed port, SVI, BD) */
    struct rte_hash *l2_rate_limit_flow_cache;
    struct rte_hash *l2_flow_fwd_db;

    struct rte_hash *l3_rate_limit_flow_cache;
    struct rte_hash *l3_flow_fwd_db;

    /* Logging */
    log_t log_info;

    int LinuxRtr_sockfd;
    uint16_t dpdk_max_rx_queues;
    uint16_t dpdk_max_tx_queues;
    uint32_t tx_queue_selector;
    
    trap_rule_t* trap_rule_table[PROTO_IDX_MAX];
    rte_spinlock_t **tx_q_spinlock;

    /* Wire connection Simulation */
    dp_ctx_t *dp_ctx;
    struct dp_intf_ *nbr_intf;

} dp_intf_t;

#pragma pack(pop)

void
dp_send_pkt_out(dp_ctx_t *dp_ctx, 
                dp_intf_t *intf, 
                struct rte_mbuf *mbuf, 
                uint32_t ctx);     // Today represent as vlan intf/BD intf if 'intf' 
                                   // is vfif, in all other cases NULL
				   // steer object in case of Steering forwarding objects

/* Put a fully-formed L2 frame on the wire for this interface (no L2/L3
 * egress processing).  Used by CLI-originated probes such as ARP resolve. */
int
send_xmit_out(dp_intf_t *intf, struct rte_mbuf *mbuf);

#endif /* __DP_INTF__ */
