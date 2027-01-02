/*
 * =============================================================================
 * File: dp_ctx.h
 * Description: Datapath context (DP context) - central per-node dataplane state.
 * =============================================================================
 *
 * Design:
 *   - Each network node has one dp_ctx_t instance.
 *   - Holds packet queues, timer wheel, tracer, MAC table, interface/VRF
 *     tables, netfilter hooks, and references to reserved virtual interfaces
 *     via intf_table[] (see RMAC_INTF_INDEX, VLAN_FLOOD_INDEX, etc. in tcpconst.h).
 *   - Used by both control-plane (CP) and data-plane (DP) code; CP configures
 *     it, DP uses it for forwarding and packet I/O.
 *
 * Key members:
 *   - dp_ev_dis / dp_purger_ev_dis : Event dispatchers (DP thread, purger).
 *   - dp_recvr_pkt_q / cp_to_dp_xmit_intf_pkt_q / dp_ipc_q : Packet queues.
 *   - dp_vrf_table / vlan_intf_table : Lookup tables.
 *   - vlan_vni_ht : VLAN–VNI mapping (atomic for lock-free access).
 * =============================================================================
 */

#ifndef __DP_CTX__
#define __DP_CTX__

#include <atomic>

typedef struct _wheel_timer_t wheel_timer_t;
typedef struct tracer_ tracer_t;
typedef struct hashtable hashtable_t;
typedef struct mac_table_ mac_table_t;
typedef struct vlan_vni_ht_db_ vlan_vni_ht_db_t;
typedef struct dp_intf_ dp_intf_t;
typedef struct dp_vrf_ dp_vrf_t;
typedef struct avltree avltree_t;
typedef struct flow_mgr_ flow_mgr_t;
struct ping_ctx_;
struct rte_mempool;

#include "../libs/libtimer/WheelTimer.h"
#include "../libs/EventDispatcher/event_dispatcher.h"
#include "../tcp_ip_trace.h"
#include "../Layer3/netfilter.h"
#include "../libs/notifc/notif.h"
#include "../libs/common/cmn_struct.h"
#include "Interface/intf_cons.h"
#include "dp_defer_free.h"
#include "Layer2/MacNexthop/L2FwdObject.h"

#pragma pack(push, 8)

typedef struct dp_ctx_ {

    char ctx_name[32];

    /* Data path scheduler (main DP event loop) */
    event_dispatcher_t dp_ev_dis;
    /* Object purger / cleanup dispatcher */
    event_dispatcher_t dp_purger_ev_dis;

    /* Ingress packet queue (received on interfaces) */
    pkt_q_t dp_recvr_pkt_q;
    /* CP-to-DP interface transmit queue */
    pkt_q_t cp_to_dp_xmit_intf_pkt_q;
    /* IPC queue within data plane */
    pkt_q_t dp_ipc_q;

    /* Datapath timer wheel (e.g. ARP expiry, etc.) */
    wheel_timer_t *dp_wt;

    /* Datapath tracer for logging */
    tracer_t *dptr;

    /* L2 MAC table */
    mac_table_t *mac_table;

    /* Interface table indexed by port_id / ifindex. Written by dp_ev_dis only,
        packet threads read it without a lock. Load a slot once into a local
        pointer, two loads of the same slot may return different values */
    std::atomic<dp_intf_t *> intf_table[DP_MAX_INTF];

    /* VRF table indexed by vrf_id */
    dp_vrf_t *dp_vrf_table[DP_MAX_VRF];
    /* VLAN interface table indexed by vlan-id. Written by dp_ev_dis only,
        packet threads read it without a lock */
    dp_intf_t *vlan_intf_table[DP_MAX_VLAN_SUPORT];
    /* VLAN–VNI mapping (VXLAN); atomic for lock-free updates */

    std::atomic<vlan_vni_ht_db_t *> vlan_vni_ht;

    /* L3 netfilter hook database */
    nf_hook_db_t nf_hook_db;
    /* L2 protocol registration (notification chain) */
    notif_chain_t layer2_proto_reg_db;

    /* Packet logging state */
    log_t log;

    void *ctx_pvt_data;

    /* Distributed anycast gateway MAC (control-plane configured; zero = unset) */
    mac_addr_t anycast_gw_mac;
    uint32_t rtr_id;

    /* Pkt dropped because recipient interface do not exist,
        ex : overlay tunnel do not exist */
    uint32_t pkt_dropped;

    dp_vrf_t *default_vrf;

    /* Layer 2 Forwarding Objects */
    avltree_t *l2_fwd_obj_tree[L2_FWD_MAX];

    /* Logging buffers (send/recv packet dump) */
    unsigned char *send_log_buffer;
    unsigned char *recv_log_buffer;

    /* Array of mempool buffer, indexed by Numa Node IDs*/
    struct rte_mempool **mbuf_pools;

    /* flow_mgr */
    flow_mgr_t *flow_mgr;

    /* ARP Suppression Caches, Keyed by BD-ID, its a HT of HT*/
    hashtable_t *evpn_arp_suppression_cache_db;

    /* Memory pools to allocate nodes for FIB*/
    struct {
        struct rte_mempool *fib_mempool;
    }fib_mops;

    /* Active ping session; set by ping_send4, 
    cleared when done, read by DP ICMP handler */
    struct ping_ctx_ *active_ping_ctx;

    /* Periodic ARP GC scan timer (replaces per-entry timers).
     * Registered on dp_wt; fires every DP_TABLE_SCAN_INTERVAL_SECS. */
    wheel_timer_elem_t *table_scan_timer;
    /* Same for the MAC tables, every DP_MAC_AGING_SCAN_INTERVAL_SECS */
    wheel_timer_elem_t *mac_aging_timer;

    /* Unlinked objects waiting to be freed */
    dp_defer_free_q_t defer_free_q;

} dp_ctx_t;

#pragma pack(pop)

/* Convenience macros for dp_ctx members */
#define EV_DP(dp_ctx_ptr)        (&(dp_ctx_ptr)->dp_ev_dis)
#define DP_PKT_Q(dp_ctx_ptr)     (&(dp_ctx_ptr)->dp_recvr_pkt_q)
#define DP_TIMER(dp_ctx_ptr)     ((dp_ctx_ptr)->dp_wt)
#define EV_DP_PURGER(dp_ctx_ptr) (&(dp_ctx_ptr)->dp_purger_ev_dis)

#endif /* __DP_CTX__ */
