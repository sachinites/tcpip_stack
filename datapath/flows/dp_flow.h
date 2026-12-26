#ifndef __DP_FLOW__
#define __DP_FLOW__

#include <stddef.h>
#include <stdint.h>
#include <atomic>
#include "../FIB/fib_nh.h"
#include "../Layer2/MacNexthop/L2FwdObject.h"

struct rte_mbuf;
typedef struct dp_ctx_ dp_ctx_t;
typedef struct dp_intf_ dp_intf_t;

typedef enum dp_flow_type_ {

    DP_FLOW_TYPE_L2,    /* Frame received on a L2 port -> L2 nexthop */
    DP_FLOW_TYPE_L3,    /* Packet routed from a L3 interface -> L3 nexthop */
    DP_FLOW_TYPE_MAX

} dp_flow_type_t;

typedef struct l2_flow_key_ {

    /* rte_jhash() reads the key in 32 bit words, so the struct size must be a multiple
        of 4, else it reads beyond the end */
    alignas(4) uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint16_t vlan_id;       /* From the 802.1Q tag, 0 if untagged. Keep it last,
                                the hash key ends here */
} l2_flow_key_t;

/* In host byte order */
typedef struct l3_flow_key_ {

    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;      /* Ports are 0 if the protocol is not TCP or UDP */
    uint16_t dst_port;
    uint8_t ip_protocol;    /* Keep it last, the hash key ends here */

} l3_flow_key_t;

#define FLOW_F_L2_ACL_INGRESS_REJECT (1)
#define FLOW_F_L2_ACL_EGRESS_REJECT  (1 << 1)
#define FLOW_F_L3_ACL_INGRESS_REJECT (1 << 2)
#define FLOW_F_L3_ACL_EGRESS_REJECT  (1 << 3)

typedef struct l2_flow_data_ {

    alignas(8) uint16_t acl_reject_flags;   /* FLOW_F_L2_ACL_xxx */
    alignas(8) mac_fwd_object_t mac_nh;

} l2_flow_data_t;

typedef struct l3_flow_data_ {

    alignas(8) uint16_t acl_reject_flags;   /* FLOW_F_L3_ACL_xxx */
    alignas(8) fib_nh_t nh;

} l3_flow_data_t;

typedef struct l2_flow_ {

    alignas(8) l2_flow_key_t flow_key; /* Main Key */
    alignas(8) l2_flow_data_t fdata;
    uint32_t flow_id;   /* Secondary key, unique across L2 and L3 flows */
    uint8_t used;       /* See dp_flow_mark_used() */

} l2_flow_t;

typedef struct l3_flow_ {

    alignas(8) l3_flow_key_t flow_key; /* Main Key */
    alignas(8) l3_flow_data_t fdata;
    uint32_t flow_id;   /* Secondary key, unique across L2 and L3 flows */
    uint8_t used;       /* See dp_flow_mark_used() */

} l3_flow_t;

/* To be called with &flow->used by the packet threads for each packet using the flow, else
    the flow ages out. The flow manager clears it periodically, so the flag is written, and
    its cache line bounces, once per period and not once per packet */
static inline void
dp_flow_mark_used(uint8_t *used)
{
    if (!__atomic_load_n(used, __ATOMIC_RELAXED))
        __atomic_store_n(used, 1, __ATOMIC_RELAXED);
}

#define DP_FLOW_KEY_STR_LEN 96

/* Format a l2_flow_key_t / l3_flow_key_t as per the flow type. Returns buff */
const char *
dp_flow_key_to_str(dp_flow_type_t flow_type, const void *flow_key,
                   char *buff, size_t size);

/* Build the flow key from a packet. Lookups in intf->l2_flow_db / l3_flow_db must use
    them too, to get the same key. They return false if the packet cannot have such a flow :
    L2 : no Ethernet header, or ARP, which is not just switched but also inspected
    L3 : not IPv4, or a non-first fragment. The packet starts with Ethernet or IPv4 header */
bool
dp_l2_flow_key_from_mbuf(struct rte_mbuf *mbuf, l2_flow_key_t *flow_key);

bool
dp_l3_flow_key_from_mbuf(struct rte_mbuf *mbuf, l3_flow_key_t *flow_key);

/* Tell if the MAC table / FIB, and the config of intf, still allow the packets of the flow
    to be sent to its nexthop. To be called on dp_ev_dis */
bool
dp_l2_flow_is_valid(dp_ctx_t *dp_ctx, dp_intf_t *intf, const l2_flow_t *flow);

bool
dp_l3_flow_is_valid(dp_intf_t *intf, const l3_flow_t *flow);

/* Ask the flow manager to create the flow of this packet. If the flow exists, it is marked
    as used instead. Can be called from any thread,
    mbuf is not consumed or modified. Call them before the packet headers are rewritten.
    No flow is created for packets which are flooded, dropped or meant for this router, and
    nothing is posted for them.

    A packet which is switched has a L2 flow only. A packet which is sent to the router MAC
    of a VLAN or BD has a L2 flow on the port, and a L3 flow on the SVI / BD interface.
    A packet received on a routed port has a L3 flow only */

/* intf : L2 port on which the frame is received. If the port is bound to a BD, it is still
    the port and not its AC, both have the same port_id */
void
dp_intf_send_l2_flow_creation_request(dp_ctx_t *dp_ctx,
                                      dp_intf_t *intf,
                                      struct rte_mbuf *mbuf);

/* intf : L3 interface from which the packet is routed. Never the L2 port : the L3 key
    does not tell the VLAN, and hence not the VRF */
void
dp_intf_send_l3_flow_creation_request(dp_ctx_t *dp_ctx,
                                      dp_intf_t *intf,
                                      struct rte_mbuf *mbuf);

#endif 