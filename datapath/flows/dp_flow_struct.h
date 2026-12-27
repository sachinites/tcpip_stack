#ifndef __DP_FLOW_STRUCT__
#define __DP_FLOW_STRUCT__

#include <stdint.h>
#include "../FIB/fib_nh.h"
#include "../Layer2/MacNexthop/L2FwdObject.h"

typedef enum dp_flow_type_ {

    DP_FLOW_TYPE_L2,    /* Frame received on a L2 port -> L2 nexthop */
    DP_FLOW_TYPE_L3,    /* Packet routed from a L3 interface -> L3 nexthop */
    DP_FLOW_TYPE_MAX

} dp_flow_type_t;

/* L2 Flow Key */
typedef struct l2_flow_key_ {

    uint8_t  src_mac[6];
    uint8_t  dst_mac[6];
    uint16_t vlan_id;
    uint16_t eth_type;

} __attribute__((aligned(8))) l2_flow_key_t;

/* L3 Flow Key */
typedef struct l3_flow_key_ {

    uint32_t  src_ip;
    uint32_t  dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    uint8_t pad[3];

} __attribute__((aligned(8))) l3_flow_key_t;


#define FLOW_F_L2_ACL_INGRESS_REJECT (1)
#define FLOW_F_L2_ACL_EGRESS_REJECT  (1 << 1)
#define FLOW_F_L3_ACL_INGRESS_REJECT (1 << 2)
#define FLOW_F_L3_ACL_EGRESS_REJECT  (1 << 3)

typedef struct l2_flow_data_ {

    alignas(8) uint16_t acl_reject_flags;   /* FLOW_F_L2_ACL_xxx */
    alignas(8) mac_fwd_object_t mac_nh;

} __attribute__((aligned(8))) l2_flow_data_t;

typedef struct l3_flow_data_ {

    alignas(8) uint16_t acl_reject_flags;   /* FLOW_F_L3_ACL_xxx */
    alignas(8) fib_nh_t nh;

} __attribute__((aligned(8)))  l3_flow_data_t;

#endif