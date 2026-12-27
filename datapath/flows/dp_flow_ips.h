#ifndef __DP_FLOW_IPS_
#define __DP_FLOW_IPS_

#include <stdint.h>
#include "dp_flow_struct.h"

typedef struct dp_ctx_ dp_ctx_t;
typedef struct dp_intf_ dp_intf_t;
struct rte_mbuf;

/* This is IPC sent by Worker thread to DP Mgmt thread */
typedef struct dp_mgmt_th_cflow_ips_ {

    uint32_t ifindex; 
    dp_flow_type_t flow_type;
   
    union {
        l2_flow_key_t l2_key;
        l3_flow_key_t l3_key;
    } flow;

} dp_mgmt_th_cflow_ips_t;

void dp_wkr_th_send_flow_creation_request(
            dp_ctx_t *dp_ctx, dp_intf_t *intf, struct rte_mbuf *mbuf);

#endif // __DP_FLOW_IPS__