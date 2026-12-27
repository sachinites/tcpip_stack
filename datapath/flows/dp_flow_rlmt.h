#ifndef __DP_FLOW_DB__
#define __DP_FLOW_DB__

#include <stdint.h>
#include <stdbool.h>

#include "dp_flow_struct.h"

struct rte_hash;
struct rte_mbuf;
struct mbuf;
typedef struct dp_intf_ dp_intf_t;

void
dp_flow_init_rate_limit_caches (dp_intf_t *dp_intf);

/* To be called when no worker thread can be using the interface anymore */
void
dp_flow_destroy_rate_limit_caches (dp_intf_t *dp_intf);

/* Return false if the key could not be added, such as when the cache is full. True if it is
    present already */
bool
dp_flow_create_rate_limit_cache_entry (struct rte_hash *rate_limi_cache, const char *key);

void 
dp_flow_delete_rate_limit_cache_entry (struct rte_hash *rate_limi_cache, const char *key);

bool 
dp_flow_lookup_rate_limit_cache  (struct rte_hash *rate_limi_cache, const char *key);

/* Build the flow key from the packet, all fields are in host byte order. If the packet cannot
    have such a key, *key_out is all zeroes :
    L2 : the packet does not start with a complete Ethernet header
    L3 : not an IPv4 packet, or a truncated one
    vlan_id is 0 if untagged. Ports are 0 if not TCP / UDP, or if the packet is a fragment */
bool
dp_flow_create_l2_key_from_mbuf (struct rte_mbuf *mbuf,  l2_flow_key_t *key_out);

bool
dp_flow_create_l3_key_from_mbuf (struct rte_mbuf *mbuf,  l3_flow_key_t *key_out);

#endif 