/*
 * dp_flow_db.cpp — Flow keys and flow creation rate limit caches.
 *
 * The caches hold only keys (l2_flow_key_t or l3_flow_key_t), no data. Each interface
 * has one cache per type of key.
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_memory.h>
#include <rte_tcp.h>

#include "../../libs/Numa/Numa.h"
#include "../../libs/common/l2_hdrs.h"
#include "../../libs/common/l3_hdrs.h"
#include "../../libs/common/l4_hdrs.h"
#include "../../libs/pkt-block/pkt_mbuf.h"
#include "../Interface/dp_intf.h"
#include "../dp_utils.h"
#include "dp_flow_rlmt.h"

extern int cprintf(const char *format, ...);

#define DP_FLOW_RATE_LIMIT_CACHE_ENTRIES 1024
/* More Fragments flag and fragment offset, either is set in each fragment of a pkt */
#define IP_FRAGMENT_MASK                 0x3FFF

/* NULL on failure, the other APIs are then no-op */
static struct rte_hash *
dp_flow_create_rate_limit_cache (const dp_intf_t *dp_intf, const char *type,
                                 uint32_t key_len, int numa_node)
{
    static uint32_t cache_seq;
    char name[RTE_HASH_NAMESIZE];
    struct rte_hash_parameters params = {};
    struct rte_hash *cache;

    /* rte_hash names are process-global, hence the sequence number */
    snprintf(name, sizeof(name), "flow_rl_%s_%u", type,
             __atomic_fetch_add(&cache_seq, 1, __ATOMIC_RELAXED));

    params.name       = name;
    params.entries    = DP_FLOW_RATE_LIMIT_CACHE_ENTRIES;
    params.key_len    = key_len;
    params.hash_func  = rte_jhash;
    params.socket_id  = numa_node;
    /* No thread synchronization, and a deleted key frees its slot at once */
    params.extra_flag = 0;

    cache = rte_hash_create(&params);
    if (!cache)
        cprintf("Error: %s rate limit cache of interface %s, rte_hash_create() on "
                "NUMA node %d failed: %s\n",
                type, dp_intf->if_name, numa_node, rte_strerror(rte_errno));
    return cache;
}

void
dp_flow_init_rate_limit_caches (dp_intf_t *dp_intf)
{
    int numa_node = SOCKET_ID_ANY;

    if (!dp_intf)
        return;

    /* Only physical interfaces are attached to a NUMA node */
    if (dp_intf->if_type == DP_INTF_TYPE_PHY)
        numa_node = system_port_get_numa_node(dp_intf_get_dpdk_port_id(dp_intf));

    dp_intf->l2_rate_limit_flow_cache =
        dp_flow_create_rate_limit_cache(dp_intf, "l2", sizeof(l2_flow_key_t), numa_node);
    dp_intf->l3_rate_limit_flow_cache =
        dp_flow_create_rate_limit_cache(dp_intf, "l3", sizeof(l3_flow_key_t), numa_node);
}

void
dp_flow_destroy_rate_limit_caches (dp_intf_t *dp_intf)
{
    if (!dp_intf)
        return;

    /* rte_hash_free() accepts NULL */
    rte_hash_free(dp_intf->l2_rate_limit_flow_cache);
    dp_intf->l2_rate_limit_flow_cache = NULL;
    rte_hash_free(dp_intf->l3_rate_limit_flow_cache);
    dp_intf->l3_rate_limit_flow_cache = NULL;
}

bool
dp_flow_create_rate_limit_cache_entry (struct rte_hash *rate_limi_cache, const char *key)
{
    if (!rate_limi_cache || !key)
        return false;

    return rte_hash_add_key(rate_limi_cache, key) >= 0;
}

void
dp_flow_delete_rate_limit_cache_entry (struct rte_hash *rate_limi_cache, const char *key)
{
    if (!rate_limi_cache || !key)
        return;

    /* No-op if the key is not present */
    (void)rte_hash_del_key(rate_limi_cache, key);
}

bool
dp_flow_lookup_rate_limit_cache (struct rte_hash *rate_limi_cache, const char *key)
{
    if (!rate_limi_cache || !key)
        return false;

    return rte_hash_lookup(rate_limi_cache, key) >= 0;
}

bool
dp_flow_create_l2_key_from_mbuf (struct rte_mbuf *mbuf, l2_flow_key_t *key_out)
{
    pkt_size_t pkt_size;
    uint16_t eth_type = 0;
    uint32_t vlan_id = 0;
    ethernet_hdr_t *eth_hdr;
    vlan_ethernet_hdr_t *vlan_eth_hdr;
    vlan_8021q_hdr_t *vlan_hdr;

    gen_proto_id_t starting_hdr = pkt_mbuf_get_starting_hdr(mbuf);

    if (starting_hdr != ETHERNET_HEADER) return false;

    eth_hdr = (ethernet_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    if ((vlan_hdr = is_pkt_vlan_tagged (eth_hdr))) {

        vlan_id = GET_802_1Q_VLAN_ID(vlan_hdr);
        vlan_eth_hdr = (vlan_ethernet_hdr_t *) (eth_hdr);
        eth_type = rte_be_to_cpu_16(vlan_eth_hdr->type);
    }
    else {
        eth_type = rte_be_to_cpu_16(eth_hdr->type);
    }

    memset(key_out, 0, sizeof(*key_out));

    memcpy(key_out->src_mac, eth_hdr->src_mac.mac, sizeof(key_out->src_mac));
    memcpy(key_out->dst_mac, eth_hdr->dst_mac.mac, sizeof(key_out->dst_mac));
    key_out->eth_type = eth_type;
    key_out->vlan_id = vlan_id;

    return true;
}

/* This function assumes that starting packet hdr is IPv4*/
bool
dp_flow_create_l3_key_from_mbuf (struct rte_mbuf *mbuf, l3_flow_key_t *key_out)
{

    ip_hdr_t *ip_hdr;
    pkt_size_t pkt_size;

    gen_proto_id_t starting_hdr = pkt_mbuf_get_starting_hdr(mbuf);
    assert (starting_hdr == IP_PROTO_IP_IN_IP);

    ip_hdr = (ip_hdr_t *)pkt_mbuf_get_pkt(mbuf, &pkt_size);

    switch (ip_hdr->protocol) {

        case IP_PROTO_UDP:
        case IP_PROTO_TCP:
        case IP_PROTO_ICMP:
            break;
        default:
            return false;
    }

    /* How fill the keys from IP HDR */
    memset(key_out, 0, sizeof(*key_out));
    key_out->src_ip = rte_be_to_cpu_32(ip_hdr->src_ip);
    key_out->dst_ip = rte_be_to_cpu_32(ip_hdr->dst_ip);
    key_out->protocol = ip_hdr->protocol;

    /* Only the first fragment carries the ports. Leave them 0 in all fragments, so that they
        belong to the same flow */
    if (rte_be_to_cpu_16(ip_hdr->flags) & IP_FRAGMENT_MASK)
        return true;

    /* Fill Src and Dst ports if TCP/UDP */
    switch (ip_hdr->protocol) {

        case IP_PROTO_UDP:
            {
                udp_hdr_t *udp_hdr = (udp_hdr_t *)((char *)ip_hdr + IP_HDR_IHL(ip_hdr) * 4);
                key_out->src_port = rte_be_to_cpu_16(udp_hdr->src_port_no);
                key_out->dst_port = rte_be_to_cpu_16(udp_hdr->dst_port_no);
            }
            break;

        case IP_PROTO_TCP:
            {
               struct rte_tcp_hdr * tcp_hdr = (struct rte_tcp_hdr *)((char *)ip_hdr + IP_HDR_LEN_IN_BYTES(ip_hdr));
                key_out->src_port = rte_be_to_cpu_16(tcp_hdr->src_port);
                key_out->dst_port = rte_be_to_cpu_16(tcp_hdr->dst_port);
            }
            break;

        default:
            break;
    }

    return true;
}
