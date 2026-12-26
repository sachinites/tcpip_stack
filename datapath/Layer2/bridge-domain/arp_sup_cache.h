/*
 * =============================================================================
 * File: arp_sup_cache.h
 * Description: EVPN ARP suppression cache backed by DPDK rte_hash.
 * =============================================================================
 *
 * Concurrency model (same as ARP/MAC tables):
 *   Writer : single writer (dp_ev_dis) for insert/delete/init.
 *   Readers: any thread via arp_sup_cache_entry_lookup() (rte_hash_lookup_data).
 *
 * Created with RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF (lock-free readers,
 * single writer; implies NO_FREE_ON_DEL — entry memory is owned by this module).
 *
 * Key:   arp_sup_hash_key_t { ip_addr (4B), _pad (4B) } = 8 bytes.
 * Value: dp_arp_sup_cache_entry_t * (pointer stored; rte_hash does NOT own it).
 * =============================================================================
 */

#ifndef __ARP_SUPPRESSION__
#define __ARP_SUPPRESSION__

#include <stdbool.h>
#include <stdint.h>

#include "../../../libs/common/cmn_struct.h"
#include "../../dp_hash_gc.h"

typedef struct dp_ctx_ dp_ctx_t;
struct rte_hash;   /* forward-declared; include <rte_hash.h> in .c/.cpp files */

#pragma pack(push, 8)

/* Hash key: 8 bytes (ip_addr + padding for rte_hash alignment). */
typedef struct arp_sup_hash_key_ {
    uint32_t ip_addr;
    uint32_t _pad;
} arp_sup_hash_key_t;

typedef struct arp_sup_cache_entry_ {
    uint32_t ip_addr;       /* Key */
    uint32_t supp_count;
    mac_addr_t mac_Addr;
    uint16_t _pad;
} dp_arp_sup_cache_entry_t;

typedef struct arp_sup_cache_ {
    struct rte_hash *hash;
    dp_hash_gc_t gc;        /* deleted entries and their slots, until they can be reused */
} arp_sup_cache_t;

#pragma pack(pop)

void
arp_sup_cache_init(arp_sup_cache_t **arp_sup_cache_db);

bool
arp_sup_cache_entry_insert(dp_ctx_t *dp_ctx,
                           arp_sup_cache_t *arp_sup_cache_db,
                           uint32_t ip_addr,
                           mac_addr_t *mac_Addr);

bool
arp_sup_cache_entry_delete(dp_ctx_t *dp_ctx,
                           arp_sup_cache_t *arp_sup_cache_db,
                           uint32_t ip_addr);

/* Lock-free read. Returned pointer stays valid for DP_TABLE_GC_DELAY_MS after the
 * entry is deleted. */
dp_arp_sup_cache_entry_t *
arp_sup_cache_entry_lookup(arp_sup_cache_t *arp_sup_cache_db,
                           uint32_t ip_addr);


void 
dp_arp_sup_cache_db_destroy(arp_sup_cache_t *arp_sup_cache_db);

/* On dp_ev_dis only */
void
dp_arp_sup_cache_db_print(arp_sup_cache_t *arp_sup_cache_db);

#endif /* __ARP_SUPPRESSION__ */
