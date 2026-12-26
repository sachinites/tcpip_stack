/*
 * arp_sup_cache.cpp — ARP suppression cache (DPDK rte_hash).
 *
 * CRUD mirrors arp.c / mac_table.cpp:
 *   - RW_CONCURRENCY_LF for lock-free readers + single writer
 *   - values are heap entry pointers owned by this module
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_errno.h>

#include "arp_sup_cache.h"
#include "../../dp_ctx.h"
#include "../../dp_uapi.h"
#include "../../../libs/LinuxMemoryManager/uapi_mm.h"
#include "../../../utils.h"
#include "../../../CLIBuilder/libcli.h"

#define ARP_SUP_HASH_ENTRIES  1024

void
arp_sup_cache_init(arp_sup_cache_t **arp_sup_cache_db)
{
    static uint32_t seq;
    char hash_name[RTE_HASH_NAMESIZE];
    uint32_t id;

    assert(arp_sup_cache_db);

    id = __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
    snprintf(hash_name, sizeof(hash_name), "arp_sup_%u", id);

    struct rte_hash_parameters params = {};
    params.name               = hash_name;
    params.entries            = ARP_SUP_HASH_ENTRIES;
    params.key_len            = sizeof(arp_sup_hash_key_t);
    params.hash_func          = rte_jhash;
    params.hash_func_init_val = 0;
    params.socket_id          = 0;
    /* Lock-free readers + single writer; no hugepage rte_ring required. */
    params.extra_flag         = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF;

    *arp_sup_cache_db = (arp_sup_cache_t *)XCALLOC2(0, 1, arp_sup_cache_t);
    dp_hash_gc_init(&(*arp_sup_cache_db)->gc);
    (*arp_sup_cache_db)->hash = rte_hash_create(&params);
    if (!(*arp_sup_cache_db)->hash) {
        cprintf("Error: arp_sup_cache rte_hash_create failed: %s\n",
                rte_strerror(rte_errno));
        dp_arp_sup_cache_db_destroy(*arp_sup_cache_db);
        *arp_sup_cache_db = NULL;
    }
}

bool
arp_sup_cache_entry_insert(dp_ctx_t *dp_ctx,
                           arp_sup_cache_t *arp_sup_cache_db,
                           uint32_t ip_addr,
                           mac_addr_t *mac_Addr)
{
    arp_sup_hash_key_t key = { ip_addr, 0 };
    void *data = NULL;
    dp_arp_sup_cache_entry_t *entry;
    int rc;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!arp_sup_cache_db || !mac_Addr)
        return false;

    if (rte_hash_lookup_data(arp_sup_cache_db->hash, &key, &data) >= 0) {
        entry = (dp_arp_sup_cache_entry_t *)data;
        memcpy(entry->mac_Addr.mac, mac_Addr->mac, MAC_ADDR_SIZE);
        return true;
    }

    entry = (dp_arp_sup_cache_entry_t *)XCALLOC2(0, 1, dp_arp_sup_cache_entry_t);
    if (!entry)
        return false;

    entry->ip_addr = ip_addr;
    memcpy(entry->mac_Addr.mac, mac_Addr->mac, MAC_ADDR_SIZE);

    rc = dp_hash_gc_add_key_data(arp_sup_cache_db->hash, &arp_sup_cache_db->gc,
                                 &key, entry);
    if (rc < 0) {
        XFREE(entry);
        return false;
    }
    return true;
}

bool
arp_sup_cache_entry_delete(dp_ctx_t *dp_ctx,
                           arp_sup_cache_t *arp_sup_cache_db,
                           uint32_t ip_addr)
{
    arp_sup_hash_key_t key = { ip_addr, 0 };
    void *data = NULL;

    ASSERT_ON_DP_EV_DIS(dp_ctx);

    if (!arp_sup_cache_db)
        return false;

    if (rte_hash_lookup_data(arp_sup_cache_db->hash, &key, &data) < 0)
        return false;

    /* The entry is freed after the grace period, together with its slot */
    return dp_hash_gc_del_key(arp_sup_cache_db->hash, &arp_sup_cache_db->gc,
                              &key, data) >= 0;
}

dp_arp_sup_cache_entry_t *
arp_sup_cache_entry_lookup(arp_sup_cache_t *arp_sup_cache_db,
                           uint32_t ip_addr)
{
    arp_sup_hash_key_t key = { ip_addr, 0 };
    void *data = NULL;

    if (!arp_sup_cache_db)
        return NULL;

    if (rte_hash_lookup_data(arp_sup_cache_db->hash, &key, &data) < 0)
        return NULL;

    return (dp_arp_sup_cache_entry_t *)data;
}

void
dp_arp_sup_cache_db_destroy(arp_sup_cache_t *arp_sup_cache_db)
{
    uint32_t next = 0;
    const void *key;
    void *data;

    if (!arp_sup_cache_db)
        return;

    while (arp_sup_cache_db->hash &&
           rte_hash_iterate(arp_sup_cache_db->hash, &key, &data, &next) >= 0) {
        XFREE(data);
    }

    rte_hash_free(arp_sup_cache_db->hash);
    dp_hash_gc_destroy(&arp_sup_cache_db->gc);
    XFREE(arp_sup_cache_db);
}


void
dp_arp_sup_cache_db_print(arp_sup_cache_t *arp_sup_cache_db)
{
    uint32_t next = 0;
    const void *key;
    void *data;
    int count = 0;

    if (!arp_sup_cache_db)
        return;

    cprintf("%-16s  %-17s  %s\n", "IP Address", "MAC Address", "Supp Count");
    cprintf("%-16s  %-17s  %s\n",
            "----------------", "-----------------", "----------");

    while (rte_hash_iterate(arp_sup_cache_db->hash, &key, &data, &next) >= 0) {
        dp_arp_sup_cache_entry_t *entry = (dp_arp_sup_cache_entry_t *)data;
        char ip_str[IPV4_ADDR_LEN_STR];
        char mac_str[18];

        ip_ntop(entry->ip_addr, (c_string)ip_str);
        snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
                 entry->mac_Addr.mac[0], entry->mac_Addr.mac[1],
                 entry->mac_Addr.mac[2], entry->mac_Addr.mac[3],
                 entry->mac_Addr.mac[4], entry->mac_Addr.mac[5]);
        cprintf("%-16s  %-17s  %u\n",
                ip_str, mac_str, entry->supp_count);
        count++;
    }

    if (!count)
        cprintf("(empty)\n");
    else
        cprintf("Total : %d\n", count);
}
