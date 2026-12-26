/*
 * =============================================================================
 * File: dp_hash_gc.h
 * Description: Slot recycling for rte_hash tables with lock-free readers.
 * =============================================================================
 *
 * With RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF, rte_hash_del_key() does not give
 * the key slot back to the table. The application must do it with
 * rte_hash_free_key_with_position(), once no reader can be using the slot.
 * Otherwise the table is full after 'entries' deletions, however few keys it holds.
 *
 * Deleted slots wait in a FIFO owned by the table, and are given back by the next
 * add, DP_TABLE_GC_DELAY_MS after the deletion at the earliest. There is no timer,
 * so nothing is left pending on a table which is being destroyed.
 *
 * Writers must modify the hash through this API only, on dp_ev_dis. Packet threads
 * only do lookups, which are lock-free.
 * =============================================================================
 */

#ifndef __DP_HASH_GC__
#define __DP_HASH_GC__

#include <stdint.h>
#include <pthread.h>

struct rte_hash;
typedef struct dp_hash_gc_node_ dp_hash_gc_node_t;

typedef struct dp_hash_gc_ {
    pthread_mutex_t lock;
    dp_hash_gc_node_t *head;    /* oldest deletion */
    dp_hash_gc_node_t *tail;
} dp_hash_gc_t;

void dp_hash_gc_init(dp_hash_gc_t *gc);

/* Forget the pending slots, and free their memory. The hash itself is not touched */
void dp_hash_gc_destroy(dp_hash_gc_t *gc);

/* Same return value as rte_hash_add_key_data() */
int dp_hash_gc_add_key_data(struct rte_hash *hash, dp_hash_gc_t *gc,
                            const void *key, void *data);

/* Same return value as rte_hash_del_key(). If the key was found, 'mem' (may be NULL)
    is freed together with the slot. */
int32_t dp_hash_gc_del_key(struct rte_hash *hash, dp_hash_gc_t *gc,
                           const void *key, void *mem);

/* rte_hash_reset() : all slots are free again, including the pending ones */
void dp_hash_gc_reset(struct rte_hash *hash, dp_hash_gc_t *gc);

#endif /* __DP_HASH_GC__ */
