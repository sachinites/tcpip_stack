/*
 * =============================================================================
 * File: dp_hash_gc.c
 * Description: Slot recycling for rte_hash tables with lock-free readers.
 * =============================================================================
 */

#include <assert.h>
#include <stdlib.h>
#include <time.h>

#include <rte_hash.h>

#include "dp_hash_gc.h"
#include "dp_const.h"
#include "../libs/LinuxMemoryManager/uapi_mm.h"

struct dp_hash_gc_node_ {
    dp_hash_gc_node_t *next;
    uint64_t deleted_at_ms;
    void *mem;
    int32_t pos;
};

static uint64_t
dp_hash_gc_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void
dp_hash_gc_free_head(dp_hash_gc_t *gc)
{
    dp_hash_gc_node_t *node = gc->head;

    gc->head = node->next;
    if (!gc->head)
        gc->tail = NULL;
    XFREE(node->mem);
    XFREE(node);
}

static void
dp_hash_gc_drop_all(dp_hash_gc_t *gc)
{
    while (gc->head)
        dp_hash_gc_free_head(gc);
}

/* Give back the slots whose grace period is over */
static void
dp_hash_gc_reclaim(struct rte_hash *hash, dp_hash_gc_t *gc)
{
    uint64_t now_ms;

    if (!gc->head)
        return;

    now_ms = dp_hash_gc_now_ms();
    while (gc->head && now_ms - gc->head->deleted_at_ms >= DP_TABLE_GC_DELAY_MS) {
        rte_hash_free_key_with_position(hash, gc->head->pos);
        dp_hash_gc_free_head(gc);
    }
}

void
dp_hash_gc_init(dp_hash_gc_t *gc)
{
    pthread_mutex_init(&gc->lock, NULL);
    gc->head = NULL;
    gc->tail = NULL;
}

void
dp_hash_gc_destroy(dp_hash_gc_t *gc)
{
    dp_hash_gc_drop_all(gc);
    pthread_mutex_destroy(&gc->lock);
}

int
dp_hash_gc_add_key_data(struct rte_hash *hash, dp_hash_gc_t *gc,
                        const void *key, void *data)
{
    int rc;

    pthread_mutex_lock(&gc->lock);
    dp_hash_gc_reclaim(hash, gc);
    rc = rte_hash_add_key_data(hash, key, data);
    pthread_mutex_unlock(&gc->lock);
    return rc;
}

int32_t
dp_hash_gc_del_key(struct rte_hash *hash, dp_hash_gc_t *gc,
                   const void *key, void *mem)
{
    dp_hash_gc_node_t *node;
    int32_t pos;

    pthread_mutex_lock(&gc->lock);
    pos = rte_hash_del_key(hash, key);
    if (pos >= 0) {
        node = (dp_hash_gc_node_t *)XCALLOC2(0, 1, dp_hash_gc_node_t);
        assert(node);
        node->deleted_at_ms = dp_hash_gc_now_ms();
        node->mem = mem;
        node->pos = pos;
        if (gc->tail)
            gc->tail->next = node;
        else
            gc->head = node;
        gc->tail = node;
    }
    pthread_mutex_unlock(&gc->lock);
    return pos;
}

void
dp_hash_gc_reset(struct rte_hash *hash, dp_hash_gc_t *gc)
{
    pthread_mutex_lock(&gc->lock);
    dp_hash_gc_drop_all(gc);
    rte_hash_reset(hash);
    pthread_mutex_unlock(&gc->lock);
}
