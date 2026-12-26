/*
 * =============================================================================
 * File: dp_defer_free.h
 * Description: Deferred free of memory which packet threads may still be reading.
 * =============================================================================
 *
 * dp_ev_dis unlinks an object first, so that no new reader can find it, and then
 * calls dp_defer_free(). The object is freed on dp_ev_dis, DP_TABLE_GC_DELAY_MS later
 * at the earliest.
 *
 * All the objects of a dp_ctx wait in one FIFO, with one timer. A timer per object does
 * not scale: the wheel timer inserts the timers registered during a tick in a sorted
 * list one by one, with a lock held which dp_ev_dis needs to register the next one.
 * =============================================================================
 */

#ifndef __DP_DEFER_FREE__
#define __DP_DEFER_FREE__

#include <stdbool.h>
#include "../libs/libtimer/WheelTimer.h"

typedef struct dp_ctx_ dp_ctx_t;
typedef struct dp_defer_free_node_ dp_defer_free_node_t;

/* Only dp_ev_dis uses it, there is no lock */
typedef struct dp_defer_free_q_ {
    dp_defer_free_node_t *head;     /* oldest */
    dp_defer_free_node_t *tail;
    bool timer_armed;
} dp_defer_free_q_t;

/* free_fn(ev_dis, obj, 0) is called on dp_ev_dis after the grace period. It may itself
    call dp_defer_free(). To be called on dp_ev_dis only. */
void dp_defer_free(dp_ctx_t *dp_ctx, app_call_back free_fn, void *obj);

#endif /* __DP_DEFER_FREE__ */
