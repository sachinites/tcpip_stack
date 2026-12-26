/*
 * =============================================================================
 * File: dp_defer_free.c
 * Description: Deferred free of memory which packet threads may still be reading.
 * =============================================================================
 */

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>

#include "dp_defer_free.h"
#include "dp_const.h"
#include "dp_ctx.h"
#include "../libs/EventDispatcher/event_dispatcher.h"
#include "../libs/LinuxMemoryManager/uapi_mm.h"

struct dp_defer_free_node_ {
    dp_defer_free_node_t *next;
    uint64_t queued_at_ms;
    app_call_back free_fn;
    void *obj;
};

static uint64_t
dp_defer_free_now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void
dp_defer_free_timer_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size);

static void
dp_defer_free_arm_timer(dp_ctx_t *dp_ctx)
{
    dp_ctx->defer_free_q.timer_armed = true;
    timer_register_app_event(DP_TIMER(dp_ctx),
                             dp_defer_free_timer_cbk,
                             NULL, 0,
                             DP_TABLE_GC_DELAY_MS,
                             0);
}

static void
dp_defer_free_timer_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size)
{
    dp_ctx_t *dp_ctx = (dp_ctx_t *)ev_dis->app_data;
    dp_defer_free_q_t *q = &dp_ctx->defer_free_q;
    uint64_t now_ms = dp_defer_free_now_ms();

    (void)arg;
    (void)arg_size;

    while (q->head && now_ms - q->head->queued_at_ms >= DP_TABLE_GC_DELAY_MS) {

        dp_defer_free_node_t *node = q->head;

        q->head = node->next;
        if (!q->head)
            q->tail = NULL;

        node->free_fn(ev_dis, node->obj, 0);
        XFREE(node);

        /* free_fn may have queued objects, which must not look older than 'now' */
        now_ms = dp_defer_free_now_ms();
    }

    q->timer_armed = false;
    if (q->head)
        dp_defer_free_arm_timer(dp_ctx);
}

void
dp_defer_free(dp_ctx_t *dp_ctx, app_call_back free_fn, void *obj)
{
    dp_defer_free_q_t *q = &dp_ctx->defer_free_q;
    dp_defer_free_node_t *node;

    assert(dp_ctx->dp_ev_dis.thread &&
           pthread_equal(pthread_self(), *dp_ctx->dp_ev_dis.thread));

    node = (dp_defer_free_node_t *)XCALLOC2(0, 1, dp_defer_free_node_t);
    assert(node);
    node->queued_at_ms = dp_defer_free_now_ms();
    node->free_fn = free_fn;
    node->obj = obj;

    if (q->tail)
        q->tail->next = node;
    else
        q->head = node;
    q->tail = node;

    if (!q->timer_armed)
        dp_defer_free_arm_timer(dp_ctx);
}
