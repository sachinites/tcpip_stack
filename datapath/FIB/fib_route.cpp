#include <string.h>
#include <cstdlib>
#include "../../router_init.h"
#include "fib.h"
#include "fib_route.h"
#include "fib_error.h"
#include "fib_nh.h"
#include "../../lmm_enums.h"
#include "../../libs/mtrie/mtrie.h"
#include "../../libs/mtrie/atomic_mtrie.h"
#include "../../libs/BitOp/bitmap.h"
#include "../../libs/Tracer/tracer.h"
#include "../../libs/common/cmn_prefix.h"
#include "../../libs/LinuxMemoryManager/uapi_mm.h"
#include "../flows/flow_mgr.h"
#include "../dp_const.h"

inline void 
fib_set_nh_idx(
    uint64_t *p, 
    uint32_t inhidx, 
    uint32_t nhidx) {

    *p = inhidx;
    *p = *p << 32;
    *p |= nhidx;
}

static inline bool 
fib_nh_idx_compare(
    uint64_t p, 
    uint32_t inhidx,
    uint32_t nhidx) {

    uint64_t temp;
    fib_set_nh_idx (&temp, inhidx, nhidx);
    return temp == p;
}

#define FIB_GC_TIMER 5

struct fib_garbage_data_t {

    atomic_mtrie_node_t *garbage_node;
    wheel_timer_elem_t *wh_elem;
    bool add;
};

static void 
fib_atomic_mtrie_garbage_collector_cbk(event_dispatcher_t *ev_dis, 
                                        void *data, uint32_t data_size) {

    struct fib_garbage_data_t *gc_data = (struct fib_garbage_data_t *)data;

    if (gc_data->add) 
        atomic_mtrie_prefix_insert_delete_discarded_node(gc_data->garbage_node);
    else 
        atomic_mtrie_prefix_delete_delete_discarded_node(gc_data->garbage_node);

    free (gc_data);
}

static void 
fib_atomic_mtrie_garbage_collector (dp_ctx_t *dp_ctx, 
                                    atomic_mtrie_node_t *garbage_node,
                                    bool add) {

    struct fib_garbage_data_t *gc_data = 
        (struct fib_garbage_data_t *)malloc(sizeof (struct fib_garbage_data_t));

    gc_data->garbage_node = garbage_node;
    gc_data->add = add;

    gc_data->wh_elem =  timer_register_app_event (DP_TIMER(dp_ctx), 
                            fib_atomic_mtrie_garbage_collector_cbk, 
                            (void *)gc_data,
                            sizeof (*gc_data),
                            (FIB_GC_TIMER * 1000), 0);
}

static void
fib_route_gc_free_cbk(event_dispatcher_t *ev_dis, void *arg, uint32_t arg_size) {

    (void)ev_dis;
    (void)arg_size;

    fib_route_t *route = (fib_route_t *)arg;
    XFREE(route);
}

/* Schedule deferred free of a route which has already been removed from the FIB.
    Forwarding threads may have looked it up just before it was removed. */
static void
fib_route_schedule_gc(dp_ctx_t *dp_ctx, fib_route_t *route) {

    timer_register_app_event(DP_TIMER(dp_ctx),
                             fib_route_gc_free_cbk,
                             (void *)route,
                             sizeof(*route),
                             DP_TABLE_GC_DELAY_MS,
                             0);
}

fib_error_t 
fib_add_route (dp_ctx_t *dp_ctx,
        fib_t *fib, 
        cmn_prefix_t *prefix, 
        uint32_t inh_idx,
        uint32_t nh_idx, 
        fib_nh_t *nh) {
    
    char route_str[48];
    char nh_str[48];

    tracer (dp_ctx->dptr, DFIB_DET, 
        "FIB[%s] : Adding Route %s with NH Index (%s)%u\n", 
        fib->name,
        cmn_prefix_to_string(prefix, &route_str),
        cmn_prefix_to_string(&nh->fwd_info->nh_addr, &nh_str), nh_idx);

    /* Handle based on FIB type (IP vs MPLS) */
    if (prefix->afi == AF_IPV4 || 
            prefix->afi == AF_IPV6) {
        
        /* Convert prefix to bitmap format for mtrie */
        bitmap_t bm_prefix, bm_mask;
        bitmap_init(&bm_prefix, afi_stride_len(prefix->afi));
        bitmap_init(&bm_mask, afi_stride_len(prefix->afi));

        /* Convert prefix to bitmap */
        cmn_prefix_to_bitmap(prefix, &bm_prefix);
        cmn_prefix_to_wildcard_bitmap(prefix, &bm_mask);
        
        fib_route_t *route = (fib_route_t *)XCALLOC2(0, 1, fib_route_t);

        /* Try to insert or lookup existing route in mtrie */
        atomic_mtrie_node_t *waste_node = NULL;
        atomic_mtrie_node_t *result_node = NULL;
        mtrie_ops_result_code_t result = atomic_mtrie_insert_prefix(
            fib->u.rts.lpm,
            &bm_prefix,
            &bm_mask,
            afi_stride_len(prefix->afi),
            (void*) route,
            &result_node,
            &waste_node);

        /* Free bitmaps */
        bitmap_free_internal(&bm_prefix);
        bitmap_free_internal(&bm_mask);

        /* Check result */
        if (result == MTRIE_INSERT_FAILED) {

            tracer (dp_ctx->dptr, DFIB | DERR, 
                "FIB[%s] : Route %s : FIB installation failed\n", 
                fib->name, route_str);
        
            XFREE(route);
            return FIB_ERROR_INSERT_FAILED;
        }
        
        /* If this is a new route, allocate and initialize */
        if (result == MTRIE_INSERT_SUCCESS) {

            if (waste_node) {
                fib_atomic_mtrie_garbage_collector(dp_ctx, waste_node, true);
            }
        
            /* Allocate and copy prefix */
            memcpy(&route->prefix, prefix, sizeof(cmn_prefix_t));
            
            /* Initialize nexthop arrays */
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                route->nh_idx[i] = 0;
                route->nhs[i] = NULL;
            }
            
            /* Initialize ECMP round-robin index */
            route->nh_index = 0;
            
            /* Add first nexthop */
            fib_set_nh_idx (&route->nh_idx[0], inh_idx, nh_idx);
            route->nhs[0] = nh;
            
            /* Reference the nexthop */
            fib_nh_reference(nh);

            /* Add route to linkedlist as well */
            init_glthread(&route->glue);
            Fglthread_add_last(&fib->u.rts.rt_lst_head, &route->glue);

            /* Flows may have been using a less specific route */
            dp_flow_mgr_revalidate_l3_flows(dp_ctx, prefix);

            tracer (dp_ctx->dptr, DFIB_DET, 
                "FIB[%s] : Route %s : New route created and installed, Nexthop : %s(%u)\n", 
                fib->name, route_str, nh_str, nh_idx);
            
        } else if (result == MTRIE_INSERT_DUPLICATE) {
            
            /* Route already exists, add nexthop to ECMP group */
            route = (fib_route_t *)result_node->data;
            
            int empty_slot = -1;

            /* Check if this nexthop already exists */
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {

                if (!route->nhs[i]) empty_slot = i;

                if (route->nhs[i] && 
                    fib_nh_idx_compare(route->nh_idx[i], inh_idx, nh_idx)) {

                    tracer (dp_ctx->dptr, DFIB_DET | DERR, 
                        "FIB[%s] : Error : Route %s : Attempt to add Duplicate Nexthop : %s(%u)\n", 
                        fib->name, route_str, nh_str, nh_idx);
                    return FIB_ERROR_NEXTHOP_DUP_NEXTHOP;
                }
            }
            
            /* Check if ECMP limit reached */
            if (empty_slot == -1) {

                tracer (dp_ctx->dptr, DFIB_DET | DERR, 
                    "FIB[%s] : Error : Route %s : Nexthop %s(%u) rejected, ECMP limit reached\n", 
                    fib->name, route_str, nh_str, nh_idx);                
                return FIB_ERROR_ECMP_LIMIT;
            }
            
            /* Add nexthop to ECMP group */
            fib_set_nh_idx (&route->nh_idx[empty_slot], inh_idx, nh_idx);
            route->nhs[empty_slot] = nh;

            /* Reference the nexthop */
            fib_nh_reference(nh);

            tracer (dp_ctx->dptr, DFIB_DET, 
                "FIB[%s] : Route %s : Existing route, added new Nexthop : %s(%u)\n", 
                fib->name, route_str, nh_str, nh_idx);
        }
        
    } else if (prefix->afi == AF_LABEL) {
        
        /* Look up existing route by label */
        uint32_t label = prefix->u.mpls_label;
        fib_route_t *route = fib_label_table_lookup(fib->u.label_tbl, label);
        
        if (!route) {
            /* Route doesn't exist, create new one */
            route = (fib_route_t *)XCALLOC2(0, 1, fib_route_t);
            if (!route) {
                return FIB_ERROR_ALLOC_FAILED;
            }
            
            /* Allocate and copy prefix */
            memcpy(&route->prefix, prefix, sizeof(cmn_prefix_t));
            
            /* Initialize nexthop arrays */
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                route->nh_idx[i] = 0;
                route->nhs[i] = NULL;
            }
            
            /* Initialize ECMP round-robin index */
            route->nh_index = 0;
            
            /* Add first nexthop */
            fib_set_nh_idx (&route->nh_idx[0], inh_idx, nh_idx);
            route->nhs[0] = nh;
            
            /* Insert into label table, forwarding threads use the route from now on */
            if (!fib_label_table_insert(fib->u.label_tbl, label, route)) {
                XFREE(route);
                return FIB_ERROR_INSERT_FAILED;
            }
            
            /* Reference the nexthop */
            fib_nh_reference(nh);

            tracer (dp_ctx->dptr, DFIB_DET, 
                "FIB[%s] : Route %s : New route created and installed, Nexthop : %s(%u)\n", 
                fib->name, route_str, nh_str, nh_idx);
            
        } else {
            /* Route exists, add nexthop to ECMP group */
            
            /* Check if this nexthop already exists */
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {

                if (route->nhs[i] && 
                    fib_nh_idx_compare(route->nh_idx[i], inh_idx, nh_idx)) {

                    tracer (dp_ctx->dptr, DFIB_DET | DERR, 
                        "FIB[%s] : Error : Route %s : Attempt to add Duplicate Nexthop : %s(%u)\n", 
                        fib->name, route_str, nh_str, nh_idx);
                    return FIB_ERROR_NEXTHOP_DUP_NEXTHOP;
                }
            }
            
            /* Find empty slot for new nexthop */
            int empty_slot = -1;
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                if (route->nhs[i] == NULL) {
                    empty_slot = i;
                    break;
                }
            }
            
            /* Check if ECMP limit reached */
            if (empty_slot == -1) {
                return FIB_ERROR_ECMP_LIMIT;
            }
            
            /* Add nexthop to ECMP group */
            fib_set_nh_idx (&route->nh_idx[empty_slot], inh_idx, nh_idx);
            __atomic_store_n(&route->nhs[empty_slot], nh, __ATOMIC_RELEASE);
            
            /* Reference the nexthop */
            fib_nh_reference(nh);

            tracer (dp_ctx->dptr, DFIB_DET, 
                "FIB[%s] : Route %s : Existing route, added new Nexthop : %s(%u)\n", 
                fib->name, route_str, nh_str, nh_idx);
        }
        
    } else {
        /* Unsupported AFI */
        assert(0);
        return FIB_ERROR_INVALID_PARAM;
    }
    
    return FIB_ERROR_SUCCESS;
}

fib_error_t 
fib_del_route (dp_ctx_t *dp_ctx,
               fib_t *fib, 
               cmn_prefix_t *prefix, 
               uint32_t inh_idx,
               uint32_t nh_idx) {
    
    char route_str[48];

    tracer (dp_ctx->dptr, DFIB_DET, 
        "FIB[%s] : Deleting NH Index (%u) from Route %s\n", 
        fib->name,
        nh_idx,
        cmn_prefix_to_string(prefix, &route_str));

    /* Handle based on FIB type (IP vs MPLS) */
    if (prefix->afi == AF_IPV4 || prefix->afi == AF_IPV6) {
        
        /* Convert prefix to bitmap format for mtrie lookup */
        bitmap_t bm_prefix, bm_mask;
        bitmap_init(&bm_prefix, prefix->afi == AF_IPV4 ? 32 : 128);
        bitmap_init(&bm_mask, prefix->afi == AF_IPV4 ? 32 : 128);
        cmn_prefix_to_bitmap(prefix, &bm_prefix);
        cmn_prefix_to_wildcard_bitmap(prefix, &bm_mask);
        
        /* Look up route in mtrie */
        atomic_mtrie_node_t *mnode = atomic_mtrie_exact_prefix_match_search(
            fib->u.rts.lpm,
            &bm_prefix,
            &bm_mask);
        
        /* Free bitmaps */
        bitmap_free_internal(&bm_prefix);
        bitmap_free_internal(&bm_mask);
        
        /* Check if route exists */
        if (!mnode || !mnode->data) {

            tracer (dp_ctx->dptr, DERR, 
                "FIB[%s] : Route %s : Not found for deletion\n", 
                fib->name, route_str);
            return FIB_ERROR_ROUTE_NOT_FOUND;
        }
        
        fib_route_t *route = (fib_route_t *)mnode->data;
        
        /* Find and remove the nexthop */
        bool found = false;
        int nh_slot = -1;
        
        for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
            if (route->nhs[i] && 
                fib_nh_idx_compare(route->nh_idx[i], inh_idx, nh_idx)) {
                found = true;
                nh_slot = i;
                break;
            }
        }
        
        if (!found) {
            return FIB_ERROR_NEXTHOP_NOT_FOUND;
        }
        
        /* Remove nexthop from route first, so that forwarding threads cannot
           pick it up anymore once its grace period has started */
        fib_nh_t *nh = route->nhs[nh_slot];
        __atomic_store_n(&route->nhs[nh_slot], (fib_nh_t *)NULL, __ATOMIC_RELEASE);
        route->nh_idx[nh_slot] = 0;

        /* Dereference the nexthop */
        fib_nh_dereference(dp_ctx, fib, nh);
        
        /* Check if route still has any nexthops */
        int remaining_nhs = 0;
        for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
            if (route->nhs[i]) {
                remaining_nhs++;
            }
        }
        
        tracer (dp_ctx->dptr, DFIB_DET, 
            "FIB[%s] : Route %s : Deleted Nexthop (%u), Remaining NHs: %d\n", 
            fib->name, route_str, nh_idx, remaining_nhs);

        /* If no nexthops remain, delete the route */
        if (remaining_nhs == 0) {
            
            /* Remove from mtrie - reinitialize bitmaps for delete operation */
            bitmap_init(&bm_prefix, prefix->afi == AF_IPV4 ? 32 : 128);
            bitmap_init(&bm_mask, prefix->afi == AF_IPV4 ? 32 : 128);
            cmn_prefix_to_bitmap(prefix, &bm_prefix);
            cmn_prefix_to_wildcard_bitmap(prefix, &bm_mask);
            
            void *app_data = NULL;
            atomic_mtrie_node_t *waste_node = NULL;
            mtrie_ops_result_code_t result = atomic_mtrie_delete_prefix(
                fib->u.rts.lpm,
                &bm_prefix,
                &bm_mask,
                &app_data,
                &waste_node);
            
            bitmap_free_internal(&bm_prefix);
            bitmap_free_internal(&bm_mask);
            
            assert (result == MTRIE_DELETE_SUCCESS);

            if (waste_node) {
                fib_atomic_mtrie_garbage_collector(dp_ctx, waste_node, false);
            }
            
            /* Remove from list*/
            remove_Fglthread(&fib->u.rts.rt_lst_head, &route->glue);

            /* Free route structure after the grace period */
            tracer (dp_ctx->dptr, DFIB_DET, 
                "FIB[%s] : Route %s Deleted. No remaining nexthops\n", 
                fib->name, route_str);
            fib_route_schedule_gc(dp_ctx, route);
        }

        /* The nexthop, or the route, is not used anymore for these destinations */
        dp_flow_mgr_revalidate_l3_flows(dp_ctx, prefix);
        
    } else if (prefix->afi == AF_LABEL) {
        
        /* Look up existing route by label */
        uint32_t label = prefix->u.mpls_label;
        fib_route_t *route = fib_label_table_lookup(fib->u.label_tbl, label);
        
        if (!route) {

            tracer (dp_ctx->dptr, DERR, 
                "FIB[%s] : Route %s : Not found for deletion\n", 
                fib->name, route_str);
            return FIB_ERROR_ROUTE_NOT_FOUND;
        }
        
        /* Find and remove the nexthop */
        bool found = false;
        int nh_slot = -1;
        
        for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
            if (route->nhs[i] && 
                fib_nh_idx_compare(route->nh_idx[i], inh_idx, nh_idx)) {
                found = true;
                nh_slot = i;
                break;
            }
        }
        
        if (!found) {
            tracer (dp_ctx->dptr, DERR, 
                "FIB[%s] : Route %s : Nexthop (%u) not found for deletion\n", 
                fib->name, route_str, nh_idx);
            return FIB_ERROR_NEXTHOP_NOT_FOUND;
        }
        
        /* Remove nexthop from route first, so that forwarding threads cannot
           pick it up anymore once its grace period has started */
        fib_nh_t *nh = route->nhs[nh_slot];
        __atomic_store_n(&route->nhs[nh_slot], (fib_nh_t *)NULL, __ATOMIC_RELEASE);
        route->nh_idx[nh_slot] = 0;

        /* Dereference the nexthop */
        fib_nh_dereference(dp_ctx, fib, nh);
        
        /* Check if route still has any nexthops */
        int remaining_nhs = 0;
        for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
            if (route->nhs[i]) {
                remaining_nhs++;
            }
        }
        
        tracer (dp_ctx->dptr, DFIB_DET, 
            "FIB[%s] : Route %s : Deleted Nexthop (%u), Remaining NHs: %d\n", 
            fib->name, route_str, nh_idx, remaining_nhs);

        /* If no nexthops remain, delete the route */
        if (remaining_nhs == 0) {
            
            /* Remove from label table */
            fib_route_t *removed_route = fib_label_table_remove(fib->u.label_tbl, label);
            
            assert (removed_route == route);
            
            /* Free route structure after the grace period */
            tracer (dp_ctx->dptr, DFIB_DET, 
                "FIB[%s] : Route %s Deleted. No remaining nexthops\n", 
                fib->name, route_str);
            fib_route_schedule_gc(dp_ctx, route);
        }
        
    } else {
        assert(0);
        /* Unsupported AFI */
        return FIB_ERROR_INVALID_PARAM;
    }
    
    return FIB_ERROR_SUCCESS;
}
