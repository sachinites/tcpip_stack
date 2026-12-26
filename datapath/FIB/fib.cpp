/*
 * =====================================================================================
 *
 *       Filename:  fib.cpp
 *
 *    Description:  FIB (Forwarding Information Base) implementation using mtrie data
 *                  structure. This simulates a hardware forwarding engine.
 *
 *                  The FIB supports multiple address families (AFI):
 *                  - IPv4 (32-bit addresses)
 *                  - IPv6 (128-bit addresses)
 *                  - MPLS Labels (20-bit labels)
 *                  - MAC addresses (48-bit addresses)
 *
 *                  Key Features:
 *                  - Fast LPM (Longest Prefix Match) lookups using mtrie
 *                  - ECMP (Equal Cost Multi-Path) support
 *                  - MPLS label stack operations (push, pop, swap)
 *                  - Hardware FIB simulation
 *
 * =====================================================================================
 */

#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include "../../lmm_enums.h"
#include "../../libs/common/mpls_lstack.h"
#include "../Vrfs/dp_vrf.h"
#include "fib.h"
#include "../../libs/pkt-block/pkt_mbuf.h"
#include "../../libs/mtrie/mtrie.h"
#include "../../libs/mtrie/atomic_mtrie.h"
#include "fib_api.h"
#include "fib_route.h"
#include "fib_nh.h"
#include "../../RTM/rtm_fib_common.h"
#include "../../RTM/rtm_priv_api.h"
#include "../../libs/LinuxMemoryManager/uapi_mm.h"
#include "../../Interface/InterfaceUApi.h"
#include "../Interface/dp_intf.h"

extern int
fib_nh_comp_fn(const avltree_node_t *node1, 
                const avltree_node_t *node2);

/* Slot of a label. Returns NULL if its block does not exist, and 'alloc' is false
    or there is no memory */
static fib_route_t **
fib_label_table_slot (fib_label_table_t *tbl, uint32_t mpls_label, bool alloc) {

    uint32_t label = mpls_label_get_value(mpls_label);
    fib_label_block_t **slot = &tbl->blocks[label >> FIB_LABEL_BLOCK_BITS];
    fib_label_block_t *block = __atomic_load_n(slot, __ATOMIC_ACQUIRE);

    if (!block) {

        if (!alloc) return NULL;
        block = (fib_label_block_t *)calloc(1, sizeof(fib_label_block_t));
        if (!block) return NULL;
        __atomic_store_n(slot, block, __ATOMIC_RELEASE);
    }

    return &block->routes[label & (FIB_LABEL_BLOCK_SIZE - 1)];
}

fib_route_t *
fib_label_table_lookup (fib_label_table_t *tbl, uint32_t mpls_label) {

    fib_route_t **slot = fib_label_table_slot(tbl, mpls_label, false);
    return slot ? __atomic_load_n(slot, __ATOMIC_ACQUIRE) : NULL;
}

bool
fib_label_table_insert (fib_label_table_t *tbl, uint32_t mpls_label, fib_route_t *route) {

    fib_route_t **slot = fib_label_table_slot(tbl, mpls_label, true);

    if (!slot) return false;
    assert(!*slot);
    __atomic_store_n(slot, route, __ATOMIC_RELEASE);
    __atomic_fetch_add(&tbl->count, 1, __ATOMIC_RELAXED);
    return true;
}

fib_route_t *
fib_label_table_remove (fib_label_table_t *tbl, uint32_t mpls_label) {

    fib_route_t **slot = fib_label_table_slot(tbl, mpls_label, false);
    fib_route_t *route = slot ? *slot : NULL;

    if (!route) return NULL;
    __atomic_store_n(slot, (fib_route_t *)NULL, __ATOMIC_RELEASE);
    __atomic_fetch_sub(&tbl->count, 1, __ATOMIC_RELAXED);
    return route;
}

fib_route_t *
fib_label_table_next (fib_label_table_t *tbl, uint32_t *iter) {

    while (*iter < (1U << FIB_LABEL_BITS)) {

        uint32_t label = *iter;
        fib_label_block_t *block = __atomic_load_n(
            &tbl->blocks[label >> FIB_LABEL_BLOCK_BITS], __ATOMIC_ACQUIRE);

        if (!block) {
            /* Skip to the first label of the next block */
            *iter = ((label >> FIB_LABEL_BLOCK_BITS) + 1) << FIB_LABEL_BLOCK_BITS;
            continue;
        }

        (*iter)++;
        fib_route_t *route = __atomic_load_n(
            &block->routes[label & (FIB_LABEL_BLOCK_SIZE - 1)], __ATOMIC_ACQUIRE);
        if (route) return route;
    }

    return NULL;
}

/**
 * Initialize FIB with appropriate stride length based on AFI
 * 
 * @param afi  Address Family Identifier (IPv4, IPv6, LABEL, MAC)
 * @return     Pointer to initialized FIB structure, NULL on failure
 *
 * Stride lengths:
 *   - IPv4: 32 bits
 *   - IPv6: 128 bits
 *   - MPLS: 20 bits
 *   - MAC:  48 bits
 */
fib_t *fib_init(dp_vrf_t *vrf, AFI_T afi, uint8_t vrf_id) {
    
    /* Allocate FIB structure */
    fib_t *fib = (fib_t *)XCALLOC2(0, 1, fib_t);
    
    /* Set AFI */
    fib->afi = afi;
    fib->vrf_id = vrf_id;
    
    snprintf (fib->name, sizeof(fib->name), "%s.%s",
              vrf ? vrf->vrf_name : "0",
              (afi == AF_IPV4) ? "inet" :
              (afi == AF_IPV6) ? "inet6" :
              (afi == AF_LABEL) ? "mpls" :
              (afi == AF_MAC) ? "mac" : "Unknown",
              vrf_id);

    switch (afi) {

        case AF_IPV4:
            fib->u.rts.lpm = (atomic_mtrie_t *)XCALLOC2(0, 1, atomic_mtrie_t);
            atomic_mtrie_init (fib->u.rts.lpm, 32);
            init_Fglthread(&fib->u.rts.rt_lst_head);
            break;
        case AF_IPV6:
            fib->u.rts.lpm = (atomic_mtrie_t *)XCALLOC2(0, 1, atomic_mtrie_t);
            atomic_mtrie_init (fib->u.rts.lpm, 128);
            init_Fglthread(&fib->u.rts.rt_lst_head);
            break;
        case AF_LABEL:
            fib->u.label_tbl = (fib_label_table_t *)calloc(1, sizeof(fib_label_table_t));
            assert(fib->u.label_tbl);
            break;
        default: ;
    }

    avltree_init (&fib->nhs, fib_nh_comp_fn);
    return fib;
}

fib_t *
fib_get (dp_ctx_t *dp_ctx, AFI_T afi, uint8_t vrf_id) {

    fib_t *fib;

    dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, vrf_id);

    switch (afi)
    {
    case AF_IPV4:
        fib = vrf->fib_inet0;
        break;
    case AF_IPV6:
        fib = vrf->fib_inet6;
        break;
    case AF_LABEL:
        fib = vrf->fib_mpls0;
        break;
    default:
        return NULL;
    }
    return fib;
}

fib_t *
fib_get_by_name (dp_ctx_t *dp_ctx, char *fib_name) {

    bool def_vrf = false;

    if (!fib_name) {
        return NULL;
    }

    /* Parse rtm_name in format: x.inet.y or x.inet6.y or x.mpls.y or x.mac.y 
       where x is vrf id and y is table id */
    char vrf_name[VRF_NAME_LEN] = {0};
    char afi_str[16] = {0};
    
    /* Parse the name format vrf.afi.table_id */
    if (sscanf(fib_name, "%[^.].%[^.]", vrf_name, afi_str) != 2) {
        return NULL;
    }

    if (vrf_name[0] == '0' && vrf_name[1] == '\0') {
        def_vrf = true;
    }

    /* Convert afi string to AFI_T */
    AFI_T afi;
    if (strcmp(afi_str, "inet") == 0) {
        afi = AF_IPV4;
    } else if (strcmp(afi_str, "inet6") == 0) {
        afi = AF_IPV6;
    } else if (strcmp(afi_str, "mpls") == 0) {
        afi = AF_LABEL;
    } else if (strcmp(afi_str, "mac") == 0) {
        afi = AF_MAC;
    } else {
        return NULL;
    }
    
    return dp_look_up_fib_by_name(dp_ctx, 
        def_vrf ? (char *)DEF_VRF_NAME : vrf_name, fib_name);
}

#if 0
/**
 * Forward a packet using the FIB
 * 
 * @param fib  Pointer to FIB structure
 * @param pkt  Packet block to forward
 * @return     0 on success, error code on failure
 *
 * This function performs:
 * 1. Extracts destination address from packet based on header type
 * 2. Performs lookup in FIB:
 *    - IPv4/IPv6: Longest Prefix Match (LPM) lookup
 *    - MPLS/MAC: Exact Match lookup
 * 3. Selects active nexthop (round-robin for ECMP)
 * 4. Applies MPLS label stack operations if present
 * 5. Decrements TTL for IP packets
 * 6. Marks packet for forwarding (simulates hardware forwarding)
 */
fib_error_t 
fib_forward(dp_ctx_t *dp_ctx, dp_vrf_t *vrf, struct rte_mbuf *pkt, uint8_t vrf_id) {
    
    /* Extract destination address from packet */
    fib_t *fib;
    fib_route_t *route;
    cmn_prefix_t dest;
    
    if (!fib_extract_dest_from_pkt(pkt, &dest)) {
        return FIB_ERROR_EXTRACT_DEST_FAILED;
    }

    fib = fib_get (dp_ctx, dest.afi, vrf_id);
   
    if (fib->afi == AF_LABEL) {

        route = fib_label_table_lookup(fib->u.label_tbl, dest.u.mpls_label);
        if (!route) return FIB_ERROR_ROUTE_NOT_FOUND;
    }
    else {

        bitmap_t bm_dest, bm_mask;
        cmn_prefix_to_bitmap(&dest, &bm_dest, &bm_mask);

        atomic_mtrie_node_t *mnode = atomic_mtrie_longest_prefix_match_search(
                                        fib->u.lpm, &bm_dest);

        bitmap_free_internal(&bm_dest);
        bitmap_free_internal(&bm_mask);

        if (!mnode) return FIB_ERROR_ROUTE_NOT_FOUND;
        route = (fib_route_t *)mnode->data;
        assert (route);
    }
    
    /* Get active nexthop (thread-safe round-robin for ECMP) */
    fib_nh_t *active_nh = NULL;

    active_nh = fib_get_active_nexthop(route);
    
    /* Forward packet to selected nexthop */
    return fib_forward_pkt_to_nh(dp_ctx, vrf, pkt, active_nh);
}
#endif 

/**
 * Display FIB contents
 * 
 * @param fib  Pointer to FIB structure
 *
 * Displays all routes in the FIB with their nexthops and label stacks.
 * Format is similar to standard routing table display.
 */
void fib_show(fib_t *fib) {

    cmn_prefix_t temp;
    
    if (!fib) {
        cprintf("Error: Invalid FIB\n");
        return;
    }
    
    /* Print header */
    printw("\n");
    cprintf("===============================================================================\n");
    cprintf("FIB Table (AFI: %s)\n", 
            fib->afi == AF_IPV4 ? "IPv4" :
            fib->afi == AF_IPV6 ? "IPv6" :
            fib->afi == AF_LABEL ? "MPLS" : "Unknown");
    cprintf("===============================================================================\n");
    
    int route_count = 0;
    char prefix_str[128];
    char nh_addr_str[128];
    
    /* Handle based on FIB type */
    if (fib->afi == AF_IPV4 || fib->afi == AF_IPV6) {
        
        /* IP routes - use mtrie */
        if (!fib->u.rts.lpm) {
            cprintf("Error: FIB LPM tree not initialized\n");
            return;
        }
        
        /* Check if FIB is empty */
        if (IS_GLTHREAD_LIST_EMPTY(&fib->u.rts.rt_lst_head.head)) {
            cprintf("FIB is empty\n");
            cprintf("===============================================================================\n\n");
            return;
        }
        
        cprintf("Lookup Method: Longest Prefix Match\n");
        //cprintf("Total Routes: %d\n", fib->u.lpm->N);
        cprintf("===============================================================================\n\n");
        
        /* Iterate through all routes in the mtrie */
        glthread_t *curr = NULL;
        fib_route_t *route;
        
        ITERATE_GLTHREAD_BEGIN(&fib->u.rts.rt_lst_head.head, curr) {
            
            route = (fib_route_t *)fib_route_to_lst_glue(curr);
            
            route_count++;
            
            /* Print route prefix */
            rtm_format_prefix(&route->prefix, prefix_str, sizeof(prefix_str));
            cprintf("Route %d: %s\n", route_count, prefix_str);
            
            /* Count and display nexthops */
            int nh_count = 0;
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                if (route->nhs[i]) {
                    nh_count++;
                }
            }
            
            if (nh_count == 0) {
                cprintf("  -> No nexthops\n");
            } else {
                if (nh_count > 1) {
                    cprintf("  -> ECMP Group (%d nexthops, RR index: %u):\n", 
                            nh_count, route->nh_index);
                }
                
                /* Display each nexthop */
                for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                    fib_nh_t *nh = route->nhs[i];
                    if (!nh) continue;
                    
                    const char *indent = (nh_count > 1) ? "     " : "  -> ";
                    
                    /* Nexthop address */
                    rtm_format_nexthop(&nh->fwd_info->nh_addr, nh_addr_str, sizeof(nh_addr_str));
                    cprintf("%sNexthop: %s", indent, nh_addr_str);
                    
                    /* Output interface */
                    if (nh->fwd_info->oif) {
                        cprintf("  OIF: %s", nh->fwd_info->oif->if_name);
                    } else {
                        cprintf("  OIF: none");
                    }
                    
                    /* Nexthop index and stats */
                    cprintf("  (idx: %u)", route->nh_idx[i]);
                    cprintf("  (hit: %u)", nh->hit_count);
                    cprintf("  (ref: %u)", nh->ref_count);
                    printw("\n");
                    
                    /* MPLS label stack if present */
                    if ((nh->fwd_info->fwd_flags & FIB_NH_FWD_F_MPLS_LBL_STCK))
                    {
                        mpls_lstack_t *lstack = &nh->fwd_info->u.mpls_fwd.label_stack;

                        cprintf("%s   MPLS Stack: ", indent);

                        for (int j = 0; j <= lstack->curr_index; j++)
                        {
                            cprintf("[%u:%s] ",
                                    lstack->labels[j].label_val,
                                    lstack->labels[j].op == MPLS_OP_PUSH ? "PUSH" : lstack->labels[j].op == MPLS_OP_POP ? "POP"
                                                                                : lstack->labels[j].op == MPLS_OP_SWAP  ? "SWAP"
                                                                                                                        : "UNK");
                        }
                        printw("\n");
                    }

                    /* SRv6 segment list if present */
                    if ((nh->fwd_info->fwd_flags & FIB_NH_FWD_F_IPV6_STCK)) {
                        
                        cprintf("%s   SRv6 Segments (%u): ", indent, 
                                nh->fwd_info->u.v6_fwd.n_segment_list);
                        
                        for (int j = 0; j < nh->fwd_info->u.v6_fwd.n_segment_list; j++) {
                            char seg_str[64];
                            cmn_prefix_t v6_addr_temp;
                            cmn_prefix_initialize_v6 (&v6_addr_temp, 
                                &nh->fwd_info->u.v6_fwd.v6segment_lst[j], 128);
                            rtm_format_prefix(&v6_addr_temp, seg_str, sizeof(seg_str));
                            cprintf("[%s] ", seg_str);
                        }
                        printw("\n");
                    }
                }
            }
            
            printw("\n");
            
        } ITERATE_GLTHREAD_END(&fib->u.rts.rt_lst_head.head, curr);
        
    } else if (fib->afi == AF_LABEL) {
        
        /* MPLS routes - use label table */
        unsigned int count = fib->u.label_tbl->count;
        
        if (count == 0) {
            return;
        }
        
        cprintf("Lookup Method: Exact Match (MPLS Label)\n");
        cprintf("Total Routes: %u\n", count);
        cprintf("================================\n\n");
        
        /* Iterate through label table */
        uint32_t iter = 0;
        fib_route_t *route;
        
        while ((route = fib_label_table_next(fib->u.label_tbl, &iter))) {
            
            route_count++;
            
            /* Print route prefix (MPLS label) */
            cprintf("Route %d: Label %u\n", route_count,
                    mpls_label_get_value(route->prefix.u.mpls_label));
            
            /* Count and display nexthops */
            int nh_count = 0;
            for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                if (route->nhs[i]) {
                    nh_count++;
                }
            }
            
            if (nh_count == 0) {
                cprintf("  -> No nexthops\n");
            } else {
                if (nh_count > 1) {
                    cprintf("  -> ECMP Group (%d nexthops, RR index: %u):\n", 
                            nh_count, route->nh_index);
                }
                
                /* Display each nexthop */
                for (int i = 0; i < FIB_MAX_ECMP_NH; i++) {
                    fib_nh_t *nh = route->nhs[i];
                    if (!nh) continue;
                    
                    const char *indent = (nh_count > 1) ? "     " : "  -> ";
                    
                    /* Nexthop address */
                    rtm_format_nexthop(&nh->fwd_info->nh_addr, nh_addr_str, sizeof(nh_addr_str));
                    cprintf("%sNexthop: %s", indent, nh_addr_str);
                    
                    /* Output interface */
                    if (nh->fwd_info->oif) {
                        cprintf("  OIF: %s", nh->fwd_info->oif->if_name);
                    } else {
                        cprintf("  OIF: none");
                    }
                    
                    /* Nexthop index and stats */
                    cprintf("  (idx: %u)", route->nh_idx[i]);
                    cprintf("  (hit: %u)", nh->hit_count);
                    cprintf("  (ref: %u)", nh->ref_count);
                    printw("\n");
                    
                    /* MPLS label stack if present */
                    if ((nh->fwd_info->fwd_flags & FIB_NH_FWD_F_MPLS_LBL_STCK)) {
                        
                        mpls_lstack_t *lstack = &nh->fwd_info->u.mpls_fwd.label_stack;
                        if (lstack->curr_index > 0) {
                            cprintf("%s   MPLS Stack: ", indent);
                            
                            for (int j = 0; j < lstack->curr_index; j++) {
                                cprintf("[%u:%s] ", 
                                        lstack->labels[j].label_val,
                                        lstack->labels[j].op == MPLS_OP_PUSH ? "PUSH" :
                                        lstack->labels[j].op == MPLS_OP_POP ? "POP" :
                                        lstack->labels[j].op == MPLS_OP_SWAP ? "SWAP" : "UNK");
                            }
                            printw("\n");
                        }
                    }
                }
            }
            
            printw("\n");
            
        }
        
    } else {
        cprintf("Error: Unsupported AFI\n");
        return;
    }
    
    cprintf("Total Routes Displayed: %d\n", route_count);
}

void 
fib_destroy (fib_t*fib) {

}
