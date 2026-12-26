/*
 * =============================================================================
 * File: fib.h
 * Description: Forwarding Information Base (FIB) - LPM/label lookup and nexthops.
 * =============================================================================
 *
 * Design:
 *   - fib_t: per-VRF, per-AFI (IPv4/IPv6/MPLS); holds either an LPM mtrie or
 *     a label table, plus a global AVL tree of nexthops.
 *   - fib_label_table_t: label -> route, read lock-free by forwarding threads.
 *   - fib_init, fib_destroy, fib_get, fib_get_by_name: lifecycle and lookup.
 *   - fib_show: display FIB for CLI/debugging.
 * =============================================================================
 */

#ifndef __FIB__
#define __FIB__

#include <stdint.h>
#include "../../libs/Tree/libtree.h"

#include "fib_error.h"
#include "../../RTM/rtm_fib_common.h"

typedef struct atomic_mtrie_ atomic_mtrie_t;
typedef struct fib_nh_ fib_nh_t;
typedef struct rte_mbuf pkt_mbuf_t;
typedef struct node_ node_t;
typedef struct dp_vrf_ dp_vrf_t;
typedef struct fib_route_ fib_route_t;


#pragma pack(push, 8)

/* MPLS routes, indexed by the 20 bit label value in two levels of 10 bits.

    Written by dp_ev_dis only, forwarding threads look it up without a lock.
    Blocks are allocated when the first label in their range is added, and are
    never freed nor moved, so a lookup never touches freed memory. The routes
    themselves are freed after a grace period, see fib_del_route(). */
#define FIB_LABEL_BITS          20
#define FIB_LABEL_BLOCK_BITS    10
#define FIB_LABEL_BLOCK_SIZE    (1U << FIB_LABEL_BLOCK_BITS)
#define FIB_LABEL_N_BLOCKS      (1U << (FIB_LABEL_BITS - FIB_LABEL_BLOCK_BITS))

typedef struct fib_label_block_ {

    fib_route_t *routes[FIB_LABEL_BLOCK_SIZE];

} fib_label_block_t;

typedef struct fib_label_table_ {

    uint32_t count;     /* No of routes */
    fib_label_block_t *blocks[FIB_LABEL_N_BLOCKS];

} fib_label_table_t;

typedef struct fib_ {

    /* Key type of this FIB*/
    AFI_T afi;
    uint8_t vrf_id;
    char name[96];

    union {
        /* IF the key of the FIB is v4 or V6*/
        struct {
           atomic_mtrie_t *lpm;
           Fglthread_t rt_lst_head;
        }rts;

        /* IF the key of the Fib is MPLS Label*/
        fib_label_table_t *label_tbl;
    }u;

    /* Global Tree of all Nexthops in this FIB,
        keyed by all fields */
    avltree_t nhs;

} fib_t;

#pragma pack(pop)

fib_t* fib_init (dp_vrf_t *vrf, AFI_T afi, uint8_t vrf_id);
void fib_show(fib_t *fib);
fib_t *fib_get (dp_ctx_t *dp_ctx, AFI_T afi, uint8_t vrf_id);
void fib_destroy (fib_t*fib);
fib_t* fib_get_by_name (dp_ctx_t *dp_ctx, char *fib_name);

/* In the APIs below, mpls_label is the label word as found in cmn_prefix_t */
fib_route_t *fib_label_table_lookup (fib_label_table_t *tbl, uint32_t mpls_label);

/* The route must be ready to be used, forwarding threads see it immediately.
    Returns false if there is no memory. */
bool fib_label_table_insert (fib_label_table_t *tbl, uint32_t mpls_label, fib_route_t *route);

/* Returns the removed route, or NULL. The caller must free it after a grace period */
fib_route_t *fib_label_table_remove (fib_label_table_t *tbl, uint32_t mpls_label);

/* Next route in the order of labels, or NULL. Start with *iter = 0 */
fib_route_t *fib_label_table_next (fib_label_table_t *tbl, uint32_t *iter);

#endif /* __FIB__ */
