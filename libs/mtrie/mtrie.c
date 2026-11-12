#include <stdio.h>
#include <stdlib.h>
#include <memory.h>
#include <assert.h>
#include <stdbool.h>
#include <arpa/inet.h> /*for inet_ntop & inet_pton*/
#include "mtrie.h"
#include "../LinuxMemoryManager/uapi_mm.h"

#define MTRIE_LOOKUP_STACK_DEPTH 32

typedef struct mtrie_lookup_stack_entry_ {
	mtrie_node_t *node;
	bitmap_t stacked_prefix;
} mtrie_lookup_stack_entry_t;

typedef struct mtrie_lookup_stack_ {
	int top;
	uint16_t prefix_len;
	mtrie_lookup_stack_entry_t entry[MTRIE_LOOKUP_STACK_DEPTH];
} mtrie_lookup_stack_t;

static uint16_t node_id = 1;

extern int (*stdlib_printf)(const char *format, ...);

/* To generate unique Node IDs. No functional, only for debugging
purpose. This fn is thread unsafe and may cause some surprises! Fix it. */
static inline uint16_t 
mtrie_get_new_node_id(void) {
    return (node_id++);
}

/* Move all children from src_node to dst_node */
static void
mtrie_move_children(mtrie_node_t *src_node, mtrie_node_t *dst_node) {

    assert(!dst_node->child[ZERO]);
    assert(!dst_node->child[ONE]);
    assert(!dst_node->child[DONT_CARE]);
    dst_node->child[ZERO]  = src_node->child[ZERO] ;
    dst_node->child[ONE]  = src_node->child[ONE] ;
    dst_node->child[DONT_CARE]  = src_node->child[DONT_CARE] ;
    src_node->child[ZERO]  = NULL;
    src_node->child[ONE]  = NULL;
    src_node->child[DONT_CARE] = NULL;
    if (dst_node->child[ZERO])
         dst_node->child[ZERO]->parent = dst_node;
    if (dst_node->child[ONE])
         dst_node->child[ONE]->parent = dst_node;
    if (dst_node->child[DONT_CARE])
         dst_node->child[DONT_CARE]->parent = dst_node;
}

/* Fn to print mtrie_node details. Very helpful in debugging, via gdb especially */
void
mtrie_print_node(mtrie_t *mtrie, mtrie_node_t *node, void *data) {

    (void) mtrie; (void) data;

    stdlib_printf ("ID : %d\n", node->node_id);
    stdlib_printf (" Prefix/Len : ");
    bitmap_prefix_print(&node->prefix, &node->wildcard, node->prefix_len);
    stdlib_printf ("/%d\n", node->prefix_len);
    stdlib_printf (" Parent Node = %d\n", node->parent ? node->parent->node_id : 0);
    stdlib_printf (" children = %d %d %d\n", 
        node->child[ZERO] ? node->child[ZERO]->node_id : 0,
        node->child[ONE] ? node->child[ONE]->node_id : 0,
        node->child[DONT_CARE] ? node->child[DONT_CARE]->node_id : 0);
    stdlib_printf (" data = %p", node->data);
    stdlib_printf ("\nglthread(%p) : [%p %p]\n", &node->list_glue, node->list_glue.left, node->list_glue.right);
}

/* Delete and free the mtrie node */ 
static void
 mtrie_node_delete (mtrie_t *mtrie, mtrie_node_t *node, void *data) {

    if (node->data && mtrie->free_cbk) {
        mtrie->free_cbk(node);
    }

    bitmap_free_internal(&node->prefix);
    bitmap_free_internal(&node->wildcard);
    remove_glthread(&node->list_glue );
    free(node);
    mtrie->N--;
}


mtrie_node_t *
mtrie_create_new_node (uint16_t prefix_len) {

    mtrie_node_t *node = (mtrie_node_t *)calloc(1, sizeof(mtrie_node_t));
    node->node_id = mtrie_get_new_node_id();
    bitmap_init(&node->prefix, prefix_len);
    bitmap_init(&node->wildcard, prefix_len);
    return node;
}

/* A fn to split the node A at a given offset off. Algorithm is :
1. Create a new node C
2. Make C the child of Parent node A as per the bit at offset off in A's prefix. Make A the father of C as well.
3. move the rest of the bits following offset from A to C
4. Move all children of A to C, along with A's Data 
5. If A had no children. add C to linear linked list.
6. Create a new child  node B of Parent node A as per the bit at offset off in input prefix. Make A the father of B as well.
7. Fix up parent child pointers between A and C.  
8. C is always leaf node, add it to linear linked list 
9. Decrease the prefix len of parent Node by number of bits moved to node C in step 3
*/
static void 
mtrie_node_split (mtrie_t *mtrie, mtrie_node_t *node, uint8_t split_offset) {

    mtrie_node_t *new_node;
    bit_type_t new_child_pos;

    /* Split offset cannot be zero, if it is zero, we shall grow
    the mtrie on root side */
    assert(split_offset);

    /* Create a new mtrie node */
    new_node = mtrie_create_new_node(mtrie->prefix_len);

    /* If the parent node is leaf, then new node formed after split is necessarily
        leaf */
    if (mtrie_is_leaf_node(node)) {
        glthread_add_next(&mtrie->list_head, &new_node->list_glue);
    }

    new_node->prefix_len = node->prefix_len - split_offset;

    /* COPY Prefix : copy node->prefix_len - split_offset + 1 bits 
        from parent node starting from split_offset to end of the prefix */
    bitmap_copy_at_offset(&node->prefix, &new_node->prefix, split_offset, 0, node->prefix_len - split_offset );
    /* COPY wildcard in the same way as above*/
    bitmap_copy_at_offset(&node->wildcard, &new_node->wildcard, split_offset, 0, node->prefix_len - split_offset );

    /* Now move all the Children from parent node to new node */
    mtrie_move_children(node, new_node);
    new_node->data = node->data;
    node->data = NULL;

    /* Establish parent Child Relationship */
    new_node->parent = node;

    if (bitmap_at(&node->wildcard, split_offset)) {
        new_child_pos = DONT_CARE;
    }
    else if (bitmap_at(&node->prefix, split_offset)) {
        new_child_pos = ONE;
    }
    else {
        new_child_pos = ZERO;
    }
    node->child[new_child_pos] = new_node;

    /* Update the parent node Prefix len/Prefix/wildcard*/

    /* Update prefix and wildcard first. 
        Though our mtrie will be constructed accurately, not getting rid
        of out of scope bits in prefix and wildcard would create issue in display of 
        data in show or in gdb. It may not have functional impact though because updating prefix len is enough*/
    bitmap_set(&node->prefix, split_offset, node->prefix_len - 1, false);
    bitmap_set(&node->wildcard, split_offset, node->prefix_len - 1, false);

    /* now update prefix len */
    node->prefix_len = split_offset;
    node->prefix.next = split_offset;
    node->wildcard.next = split_offset;

    /* Node which has just splitted cannot be leaf node anymore */
    remove_glthread(&node->list_glue);
}

/* A fn used to insert a prefix / wildcard combination in mtrie. Note that, wildcard is expressed as
all bit 1's representing dont care 
Algorithm : 
We traverse from the root of the tree, comparing the input prefix with the node's prefix bit
by bit. We descent down the tree using input prefix bit sequence as a guidance in the mtree. 
We perform node-split and add a new node as soon as mis-match occurs. Note that, prefix_len
cannot be any arbitrary len, it has to be mtrie->prefix_len always.
*/
mtrie_ops_result_code_t
mtrie_insert_prefix (mtrie_t *mtrie, 
    							  bitmap_t *prefix,
								  bitmap_t *wildcard,
								  uint16_t prefix_len,
                                  mtrie_node_t **mnode) {

    int i = 0, j = 0;
    bit_type_t bit1, bit2;
    mtrie_node_t *node;

    *mnode = NULL;

    assert(mtrie->root && prefix_len);
    
    bit1 =  bitmap_effective_bit_at(prefix, wildcard, 0);

    if (!mtrie->root->child[bit1]) {

        mtrie->root->child[bit1] = mtrie_create_new_node(mtrie->prefix_len);
        bitmap_fast_copy(prefix, &mtrie->root->child[bit1]->prefix, prefix_len);
        bitmap_fast_copy(wildcard, &mtrie->root->child[bit1]->wildcard, prefix_len);
        mtrie->root->child[bit1]->prefix_len = prefix_len;
        mtrie->root->child[bit1]->parent = mtrie->root;
        init_glthread(&mtrie->root->child[bit1]->list_glue);
        glthread_add_next(&mtrie->list_head, &mtrie->root->child[bit1]->list_glue);
        mtrie->N++;
        *mnode = mtrie->root->child[bit1];
        return MTRIE_INSERT_SUCCESS;
    }

    node = mtrie->root->child[bit1];
    uint16_t node_prefix_len = node->prefix_len;

    ITERATE_MASKED_BITMAP_BEGIN(prefix, wildcard, prefix_len, i, bit1) {

        if (j == node_prefix_len ) {
            if (node->child[bit1]) {
                node = node->child[bit1];
                node_prefix_len = node->prefix_len;
                j = 1;
                continue;
            }
            break;
        }

        bit2 = bitmap_effective_bit_at(&node->prefix, &node->wildcard, j);
        if (bit1 == bit2) {
            j++;
            continue;
        }
        mtrie_node_split(mtrie, node, j);
        mtrie->N++;
        assert(node->child[bit1] == NULL);
        break;
    }
    ITERATE_MASKED_BITMAP_END;

    if (i == prefix_len) {
        if (j == node_prefix_len) {
            *mnode = node;
            return MTRIE_INSERT_DUPLICATE;
        }
        else {
             //stdlib_printf("Input TCAM entry exhausted\n");
             /* All entries are of same size. Input entry cannot be of 
             any arbitrary size  */
             return MTRIE_INSERT_FAILED;
        }
    }

    node->child[bit1] = mtrie_create_new_node(mtrie->prefix_len);
    node->child[bit1]->parent = node;
    node = node->child[bit1];
    bitmap_copy_at_offset(prefix, &node->prefix, i, 0, prefix_len - i);
    bitmap_copy_at_offset(wildcard, &node->wildcard, i, 0, prefix_len - i);
    node->prefix_len = prefix_len - i;
    init_glthread(&node->list_glue);
    glthread_add_next(&mtrie->list_head, &node->list_glue);
    mtrie->N++;
    *mnode = node;
    return MTRIE_INSERT_SUCCESS;
    /* Caller should free prefix , wildcard bitmaps */
}

void
init_mtrie(mtrie_t *mtrie, uint16_t prefix_len, app_data_free_cbk free_cbk) {

    assert(!mtrie->root);
    mtrie->root = mtrie_create_new_node(prefix_len);
    mtrie->N = 1;
    init_glthread(&mtrie->list_head);
    mtrie->prefix_len = prefix_len;
    mtrie->free_cbk = free_cbk ? free_cbk : NULL;
}

static void
mtrie_lookup_stack_init(mtrie_lookup_stack_t *stack, uint16_t prefix_len)
{
    int i;

    if (!stack) {
        return;
    }

    memset(stack, 0, sizeof(*stack));
    stack->top = -1;
    stack->prefix_len = prefix_len;

    for (i = 0; i < MTRIE_LOOKUP_STACK_DEPTH; i++) {
        bitmap_init(&stack->entry[i].stacked_prefix, prefix_len);
        stack->entry[i].node = NULL;
    }
}

static void
mtrie_lookup_stack_destroy(mtrie_lookup_stack_t *stack)
{
    int i;

    if (!stack) {
        return;
    }

    for (i = 0; i < MTRIE_LOOKUP_STACK_DEPTH; i++) {
        bitmap_free_internal(&stack->entry[i].stacked_prefix);
        stack->entry[i].node = NULL;
    }

    memset(stack, 0, sizeof(*stack));
    stack->top = -1;
}

static void
mtrie_lookup_stack_reset(mtrie_lookup_stack_t *stack)
{
    if (!stack) {
        return;
    }

    stack->top = -1;
}

static void
mtrie_lookup_stack_push(mtrie_lookup_stack_t *stack,
			mtrie_node_t *node,
			bitmap_t *prefix)
{
    mtrie_lookup_stack_entry_t *slot;

    if (!stack || !node) {
        return;
    }

    assert(stack->top < (MTRIE_LOOKUP_STACK_DEPTH - 1));

    stack->top++;
    slot = &stack->entry[stack->top];
    slot->node = node;
    bitmap_fast_copy(prefix, &slot->stacked_prefix, prefix->next);
}

static mtrie_node_t *
mtrie_lookup_stack_pop(mtrie_lookup_stack_t *stack, bitmap_t *prefix)
{
    mtrie_lookup_stack_entry_t *slot;
    mtrie_node_t *node;

    if (!stack || stack->top < 0) {
        return NULL;
    }

    slot = &stack->entry[stack->top];
    node = slot->node;
    if (node && prefix) {
        bitmap_fast_copy(&slot->stacked_prefix, prefix, slot->stacked_prefix.next);
    }
    slot->node = NULL;
    stack->top--;
    return node;
}

/* A fn to search a given prefix in the mtrie as per the longest preffix match rule. 
Returns NULL if match is not found, else returns the leaf node if match succeeds. The leaf node
contains the data to be used by application. IT could be Route or ACL */
static mtrie_node_t *
mtrie_longest_prefix_match_search_impl(mtrie_t *mtrie,
				       bitmap_t *prefix,
				       mtrie_lookup_stack_t *lookup_stack)
{

    uint32_t n_back_tracks = 0,
                  n_comparisons = 0;
    mtrie_node_t *node, *next_node;

    assert(lookup_stack);
    mtrie_lookup_stack_reset(lookup_stack);

    node = mtrie->root->child[bitmap_at(prefix, 0) ? ONE : ZERO];

    if (node) {
        mtrie_lookup_stack_push(lookup_stack,
				mtrie->root->child[DONT_CARE], prefix);
    }
    else {
        node = mtrie->root->child[DONT_CARE];
    }

    if (!node) return NULL;

    while(true) {

        n_comparisons++;
        if (!bitmap_prefix_match(prefix, &node->prefix,
                                                 &node->wildcard, node->prefix_len)) {

            node = mtrie_lookup_stack_pop(lookup_stack, prefix);

            if (node) {

                n_back_tracks++;
                mtrie_lookup_stack_push(lookup_stack,
					mtrie->root->child[DONT_CARE], prefix);
                continue;
            }
            return NULL;
        }

        if (mtrie_is_leaf_node(node)) {

            assert(node->data);
            node->n_comparisons = n_comparisons;
            node->n_backtracks = n_back_tracks;
            return node;
        }

        /* Shifts with data type width is not defined */
        bitmap_lshift(prefix, node->prefix_len);
        prefix->next -= node->prefix_len;

        next_node = node->child[bitmap_at(prefix, 0) ? ONE : ZERO];

        if (next_node) {
            mtrie_lookup_stack_push(lookup_stack,
				    node->child[DONT_CARE], prefix);
        }
        else {
            next_node = node->child[DONT_CARE];
        }

        if (!next_node) return NULL;
        node = next_node;
    }
}

mtrie_node_t *
mtrie_longest_prefix_match_search(mtrie_t *mtrie, bitmap_t *prefix)
{
	mtrie_lookup_stack_t lookup_stack;
	mtrie_node_t *node;

	mtrie_lookup_stack_init(&lookup_stack, mtrie->prefix_len);
	node = mtrie_longest_prefix_match_search_impl(mtrie, prefix, &lookup_stack);
	mtrie_lookup_stack_destroy(&lookup_stack);
	return node;
}

/* A fn To be called on node which has exactly one child. This fn is used as helper
fn during node deletion from mtrie. In this fn, the parent node absorbs its only children
within itself, eventually deleting the child node*/
static void
mtrie_merge_child_node (mtrie_t *mtrie, mtrie_node_t *node, void *unused) {

    (void)unused;

    uint8_t child_count = 0;
    bit_type_t bit;

    /* root node is not allowed to merge its child */
    if (node == mtrie->root) return ;

    if (node->child[ZERO]) {
        child_count++;
        bit = ZERO;
    }

    if (node->child[ONE]) {
        child_count++;
        bit = ONE;
    }

    if (node->child[DONT_CARE]) {
        child_count++;
        bit = DONT_CARE;
    }

    /* A node is eligible to merge its own child node only when
    it has exactly one child branch*/
    if (child_count != 1) return ;

    /* Parent-child association break */
    mtrie_node_t *child_node = node->child[bit];
    node->child[bit] = NULL;
    child_node->parent = NULL;

    bitmap_copy_at_offset(&child_node->prefix, &node->prefix, 0,
        node->prefix_len, child_node->prefix_len);
    bitmap_copy_at_offset(&child_node->wildcard, &node->wildcard, 0, 
        node->prefix_len, child_node->prefix_len);

    node->prefix_len += child_node->prefix_len;

    mtrie_move_children(child_node, node);

    if (mtrie_is_leaf_node(node)) {
        assert(IS_GLTHREAD_LIST_EMPTY(&node->list_glue));
        glthread_add_next(&child_node->list_glue, &node->list_glue);
        node->data = child_node->data;
        child_node->data = NULL;
    }

    mtrie_node_delete(mtrie, child_node, NULL);
}

/* A fn to search a given prefix in the mtrie but as per the exact match. Used for deleting the 
entry from mtrie. 
Returns NULL if match is not found, else returns the leaf node if match succeeds. The leaf node
contains the data to be used by application. IT could be Route or ACL */
mtrie_node_t *
mtrie_exact_prefix_match_search(mtrie_t *mtrie,
				bitmap_t *prefix,
				bitmap_t *wildcard)
{
    bitmap_t prefix_dup;
    bitmap_t wildcard_dup;
    mtrie_node_t *node = mtrie->root;

    if (mtrie_is_leaf_node(node)) return NULL;

    node = node->child[bitmap_effective_bit_at(prefix, wildcard, 0)];

    if (!node) return NULL;

    bitmap_init (&prefix_dup, prefix->tsize);
    bitmap_init (&wildcard_dup, wildcard->tsize);
    bitmap_fast_copy (prefix, &prefix_dup, prefix->next);
    bitmap_fast_copy (wildcard, &wildcard_dup, wildcard->next);

    while (true) {

        if (!(bitmap_fast_compare (&prefix_dup, &node->prefix, node->prefix_len) &&
                bitmap_fast_compare(&wildcard_dup, &node->wildcard, node->prefix_len))) {

                bitmap_free_internal(&prefix_dup);
                bitmap_free_internal(&wildcard_dup);
                return NULL;
         }

         if (mtrie_is_leaf_node(node)) {

                bitmap_free_internal(&prefix_dup);
                bitmap_free_internal(&wildcard_dup);
                return node;
         }

        bitmap_lshift(&prefix_dup, node->prefix_len);
        bitmap_lshift(&wildcard_dup, node->prefix_len);
        prefix_dup.next -= node->prefix_len;
        wildcard_dup.next -= node->prefix_len;

        node = node->child[bitmap_effective_bit_at(&prefix_dup, &wildcard_dup, 0)];

        if (!node) {
            bitmap_free_internal(&prefix_dup);
            bitmap_free_internal(&wildcard_dup);
            return NULL;
        }
    }

    bitmap_free_internal(&prefix_dup);
    bitmap_free_internal(&wildcard_dup);
    return NULL;
}

/* Given a pointer to the leaf node of the mtrie, delete it */
void 
mtrie_delete_leaf_node(mtrie_t *mtrie, mtrie_node_t *node) {

    assert(mtrie_is_leaf_node(node));

    mtrie_node_t *parent = node->parent;
    
    /* Its a root ! do not delete */
    if (!parent) return;

    if (parent->child[DONT_CARE] == node)
    {
        parent->child[DONT_CARE] = NULL;
    }
    else if (parent->child[ONE] == node)
    {
        parent->child[ONE] = NULL;
    }
    else
    {
        parent->child[ZERO] = NULL;
    }

    mtrie_node_delete(mtrie, node, NULL);
    mtrie_merge_child_node(mtrie, parent, NULL);
}

/* A function used to delete the leaf node from the mtrie , i.e, the actual data. 
    Uses exact match API as helper API to locate the node of interest. 
*/
mtrie_ops_result_code_t
mtrie_delete_prefix (mtrie_t *mtrie, bitmap_t *prefix, bitmap_t *wildcard, void **app_data) {

    *app_data = NULL;

    mtrie_node_t *node =
	mtrie_exact_prefix_match_search(mtrie, prefix, wildcard);

    if (!node) {
        return MTRIE_DELETE_FAILED;
    }

    /* Must be leaf node */
    assert(mtrie_is_leaf_node(node));
  
   *app_data = node->data;

    mtrie_delete_leaf_node(mtrie, node);

    return MTRIE_DELETE_SUCCESS;
}

/* Mtrie Traversal in longest prefix first search order. Useful to  display user entries 
    in priority order*/
static void
_mtrie_longest_prefix_first_traverse(mtrie_t *mtrie,
                                     mtrie_node_t *node,
                                     void (*process_fn_ptr)(mtrie_t *, mtrie_node_t *, void *),
                                     void *app_data)
{

    if (!node) return;

    _mtrie_longest_prefix_first_traverse(mtrie, node->child[ONE], process_fn_ptr, app_data);
    _mtrie_longest_prefix_first_traverse(mtrie, node->child[ZERO], process_fn_ptr, app_data);
    _mtrie_longest_prefix_first_traverse(mtrie, node->child[DONT_CARE], process_fn_ptr, app_data);
    process_fn_ptr(mtrie, node, app_data);
}

void mtrie_longest_prefix_first_traverse(mtrie_t *mtrie,
                                         void (*process_fn_ptr)(mtrie_t *, mtrie_node_t *, void *),
                                         void *app_data)
{

    _mtrie_longest_prefix_first_traverse(mtrie, mtrie->root, process_fn_ptr, app_data);
}

void mtrie_destroy (mtrie_t *mtrie) {

    mtrie_longest_prefix_first_traverse(mtrie, mtrie_node_delete, NULL);
    assert(IS_GLTHREAD_LIST_EMPTY(&mtrie->list_head));
    mtrie->root = NULL;
}

void mtrie_print_raw (mtrie_t *mtrie) {

    mtrie_longest_prefix_first_traverse(mtrie,
            mtrie_print_node, NULL);
}

glthread_t *
 mtrie_node_delete_while_traversal (mtrie_t *mtrie, mtrie_node_t *node){

    glthread_t *next ;

    assert(mtrie_is_leaf_node(node));

    mtrie_node_t *parent = node->parent;
    
    if (!parent) return NULL;

    if (parent->child[DONT_CARE] == node)
    {
        parent->child[DONT_CARE] = NULL;
    }
    else if (parent->child[ONE] == node)
    {
        parent->child[ONE] = NULL;
    }
    else
    {
        parent->child[ZERO] = NULL;
    }
    node->parent = NULL;

    mtrie_merge_child_node(mtrie, parent, NULL);

    next = glthread_get_next(&node->list_glue);

    mtrie_node_delete(mtrie, node, NULL);

    return next;
}
