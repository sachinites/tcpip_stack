#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <ncurses.h>

/* Hashtable is compiled with g++ into libs/libstd.a (C++ linkage). */
#include "../../libs/c-hashtable/hashtable.h"
#include "../../libs/c-hashtable/hashtable_itr.h"

#include "../../tcpconst.h"

#include "bgp_rib.h"
#include "bgp_nlri_key.h"
#include "bgp_nlri_wire.h"

#define BGP_RIB_HT_MIN_SIZE  128

/*
 * BGP Global RIB
 * ==============
 *
 * routes : hashtable, route identity ( bgp_nlri_key_identity() ) -> bgp_rib_entry_t
 *
 * Why the full NLRI is NOT the key :
 *
 * The label is carried inside the NLRI but it is a route attribute, not part of
 * the route key. When a PE changes only the label of a route, GoBGP ( rightly )
 * sends the new path alone, without withdrawing the old one. RFC 8277 sec 2.5 :
 * the new UPDATE implicitly withdraws the old one.
 *
 * This RIB used to be keyed by the full NLRI, label included. Example, PE R3
 * changes the label of 10.0.0.2/32 from 500 to 600 :
 *
 *   - 500 and 600 became two routes, red.inet.0 had both of them as ECMP and a
 *     part of the traffic kept going out with the dead label 500.
 *   - R3's later withdrawal carried 600, so 500 stayed in the RIB, RTM and FIB
 *     for ever.
 *
 * Now there is one entry per route, and it remembers the full NLRI as it was
 * received last, because the import callbacks and the show commands read the
 * label from it.
 */
typedef struct bgp_rib_entry_ {
    bgp_nlri_key_t  nlri;       /* Full NLRI, including label */
    bgp_rib_attrs_t attrs;
} bgp_rib_entry_t;

typedef struct bgp_rib_ {
    uint8_t                 afi;
    uint8_t                 safi;
    hashtable_t            *routes;
    bgp_rib_export_route_cb export_route;
    void                    *bgp_instance;
} bgp_rib_t;

static bgp_rib_entry_t *
bgp_rib_entry_lookup(const bgp_rib_t *rib, const bgp_nlri_key_t *nlri)
{
    bgp_nlri_key_t identity;

    bgp_nlri_key_identity(rib->afi, rib->safi, nlri, &identity);
    return (bgp_rib_entry_t *)hashtable_search(rib->routes, (void *)&identity);
}

static void
bgp_rib_entry_export(bgp_rib_t *rib,
                     bgp_rib_entry_t *entry,
                     bool is_add,
                     uint16_t target_vrf_id)
{
    if (!rib->export_route) {
        return;
    }

    rib->export_route(rib->bgp_instance, rib->afi, rib->safi,
                      &entry->nlri, &entry->attrs, is_add, target_vrf_id);
}

/*
 * Did anything change which the import callbacks use to install the route ?
 * If you make an import callback use one more attribute, add it here as well,
 * otherwise a change of that attribute leaves the old nexthop in RTM.
 */
static bool
bgp_rib_import_data_changed(const bgp_rib_entry_t *entry,
                            const bgp_nlri_key_t *nlri,
                            const bgp_rib_attrs_t *attrs)
{
    const bgp_rib_attrs_t *old = &entry->attrs;

    return !bgp_nlri_key_equal_fn((void *)&entry->nlri, (void *)nlri) || /* label */
           strcmp(old->nexthop, attrs->nexthop) != 0 ||
           strcmp(old->import_rt, attrs->import_rt) != 0 ||
           old->med_present != attrs->med_present ||
           old->med != attrs->med ||
           old->evpn_label1_present != attrs->evpn_label1_present ||
           old->evpn_label1 != attrs->evpn_label1 ||
           old->pmsi_label_present != attrs->pmsi_label_present ||
           old->pmsi_label != attrs->pmsi_label ||
           old->mac_mobility_seq_present != attrs->mac_mobility_seq_present ||
           old->mac_mobility_seq != attrs->mac_mobility_seq;
}

bgp_rib_t *
bgp_rib_create(uint8_t afi, uint8_t safi)
{
    bgp_rib_t *rib;

    rib = (bgp_rib_t *)calloc(1, sizeof(*rib));
    if (!rib) {
        return NULL;
    }

    rib->afi = afi;
    rib->safi = safi;
    rib->routes = create_hashtable(BGP_RIB_HT_MIN_SIZE,
                                   bgp_nlri_key_hash_fn,
                                   bgp_nlri_key_equal_fn);
    if (!rib->routes) {
        free(rib);
        return NULL;
    }

    return rib;
}

void
bgp_rib_destroy(bgp_rib_t *rib)
{
    if (rib->routes) {
        hashtable_destroy(rib->routes, 1);
        rib->routes = NULL;
    }

    free(rib);
}

uint8_t
bgp_rib_get_afi(const bgp_rib_t *rib)
{
    return rib ? rib->afi : 0;
}

uint8_t
bgp_rib_get_safi(const bgp_rib_t *rib)
{
    return rib ? rib->safi : 0;
}

void
bgp_rib_set_export_route(bgp_rib_t *rib,
                         void *bgp_instance,
                         bgp_rib_export_route_cb export_route)
{
    if (!rib) {
        return;
    }

    rib->bgp_instance = bgp_instance;
    rib->export_route = export_route;
}

/*
 * Add a route, or replace it if the RIB already has an older version of it.
 *
 * Replace = uninstall the old version using its OLD label and attributes, then
 * install the new one. The uninstall is a must : RTM sees PE + label + metric as
 * the nexthop, so installing the new version on its own leaves the old nexthop
 * behind and the two become ECMP. It is needed for EVPN Type-2/3 also, MAC VRF
 * ignores an import for a route it already has ( same mobility seq / known PE ).
 *
 * FIB has a tiny gap between the delete and the add. Installing the new version
 * first would not avoid it, RTM presentation sends deletes before adds anyway.
 */
bgp_rib_err_t
bgp_rib_route_add(bgp_rib_t *rib,
                  const bgp_nlri_key_t *key,
                  const bgp_rib_attrs_t *attrs)
{
    bgp_nlri_key_t identity;
    bgp_nlri_key_t *stored_key;
    bgp_rib_entry_t *entry;

    if (!rib || !key || key->wire_len == 0 || !attrs) {
        return BGP_RIB_ERR_NULL;
    }

    entry = bgp_rib_entry_lookup(rib, key);

    if (entry) {

        /* Uninstall before overwriting the entry, the export needs the old data.
         * Skip it when nothing relevant changed : GoBGP replays all its routes
         * when the monitor session reconnects, that must not flap the FIB. */
        if (bgp_rib_import_data_changed(entry, key, attrs)) {
            bgp_rib_entry_export(rib, entry, false, 0);
        }

        entry->nlri = *key;
        entry->attrs = *attrs;
        bgp_rib_entry_export(rib, entry, true, 0);
        return BGP_RIB_OK;
    }

    bgp_nlri_key_identity(rib->afi, rib->safi, key, &identity);
    stored_key = bgp_nlri_key_dup(&identity);
    if (!stored_key) {
        return BGP_RIB_ERR_NOMEM;
    }

    /* Single allocation, hashtable_destroy() releases the values with free() */
    entry = (bgp_rib_entry_t *)calloc(1, sizeof(*entry));
    if (!entry) {
        bgp_nlri_key_free(stored_key);
        return BGP_RIB_ERR_NOMEM;
    }

    entry->nlri = *key;
    entry->attrs = *attrs;

    if (!hashtable_insert(rib->routes, stored_key, entry)) {
        bgp_nlri_key_free(stored_key);
        free(entry);
        return BGP_RIB_ERR_NOMEM;
    }

    bgp_rib_entry_export(rib, entry, true, 0);
    return BGP_RIB_OK;
}

/*
 * 'key' is the NLRI as it came in the withdrawal. Its label is meaningless and
 * must be ignored ( RFC 8277 sec 2.4 ), so the route is searched by identity and
 * uninstalled with the label and attributes stored in the RIB.
 */
bgp_rib_err_t
bgp_rib_route_delete(bgp_rib_t *rib,
                     const bgp_nlri_key_t *key)
{
    bgp_nlri_key_t identity;
    bgp_rib_entry_t *entry;

    if (!rib || !key || key->wire_len == 0) {
        return BGP_RIB_ERR_NULL;
    }

    bgp_nlri_key_identity(rib->afi, rib->safi, key, &identity);
    entry = (bgp_rib_entry_t *)hashtable_remove(
            rib->routes, (void *)&identity);
    if (!entry) {
        return BGP_RIB_ERR_NOT_FOUND;
    }

    bgp_rib_entry_export(rib, entry, false, 0);

    free(entry);
    return BGP_RIB_OK;
}

const bgp_rib_attrs_t *
bgp_rib_route_lookup(const bgp_rib_t *rib,
                     const bgp_nlri_key_t *key)
{
    bgp_rib_entry_t *entry;

    if (!rib || !key || key->wire_len == 0) {
        return NULL;
    }

    /* Lock required; caller must treat returned pointer as ephemeral. */
    entry = bgp_rib_entry_lookup(rib, key);
    return entry ? &entry->attrs : NULL;
}

typedef struct bgp_rib_export_all_ctx_ {
    bgp_rib_t *rib;
    uint16_t   target_vrf_id;
    uint8_t    export_route_type;
} bgp_rib_export_all_ctx_t;

static int
bgp_rib_export_all_walk_cb(const bgp_nlri_key_t *key,
                           const bgp_rib_attrs_t *attrs,
                           void *userdata)
{
    bgp_rib_export_all_ctx_t *ctx = (bgp_rib_export_all_ctx_t *)userdata;
    bgp_rib_t *rib = ctx->rib;

    if (!rib->export_route) {
        return 0;
    }

    if (rib->safi == SAFI_MPLS_EVPN && ctx->export_route_type != 0) {
        if (!key || key->wire_len == 0 ||
            key->wire[0] != ctx->export_route_type) {
            return 0;
        }
    }

    rib->export_route(rib->bgp_instance, rib->afi, rib->safi,
                      (bgp_nlri_key_t *)key,
                      (bgp_rib_attrs_t *)attrs,
                      true,
                      ctx->target_vrf_id);
    return 0;
}

void
bgp_rib_export_all(bgp_rib_t *rib,
                   uint16_t target_vrf_id,
                   uint8_t export_route_type)
{
    bgp_rib_export_all_ctx_t ctx;

    if (!rib || !rib->export_route) {
        return;
    }

    ctx.rib = rib;
    ctx.target_vrf_id = target_vrf_id;
    ctx.export_route_type = export_route_type;
    bgp_rib_route_walk(rib, bgp_rib_export_all_walk_cb, &ctx);
}

void
bgp_rib_route_walk(bgp_rib_t *rib,
                   bgp_rib_walk_cb cb,
                   void *userdata)
{
    struct hashtable_itr *itr;

    if (!rib || !cb || !rib->routes) {
        return;
    }

    /*
     * hashtable_iterator() leaves e==NULL when the table is empty.
     * Calling hashtable_iterator_key() in that state segfaults.
     */
    if (hashtable_count(rib->routes) == 0) {
        return;
    }

    itr = hashtable_iterator(rib->routes);
    if (!itr) {
        return;
    }

    do {
        const bgp_rib_entry_t *entry;

        entry = (const bgp_rib_entry_t *)hashtable_iterator_value(itr);
        if (!entry) {
            break;
        }

        /* Hand over the full NLRI, the hashtable key has no label */
        if (cb(&entry->nlri, &entry->attrs, userdata) != 0) {
            break;
        }

    } while (hashtable_iterator_advance(itr));

    free(itr);
}

unsigned int
bgp_rib_route_count(const bgp_rib_t *rib)
{
    unsigned int count;
    bgp_rib_t *mutable_rib;

    if (!rib || !rib->routes) {
        return 0;
    }

    mutable_rib = (bgp_rib_t *)rib;
    count = hashtable_count(rib->routes);
    return count;
}

void
bgp_rib_print_routes(bgp_rib_t *rib, FILE *fp)
{
    struct hashtable_itr *itr;

    if (!rib || !fp || !rib->routes) {
        return;
    }

    if (hashtable_count(rib->routes) == 0) {
        return;
    }

    itr = hashtable_iterator(rib->routes);
    if (!itr) {
        return;
    }

    do {
        const bgp_rib_entry_t *entry =
            (const bgp_rib_entry_t *)hashtable_iterator_value(itr);

        if (!entry) {
            break;
        }

        bgp_nlri_wire_print_route(rib->afi, rib->safi,
                                  &entry->nlri, &entry->attrs, fp);
    } while (hashtable_iterator_advance(itr));

    free(itr);
}
