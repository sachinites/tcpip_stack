#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../../tcpconst.h"

#include "bgp_rib.h"
#include "bgp_rib_evpn.h"
#include "bgp_rib_vpnv4.h"

static void
test_evpn_rib(void)
{
    bgp_rib_t *rib;
    bgp_evpn_nlri_t nlri;
    bgp_rib_attrs_t attrs;
    evpn_exp_rt_t evpn_rt;
    const bgp_rib_attrs_t *found;

    rib = bgp_rib_create(AFI_L2VPN, SAFI_MPLS_EVPN);
    assert(rib);

    memset(&nlri, 0, sizeof(nlri));
    nlri.route_type = EVPN_RT_TYPE_MAC_ONLY;
    nlri.rd.type = 2;
    nlri.rd.rtr_id = 65000;
    nlri.rd.vrf_id = 100;
    memset(nlri.esi, 0, sizeof(nlri.esi));
    nlri.eth_tag_id = 100;
    nlri.mac_len = 48;
    nlri.mac.mac[0] = 0x00;
    nlri.mac.mac[1] = 0x11;
    nlri.mac.mac[2] = 0x22;
    nlri.mac.mac[3] = 0x33;
    nlri.mac.mac[4] = 0x44;
    nlri.mac.mac[5] = 0x55;
    nlri.ip_len = 32;
    nlri.ip_addr = 0xc0a8010a;
    nlri.label = 1000;
    nlri.label_present = true;

    memset(&attrs, 0, sizeof(attrs));
    strncpy(attrs.nexthop, "10.0.0.1", sizeof(attrs.nexthop) - 1);
    attrs.med = 100;
    attrs.med_present = true;
    attrs.best = true;

    assert(bgp_evpn_rib_route_add(rib, &nlri, &attrs) == BGP_RIB_OK);

    found = bgp_evpn_rib_route_lookup(rib, &nlri);
    assert(found);
    assert(found->med == 100);

    assert(bgp_evpn_nlri_to_evpn_rt(&nlri, 0x0a000001, &evpn_rt) == BGP_RIB_OK);
    assert(evpn_rt.type == EVPN_RT_TYPE_MAC_ONLY);
    assert(evpn_rt.u.mac_only.ip_addr == 0xc0a8010a);

    printf("EVPN RIB routes:\n");
    bgp_rib_print_routes(rib, stdout);

    assert(bgp_evpn_rib_route_delete(rib, &nlri) == BGP_RIB_OK);
    assert(bgp_rib_route_count(rib) == 0);

    bgp_rib_destroy(rib);
}

static void
test_vpnv4_rib(void)
{
    bgp_rib_t *rib;
    bgp_vpnv4_nlri_t nlri;
    bgp_rib_attrs_t attrs;

    rib = bgp_rib_create(AFI_IPV4, SAFI_MPLS_VPN);
    assert(rib);

    memset(&nlri, 0, sizeof(nlri));
    nlri.rd.type = 1;
    nlri.rd.rtr_id = 0x01010101;
    nlri.rd.vrf_id = 100;
    nlri.prefix_len = 24;
    nlri.prefix = 0x0a010100;
    nlri.label = 1000;
    nlri.label_present = true;

    memset(&attrs, 0, sizeof(attrs));
    strncpy(attrs.nexthop, "10.0.0.2", sizeof(attrs.nexthop) - 1);

    assert(bgp_vpnv4_rib_route_add(rib, &nlri, &attrs) == BGP_RIB_OK);
    assert(bgp_vpnv4_rib_route_lookup(rib, &nlri) != NULL);

    {
        bgp_nlri_key_t key;
        bgp_vpnv4_nlri_t decoded;

        assert(bgp_vpnv4_nlri_encode(&nlri, &key) == BGP_RIB_OK);
        assert(bgp_vpnv4_nlri_decode(&key, &decoded) == BGP_RIB_OK);
        assert(decoded.label_present);
        assert(decoded.label == 1000);
    }

    printf("VPNv4 RIB routes:\n");
    bgp_rib_print_routes(rib, stdout);

    assert(bgp_vpnv4_rib_route_delete(rib, &nlri) == BGP_RIB_OK);
    bgp_rib_destroy(rib);
}

/*
 * Route replacement tests.
 *
 * The label is carried in the NLRI but is not a part of the BGP route key
 * ( RFC 8277 sec 2.4/2.5, RFC 7432 sec 7.2, RFC 9136 sec 3.1 ). A new label for a
 * known route must uninstall the old version and install the new one. The export
 * callback below records what would have gone to RTM / MAC VRF.
 */
typedef struct exported_ {
    bool            is_add;
    uint32_t        label;
    bgp_rib_attrs_t attrs;
} exported_t;

static exported_t exported[8];
static int        n_exported;

static void
record_export_cb(void *bgp_inst, uint8_t afi, uint8_t safi,
                 bgp_nlri_key_t *key, bgp_rib_attrs_t *attrs,
                 bool is_add, uint16_t target_vrf_id)
{
    exported_t *e = &exported[n_exported++];

    (void)bgp_inst;
    (void)target_vrf_id;
    assert(n_exported <= 8);

    e->is_add = is_add;
    e->attrs = *attrs;

    if (afi == AFI_IPV4 && safi == SAFI_MPLS_VPN) {
        bgp_vpnv4_nlri_t nlri;
        assert(bgp_vpnv4_nlri_decode(key, &nlri) == BGP_RIB_OK);
        e->label = nlri.label;
    } else {
        bgp_evpn_nlri_t nlri;
        assert(bgp_evpn_nlri_decode(key, &nlri) == BGP_RIB_OK);
        e->label = nlri.label;
    }
}

static bgp_rib_t *
recording_rib_create(uint8_t afi, uint8_t safi)
{
    bgp_rib_t *rib = bgp_rib_create(afi, safi);

    assert(rib);
    bgp_rib_set_export_route(rib, NULL, record_export_cb);
    n_exported = 0;
    return rib;
}

static void
attrs_init(bgp_rib_attrs_t *attrs)
{
    memset(attrs, 0, sizeof(*attrs));
    strcpy(attrs->nexthop, "122.1.1.3");
    strcpy(attrs->import_rt, "0:1");
}

static void
vpnv4_key(bgp_nlri_key_t *key, uint32_t rtr_id, uint32_t prefix, uint32_t label)
{
    bgp_vpnv4_nlri_t nlri;

    memset(key, 0, sizeof(*key));
    memset(&nlri, 0, sizeof(nlri));
    nlri.rd.type = 1;
    nlri.rd.rtr_id = rtr_id;
    nlri.rd.vrf_id = 1;
    nlri.prefix_len = 32;
    nlri.prefix = prefix;
    nlri.label = label;
    nlri.label_present = true;
    assert(bgp_vpnv4_nlri_encode(&nlri, key) == BGP_RIB_OK);
}

static void
evpn_key(bgp_nlri_key_t *key, uint8_t route_type, uint8_t last_mac_byte,
         uint32_t ip, uint32_t label)
{
    bgp_evpn_nlri_t nlri;

    memset(key, 0, sizeof(*key));
    memset(&nlri, 0, sizeof(nlri));
    nlri.route_type = route_type;
    nlri.rd.type = 1;
    nlri.rd.rtr_id = 0x7a010103;
    nlri.rd.vrf_id = 10;
    nlri.mac_len = 48;
    nlri.mac.mac[5] = last_mac_byte;
    nlri.ip_len = ip ? 32 : 0;
    nlri.ip_addr = ip;
    nlri.label = label;
    nlri.label_present = (route_type != EVPN_RT_TYPE_IMET);
    assert(bgp_evpn_nlri_encode(&nlri, key) == BGP_RIB_OK);
}

/* Label 500 -> 600 without a withdrawal, then a withdrawal with a label which
 * matches neither of them ( 0x80000 = compatibility field 0x800000 ) */
static void
check_label_change(uint8_t afi, uint8_t safi, const bgp_nlri_key_t *label500,
                   const bgp_nlri_key_t *label600, const bgp_nlri_key_t *withdraw)
{
    bgp_rib_t *rib = recording_rib_create(afi, safi);
    bgp_rib_attrs_t attrs;

    attrs_init(&attrs);

    assert(bgp_rib_route_add(rib, label500, &attrs) == BGP_RIB_OK);
    assert(n_exported == 1 && exported[0].is_add && exported[0].label == 500);

    n_exported = 0;
    assert(bgp_rib_route_add(rib, label600, &attrs) == BGP_RIB_OK);
    assert(bgp_rib_route_count(rib) == 1);
    assert(n_exported == 2);
    assert(!exported[0].is_add && exported[0].label == 500);
    assert(exported[1].is_add && exported[1].label == 600);

    /* Replay to one VRF must still see the label */
    n_exported = 0;
    bgp_rib_export_all(rib, 1, 0);
    assert(n_exported == 1 && exported[0].is_add && exported[0].label == 600);

    n_exported = 0;
    assert(bgp_rib_route_delete(rib, withdraw) == BGP_RIB_OK);
    assert(bgp_rib_route_count(rib) == 0);
    assert(n_exported == 1);
    assert(!exported[0].is_add && exported[0].label == 600);

    bgp_rib_destroy(rib);
}

static void
test_label_change(void)
{
    bgp_nlri_key_t k500, k600, kw;

    vpnv4_key(&k500, 0x7a010103, 0x0a000002, 500);
    vpnv4_key(&k600, 0x7a010103, 0x0a000002, 600);
    vpnv4_key(&kw,   0x7a010103, 0x0a000002, 0x80000);
    check_label_change(AFI_IPV4, SAFI_MPLS_VPN, &k500, &k600, &kw);

    evpn_key(&k500, EVPN_RT_TYPE_MAC_ONLY, 1, 0x0a000002, 500);
    evpn_key(&k600, EVPN_RT_TYPE_MAC_ONLY, 1, 0x0a000002, 600);
    evpn_key(&kw,   EVPN_RT_TYPE_MAC_ONLY, 1, 0x0a000002, 0x80000);
    check_label_change(AFI_L2VPN, SAFI_MPLS_EVPN, &k500, &k600, &kw);

    /* ESI ( byte 9 onwards ) is not a part of the key either */
    k600.wire[12] = 0xaa;
    check_label_change(AFI_L2VPN, SAFI_MPLS_EVPN, &k500, &k600, &kw);

    evpn_key(&k500, EVPN_RT_TYPE_IP_PREFIX, 0, 0x0a000002, 500);
    evpn_key(&k600, EVPN_RT_TYPE_IP_PREFIX, 0, 0x0a000002, 600);
    evpn_key(&kw,   EVPN_RT_TYPE_IP_PREFIX, 0, 0x0a000002, 0x80000);
    check_label_change(AFI_L2VPN, SAFI_MPLS_EVPN, &k500, &k600, &kw);
}

static void
test_attr_change(void)
{
    bgp_rib_t *rib = recording_rib_create(AFI_IPV4, SAFI_MPLS_VPN);
    bgp_rib_attrs_t attrs;
    bgp_nlri_key_t key;

    attrs_init(&attrs);
    vpnv4_key(&key, 0x7a010103, 0x0a000002, 500);
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);

    /* GoBGP replay after reconnect : same route again, must not be uninstalled */
    n_exported = 0;
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(n_exported == 1 && exported[0].is_add);

    /* Not used by import, must not be uninstalled */
    n_exported = 0;
    attrs.local_pref = 200;
    attrs.local_pref_present = true;
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(n_exported == 1 && exported[0].is_add);

    n_exported = 0;
    strcpy(attrs.nexthop, "122.1.1.4");
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(n_exported == 2 && !exported[0].is_add && exported[1].is_add);
    assert(!strcmp(exported[0].attrs.nexthop, "122.1.1.3"));
    assert(!strcmp(exported[1].attrs.nexthop, "122.1.1.4"));

    n_exported = 0;
    attrs.med = 50;
    attrs.med_present = true;
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(n_exported == 2 && !exported[0].is_add && exported[1].is_add);
    assert(!exported[0].attrs.med_present && exported[1].attrs.med == 50);

    /* RT change : the delete must go to the VRF importing the old RT */
    n_exported = 0;
    strcpy(attrs.import_rt, "0:2");
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(n_exported == 2 && !exported[0].is_add && exported[1].is_add);
    assert(!strcmp(exported[0].attrs.import_rt, "0:1"));
    assert(!strcmp(exported[1].attrs.import_rt, "0:2"));

    assert(bgp_rib_route_count(rib) == 1);
    bgp_rib_destroy(rib);

    /* Type-3 : label comes in PMSI attribute, NLRI stays the same */
    rib = recording_rib_create(AFI_L2VPN, SAFI_MPLS_EVPN);
    attrs_init(&attrs);
    attrs.pmsi_label = 500;
    attrs.pmsi_label_present = true;
    evpn_key(&key, EVPN_RT_TYPE_IMET, 0, 0x7a010103, 0);
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    n_exported = 0;
    attrs.pmsi_label = 600;
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(n_exported == 2 && !exported[0].is_add && exported[1].is_add);
    assert(exported[0].attrs.pmsi_label == 500);
    assert(exported[1].attrs.pmsi_label == 600);
    bgp_rib_destroy(rib);
}

/* Routes which differ in a key field must never be merged */
static void
test_distinct_routes(void)
{
    bgp_rib_t *rib = recording_rib_create(AFI_IPV4, SAFI_MPLS_VPN);
    bgp_rib_attrs_t attrs;
    bgp_nlri_key_t key;

    attrs_init(&attrs);
    vpnv4_key(&key, 0x7a010103, 0x0a000002, 500);
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    key.wire[1] = 0;    /* Same bytes, but type-0 RD */
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    key.wire[1] = 2;    /* type-2 RD */
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    vpnv4_key(&key, 0x7a010104, 0x0a000002, 500);   /* Other PE */
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    vpnv4_key(&key, 0x7a010103, 0x0a000003, 500);   /* Other prefix */
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(bgp_rib_route_count(rib) == 5);
    bgp_rib_destroy(rib);

    rib = recording_rib_create(AFI_L2VPN, SAFI_MPLS_EVPN);
    evpn_key(&key, EVPN_RT_TYPE_MAC_ONLY, 1, 0, 500);           /* MAC only */
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    evpn_key(&key, EVPN_RT_TYPE_MAC_ONLY, 1, 0x0a000002, 500);  /* MAC + IP */
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    evpn_key(&key, EVPN_RT_TYPE_MAC_ONLY, 1, 0x0a000003, 500);
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    evpn_key(&key, EVPN_RT_TYPE_MAC_ONLY, 2, 0x0a000002, 500);
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    evpn_key(&key, EVPN_RT_TYPE_IP_PREFIX, 0, 0x0a000002, 500);
    assert(bgp_rib_route_add(rib, &key, &attrs) == BGP_RIB_OK);
    assert(bgp_rib_route_count(rib) == 5);
    bgp_rib_destroy(rib);
}

int
main(void)
{
    test_evpn_rib();
    test_vpnv4_rib();
    test_label_change();
    test_attr_change();
    test_distinct_routes();
    printf("bgp_rib_test: OK\n");
    return 0;
}
