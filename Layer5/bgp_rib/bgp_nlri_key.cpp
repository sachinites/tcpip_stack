#include <stdlib.h>
#include <string.h>

#include "../../tcpconst.h"
#include "../../Layer2/Evpn/evpn_enums.h"

#include "bgp_nlri_key.h"

bgp_nlri_key_t *
bgp_nlri_key_dup(const bgp_nlri_key_t *key)
{
    bgp_nlri_key_t *copy;

    if (!key || key->wire_len == 0 || key->wire_len > BGP_NLRI_WIRE_MAX) {
        return NULL;
    }

    copy = (bgp_nlri_key_t *)calloc(1, sizeof(*copy));
    if (!copy) {
        return NULL;
    }

    copy->wire_len = key->wire_len;
    memcpy(copy->wire, key->wire, key->wire_len);
    return copy;
}

void
bgp_nlri_key_free(bgp_nlri_key_t *key)
{
    free(key);
}

int
bgp_nlri_key_cmp(const bgp_nlri_key_t *a, const bgp_nlri_key_t *b)
{
    if (!a && !b) {
        return 0;
    }
    if (!a) {
        return -1;
    }
    if (!b) {
        return 1;
    }
    if (a->wire_len != b->wire_len) {
        return (a->wire_len < b->wire_len) ? -1 : 1;
    }
    return memcmp(a->wire, b->wire, a->wire_len);
}

unsigned int
bgp_nlri_key_hash(const bgp_nlri_key_t *key)
{
    unsigned int hash = 5381;
    uint16_t i;

    if (!key) {
        return 0;
    }

    for (i = 0; i < key->wire_len; i++) {
        hash = ((hash << 5) + hash) + key->wire[i];
    }

    return hash;
}

unsigned int
bgp_nlri_key_hash_fn(void *key)
{
    return bgp_nlri_key_hash((const bgp_nlri_key_t *)key);
}

int
bgp_nlri_key_equal_fn(void *key1, void *key2)
{
    const bgp_nlri_key_t *a = (const bgp_nlri_key_t *)key1;
    const bgp_nlri_key_t *b = (const bgp_nlri_key_t *)key2;

    if (!a || !b) {
        return 0;
    }

    if (a->wire_len != b->wire_len) {
        return 0;
    }

    return memcmp(a->wire, b->wire, a->wire_len) == 0;
}

uint16_t
bgp_nlri_key_bit_length(const bgp_nlri_key_t *key)
{
    if (!key) {
        return 0;
    }

    return (uint16_t)(key->wire_len * 8);
}

/* Field sizes of the NLRI wire format built by ExtractNlriWire() ( gobgp_grpc.cpp ) */
#define NLRI_RD_LEN        8
#define NLRI_EVPN_TYPE_LEN 1
#define NLRI_ESI_LEN       10
#define NLRI_ETH_TAG_LEN   4
#define NLRI_MAC_LEN       6

/*
 * Offset of the first byte past a { length in bits, address } field pair which
 * starts at 'offset'. Returns 0 if the field do not fit in the NLRI.
 */
static uint16_t
nlri_skip_len_and_addr(const bgp_nlri_key_t *nlri,
                       uint16_t offset,
                       uint8_t max_bits)
{
    uint8_t bits;

    if (offset >= nlri->wire_len) {
        return 0;
    }

    bits = nlri->wire[offset++];
    if (bits > max_bits) {
        return 0;
    }

    offset += (bits + 7) / 8;
    return (offset <= nlri->wire_len) ? offset : 0;
}

/*
 * Works on the raw bytes on purpose. Do not rewrite it as decode + clear label +
 * encode : the encoders always write a type-1 RD, so routes having type-0 or
 * type-2 RD would be altered and could collide.
 */
void
bgp_nlri_key_identity(uint8_t afi,
                      uint8_t safi,
                      const bgp_nlri_key_t *nlri,
                      bgp_nlri_key_t *identity_out)
{
    uint16_t end = 0;       /* First byte past the identity, 0 = use full NLRI */
    bool has_esi = false;

    *identity_out = *nlri;

    if (afi == AFI_IPV4 && safi == SAFI_MPLS_VPN) {

        /* RD | prefix len | prefix || label */
        end = nlri_skip_len_and_addr(nlri, NLRI_RD_LEN, 32);
    }
    else if (afi == AFI_L2VPN && safi == SAFI_MPLS_EVPN && nlri->wire_len > 0) {

        const uint16_t after_eth_tag = NLRI_EVPN_TYPE_LEN + NLRI_RD_LEN +
                                       NLRI_ESI_LEN + NLRI_ETH_TAG_LEN;

        switch (nlri->wire[0]) {

        case EVPN_RT_TYPE_MAC_ONLY:
            /* type | RD | ESI | eth tag | MAC len | MAC | IP len | IP || label */
            end = nlri_skip_len_and_addr(nlri, after_eth_tag, NLRI_MAC_LEN * 8);
            if (end) {
                end = nlri_skip_len_and_addr(nlri, end, 32);
            }
            has_esi = true;
            break;

        case EVPN_RT_TYPE_IP_PREFIX:
            /* type | RD | ESI | eth tag | prefix len | prefix || gateway | label */
            end = nlri_skip_len_and_addr(nlri, after_eth_tag, 32);
            has_esi = true;
            break;

        default:
            /* Type-3 has neither label nor ESI in its NLRI. Its label comes in
                the PMSI tunnel attribute */
            break;
        }
    }

    if (!end) {
        return;
    }

    /* The ESI sits in the middle of the key bytes, so blank it out */
    if (has_esi) {
        memset(&identity_out->wire[NLRI_EVPN_TYPE_LEN + NLRI_RD_LEN], 0,
               NLRI_ESI_LEN);
    }

    memset(&identity_out->wire[end], 0, sizeof(identity_out->wire) - end);
    identity_out->wire_len = end;
}
