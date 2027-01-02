#ifndef BGP_NLRI_KEY_H_
#define BGP_NLRI_KEY_H_

#include "bgp_rib_types.h"

bgp_nlri_key_t *
bgp_nlri_key_dup(const bgp_nlri_key_t *key);

void
bgp_nlri_key_free(bgp_nlri_key_t *key);

int
bgp_nlri_key_cmp(const bgp_nlri_key_t *a, const bgp_nlri_key_t *b);

unsigned int
bgp_nlri_key_hash(const bgp_nlri_key_t *key);

unsigned int
bgp_nlri_key_hash_fn(void *key);

int
bgp_nlri_key_equal_fn(void *key1, void *key2);

uint16_t
bgp_nlri_key_bit_length(const bgp_nlri_key_t *key);

/*
 * Derive the route identity ( = BGP route key ) from a full NLRI.
 *
 * An NLRI carries more than what identifies the route. The MPLS label travels
 * inside the NLRI, but it is an ATTRIBUTE of the route and not part of its key :
 *
 *   VPNv4       : RFC 8277 sec 2.4/2.5, RFC 4364 sec 4.3.4
 *   EVPN Type-2 : RFC 7432 sec 7.2
 *   EVPN Type-5 : RFC 9136 sec 3.1
 *
 * Two NLRIs which yield the same identity are two versions of the SAME route,
 * the later one replaces the earlier one. Always use the identity ( never the
 * full NLRI ) to search for a route.
 *
 *   Route          Identity                                 Left out
 *   VPNv4          RD, prefix len, prefix                   label
 *   EVPN Type-2    RD, eth tag, MAC len/MAC, IP len/IP      ESI, label
 *   EVPN Type-5    RD, eth tag, prefix len, prefix          ESI, gateway, label
 *   Everything else ( IPv4 unicast, EVPN Type-3 )  : the complete NLRI
 *
 * A malformed NLRI is its own identity, i.e. it is copied as it is.
 */
void
bgp_nlri_key_identity(uint8_t afi,
                      uint8_t safi,
                      const bgp_nlri_key_t *nlri,
                      bgp_nlri_key_t *identity_out);

#endif /* BGP_NLRI_KEY_H_ */
