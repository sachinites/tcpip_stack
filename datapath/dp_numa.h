#ifndef __NUMA__
#define __NUMA__

#include "Interface/intf_cons.h"

typedef struct dp_vrf_ dp_vrf_t;
typedef struct tracer_ tracer_t;
typedef struct mac_table_ mac_table_t;
typedef struct dp_intf_ dp_intf_t;

typedef struct dp_numa_ {

    dp_vrf_t *dp_vrf_table[DP_MAX_VRF];
    tracer_t *dptr;
    mac_table_t *mac_table;
    dp_intf_t *intf_table[DP_MAX_INTF];

} dp_numa_t;


#endif 