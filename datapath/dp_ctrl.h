#ifndef __DP_CTRL__
#define __DP_CTRL__

#define USE_DPDK
//#undef USE_DPDK

#define USE_DPDK_LOAD_BALANCE
#undef USE_DPDK_LOAD_BALANCE


/* Users of these macros must include rte_malloc.h / rte_ethdev.h (USE_DPDK)
   or stdlib.h (otherwise) */
#ifdef USE_DPDK

#include <rte_malloc.h>
#include <rte_ethdev.h>

#define dpdk_calloc(mem_size, skt_id) \
    rte_calloc_socket(NULL, 1, (mem_size), RTE_CACHE_LINE_SIZE, (skt_id))
#define dpdk_free(ptr)  rte_free(ptr)
#define dpdk_get_intf_skt_id(port_id)   rte_eth_dev_socket_id(port_id)

#else

#include <stdlib.h>

#define dpdk_calloc(mem_size, skt_id)   calloc(1, (mem_size))
#define dpdk_free(ptr)  free(ptr)
#define dpdk_get_intf_skt_id(port_id)   (0)

#endif

#endif 
