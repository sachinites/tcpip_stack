#ifndef __LIBS_NUMA_H__
#define __LIBS_NUMA_H__

/*
 * NUMA topology helpers.
 *
 * Topology is discovered from sysfs:
 *
 *   NUMA nodes   : /sys/devices/system/node/node0, node1, node2 ...
 *   CPU on node N: /sys/devices/system/node/nodeN/cpuX
 *   CPU X exists : /sys/devices/system/cpu/cpuX/topology/core_id
 */

#include <stdint.h>

#define NUMA_NODE_PATH      "/sys/devices/system/node"
#define MAX_CPUS_PER_NUMA   64

/* Number of NUMA nodes in the system (highest node id + 1). Returns 1 if
   the sysfs node directory cannot be read. */
uint8_t
system_get_max_numa_node_count (void);

/* Fill cpu_array with the CPU ids attached to numa_node_id. cpu_array must
   hold at least MAX_CPUS_PER_NUMA entries. Returns the number of CPUs found. */
uint8_t
system_get_cpus_per_numa_nodes (uint8_t numa_node_id,
                                uint8_t *cpu_array);

/* NUMA node the DPDK port is attached to. Falls back to node 0 when DPDK
   has no NUMA info for the port. */
uint8_t
system_port_get_numa_node (uint32_t port_id);

#endif /* __LIBS_NUMA_H__ */
