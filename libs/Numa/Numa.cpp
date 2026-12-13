#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>

#include <rte_ethdev.h>

#include "Numa.h"

uint8_t
system_get_max_numa_node_count (void) {

    DIR *dir;
    struct dirent *entry;
    uint8_t max_numa_node_id = 0;

    dir = opendir(NUMA_NODE_PATH);

    if (dir != NULL) {

        while ((entry = readdir(dir)) != NULL) {

            // Look for entries of the form nodeX where X is a number
            if (strncmp(entry->d_name, "node", 4) == 0) {

                char *endptr;
                long node_num = strtol(entry->d_name + 4, &endptr, 10);

                if (*endptr == '\0' && node_num >= 0) {
                    if ((uint16_t)node_num > max_numa_node_id)
                        max_numa_node_id = (uint16_t)node_num;
                }
            }
        }

        closedir(dir);
    }

    return max_numa_node_id + 1;
}

uint8_t
system_get_cpus_per_numa_nodes (uint8_t numa_node_id,
                                uint8_t *cpu_array) {

    DIR *dir;
    struct dirent *entry;
    uint8_t cpu_count = 0;
    char path[256];

    snprintf(path, sizeof(path),
             NUMA_NODE_PATH "/node%u", numa_node_id);

    dir = opendir(path);

    if (dir == NULL) return 0;

    while ((entry = readdir(dir)) != NULL) {

        if (strncmp(entry->d_name, "cpu", 3) == 0) {

            char *endptr;
            long cpu_id = strtol(entry->d_name + 3, &endptr, 10);

            if (*endptr == '\0' && cpu_id >= 0) {

                if (cpu_count < MAX_CPUS_PER_NUMA) {
                    cpu_array[cpu_count] = (uint8_t)cpu_id;
                    cpu_count++;
                }
            }
        }
    }

    closedir(dir);
    return cpu_count;
}

uint8_t
system_port_get_numa_node (uint32_t port_id) {

    int socket_id = rte_eth_dev_socket_id((uint16_t)port_id);

    /* rte_eth_dev_socket_id() returns -1 (SOCKET_ID_ANY) when
       NUMA info is unavailable (e.g. single-socket machines).
       Fall back to NUMA node 0 in that case. */
    if (socket_id < 0) return 0;

    return (uint8_t)socket_id;
}
