/*
 * dp_flow_cli.cpp — CLI of the flow manager.
 *
 *   show node <node-name> data-path flows
 *
 * The commands are registered with CLI_F_DATA_PLANE, hence the handlers run on
 * dp_ev_dis and can walk the flow database without any synchronization.
 */

#include <stdio.h>
#include <string.h>

#include "../../CLIBuilder/libcli.h"
#include "../../CLIBuilder/cmdtlv.h"
#include "../../cmdcodes.h"
#include "../../router_init.h"
#include "../../utils.h"
#include "../../libs/common/protoIds.h"
#include "../Interface/dp_intf.h"
#include "../dp_ctx.h"
#include "dp_flow_mgr.h"

extern graph_t *topo;

#define CMDCODE_SHOW_DP_FLOWS   1

#define FLOW_CLI_L2_ROW_FMT  "%-8s  %-16s  %-5s  %-9s  %-17s  %-17s  %-8s  %s\n"
#define FLOW_CLI_L3_ROW_FMT  "%-8s  %-16s  %-21s  %-21s  %-8s  %-8s  %s\n"

static const char *
flow_cli_intf_name(dp_ctx_t *dp_ctx, uint32_t ifindex)
{
    dp_intf_t *intf = (ifindex < DP_MAX_INTF) ? dp_ctx->intf_table[ifindex] : NULL;

    return (intf && intf->if_name[0]) ? intf->if_name : "-";
}

static void
flow_cli_format_endpoint(uint32_t ip_addr, uint16_t port, char *buff, size_t size)
{
    char ip_str[16];

    ip_ntop(ip_addr, (c_string)ip_str);
    if (port)
        snprintf(buff, size, "%s:%u", ip_str, port);
    else
        snprintf(buff, size, "%s", ip_str);
}

static const char *
flow_cli_status(const flow_mgr_entry_t *flow)
{
    return flow->is_active ? "active" : "inactive";
}

/* One cprintf per flow, the CLI filters (include, exclude ..) work on it */

static void
flow_cli_print_l2_flow(dp_ctx_t *dp_ctx, const flow_mgr_entry_t *flow)
{
    const l2_flow_key_t *key = &flow->flow_key.l2_key;
    const uint8_t *src = key->src_mac, *dst = key->dst_mac;
    char id_str[16], vlan_str[8] = "-", type_str[8], src_str[18], dst_str[18], nh_str[16] = "-";

    if (key->vlan_id)
        snprintf(vlan_str, sizeof(vlan_str), "%u", key->vlan_id);

    snprintf(id_str, sizeof(id_str), "%u", flow->flow_id);
    snprintf(src_str, sizeof(src_str), "%02x:%02x:%02x:%02x:%02x:%02x",
             src[0], src[1], src[2], src[3], src[4], src[5]);
    snprintf(dst_str, sizeof(dst_str), "%02x:%02x:%02x:%02x:%02x:%02x",
             dst[0], dst[1], dst[2], dst[3], dst[4], dst[5]);
    snprintf(type_str, sizeof(type_str), "0x%04x", key->eth_type);
    if (flow->fdata.l2_data.mac_nh.idx)
        snprintf(nh_str, sizeof(nh_str), "%u", flow->fdata.l2_data.mac_nh.idx);

    cprintf(FLOW_CLI_L2_ROW_FMT, id_str, flow_cli_intf_name(dp_ctx, flow->ifindex),
            vlan_str, type_str, src_str, dst_str, flow_cli_status(flow), nh_str);
}

static void
flow_cli_print_l3_flow(dp_ctx_t *dp_ctx, const flow_mgr_entry_t *flow)
{
    const l3_flow_key_t *key = &flow->flow_key.l3_key;
    uint64_t cnhidx = flow->fdata.l3_data.nh.cnhidx;
    char id_str[16], src_str[32], dst_str[32], proto_str[8], nh_str[24] = "-";
    const char *proto_name;

    switch (key->protocol) {
        case IP_PROTO_TCP:
        case IP_PROTO_UDP:
        case IP_PROTO_ICMP:
            proto_name = proto_id_str(key->protocol);
            break;
        default:
            snprintf(proto_str, sizeof(proto_str), "%u", key->protocol);
            proto_name = proto_str;
            break;
    }

    snprintf(id_str, sizeof(id_str), "%u", flow->flow_id);
    flow_cli_format_endpoint(key->src_ip, key->src_port, src_str, sizeof(src_str));
    flow_cli_format_endpoint(key->dst_ip, key->dst_port, dst_str, sizeof(dst_str));

    /* cnhidx is made of the indirect and the direct nexthop index */
    if (cnhidx)
        snprintf(nh_str, sizeof(nh_str), "%u:%u",
                 (uint32_t)(cnhidx >> 32), (uint32_t)cnhidx);

    cprintf(FLOW_CLI_L3_ROW_FMT, id_str, flow_cli_intf_name(dp_ctx, flow->ifindex),
            src_str, dst_str, proto_name, flow_cli_status(flow), nh_str);
}

/* Print the flows in the order of ifindex. Returns the number of flows */
static uint32_t
flow_cli_print_flows(dp_ctx_t *dp_ctx, dp_flow_type_t flow_type)
{
    avltree_node_t *node;
    uint32_t count = 0;

    ITERATE_AVL_TREE_BEGIN(&dp_ctx->flow_mgr->gflow_db_keyed_by_ifindex[flow_type], node) {

        const flow_mgr_entry_t *flow =
            avltree_container_of(node, flow_mgr_entry_t, ifindex_node);

        if (flow_type == DP_FLOW_TYPE_L2)
            flow_cli_print_l2_flow(dp_ctx, flow);
        else
            flow_cli_print_l3_flow(dp_ctx, flow);
        count++;

    } ITERATE_AVL_TREE_END;

    return count;
}

static int
flow_cli_show_handler(int64_t cmdcode, Stack_t *tlv_stack, op_mode enable_or_disable)
{
    node_t *node;
    tlv_struct_t *tlv;
    c_string node_name = NULL;

    (void)enable_or_disable;

    TLV_LOOP_STACK_BEGIN(tlv_stack, tlv) {
        if (parser_match_leaf_id(tlv->leaf_id, "node-name"))
            node_name = tlv->value;
    } TLV_LOOP_END;

    node = node_get_node_by_name(topo, node_name);

    switch (cmdcode) {

        case CMDCODE_SHOW_DP_FLOWS:
        {
            uint32_t count;

            cprintf("\n");
            cprintf(FLOW_CLI_L2_ROW_FMT, "Flow ID", "Interface", "VLAN",
                    "EtherType", "Source MAC", "Destination MAC", "Status", "L2 NH ID");
            count = flow_cli_print_flows(node->dp_ctx, DP_FLOW_TYPE_L2);
            cprintf("Total L2 flows : %u\n", count);

            cprintf("\n");
            cprintf(FLOW_CLI_L3_ROW_FMT, "Flow ID", "Interface", "Source",
                    "Destination", "Protocol", "Status", "L3 NH ID (inh:nh)");
            count = flow_cli_print_flows(node->dp_ctx, DP_FLOW_TYPE_L3);
            cprintf("Total L3 flows : %u\n", count);
            break;
        }

        default:
            break;
    }
    return 0;
}

/* Hook : show node <node-name> data-path ... */
void
dp_flow_build_show_cli_tree(param_t *data_path)
{
    static param_t flows;

    init_param(&flows, CMD, "flows", flow_cli_show_handler, NULL, INVALID, NULL,
               "Show all datapath L2 and L3 flows");
    libcli_register_param(data_path, &flows);
    libcli_set_param_cmd_code(&flows, CMDCODE_SHOW_DP_FLOWS);
    libcli_set_user_flag(&flows, CLI_F_DATA_PLANE);
}
