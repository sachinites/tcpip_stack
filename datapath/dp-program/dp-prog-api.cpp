#include <stdlib.h>
#include <arpa/inet.h>
#include <semaphore.h>
#include <stdio.h>

/* Libs */
#include "../../libs/pkt-block/pkt_mbuf.h"
#include "../../libs/Tracer/tracer.h"
#include "../../libs/LinuxMemoryManager/uapi_mm.h"

#include "../enums/l3_enums.h"
#include "dp-prog-struct.h"
#include "dp-prog-api.h"

#include "../dp_ctx.h"
#include "../dp_const.h"
#include "../dp_utils.h"
#include "../Layer3/layer3.h"
#include "../Layer3/ping.h"
#include "../classifier/pkt_classifier.h"

#include "../Layer2/switching/mac_table.h"
#include "../Layer2/arp/arp.h"

#include "../../libs/common/l2_hdrs.h"
#include "../Layer2/vxlan/vlan_vni_ht.h"
#include "../Layer2/bridge-domain/bd.h"
#include "../Layer2/bridge-domain/arp_sup_cache.h"

#include "../../dpcp_cmn.h"
#include "../Vrfs/dp_vrf.h"

#include "../Interface/dp_intf.h"
#include "../Interface/dp_intf_store.h"
#include "../Layer2/bridge-domain/bd.h"

/* Fibs */
#include "../FIB/fib_error.h"
#include "../FIB/fib_nh.h"
#include "../FIB/fib.h"
#include "../FIB/fib_route.h"

extern void
dp_uapi_trace_dp_msg ( dp_ctx_t *dp_ctx, dp_msg_t *dp_msg);

extern void 
dp_handle_ping_request (dp_ctx_t *dp_ctx, ping_ctx_t *pctx);

extern inline void
fib_set_nh_idx( uint64_t *p, uint32_t inhidx, uint32_t nhidx);

extern void
dp_flow_mgr_instantiate_flow (dp_ctx_t *dp_ctx, dp_msg_t *dp_msg);

static inline bool 
dp_bitmap_at(uint8_t *bit_array, uint16_t index) {

    uint16_t n_blocks = index / 32;
    uint8_t bit_pos = index % 32;
    uint32_t *ptr = (uint32_t *)(bit_array) + n_blocks;
    return htonl(*ptr) & (1 << (32 - bit_pos - 1));  
}

dp_msg_t *
cp2dp_msg_alloc()
{
    dp_msg_t *dp_msg = (dp_msg_t *)calloc(1, sizeof(dp_msg_t));
    dp_msg->vrf_id = DP_DEFAULT_VRF;
    return dp_msg;
}

void
cp2dp_msg_free (dp_msg_t *dp_msg){
    
    free (dp_msg);
}

static void
dp_bd_mac_table_clear(dp_ctx_t *dp_ctx, uint32_t bd_ifindex)
{
    dp_intf_t *bd_intf;
    mac_table_t *old_table;
    mac_table_t *new_table;

    if (bd_ifindex >= DP_MAX_INTF)
        return;

    bd_intf = dp_ctx->intf_table[bd_ifindex];
    
    if (!bd_intf || bd_intf->if_type != DP_INTF_TYPE_BD || !bd_intf->mac_table)
        return;

    old_table = bd_intf->mac_table;
    new_table = mac_table_clear_retain_static(dp_ctx, old_table,
                                              bd_ifindex,
                                              dp_ctx->ctx_name,
                                              bd_intf->if_name);
    if (!new_table)
        return;

    __atomic_store_n(&bd_intf->mac_table, new_table, __ATOMIC_RELEASE);
    mac_table_schedule_gc(dp_ctx, old_table);

    tracer(dp_ctx->dptr, DL2SW,
           "BD %s : MAC table cleared — retained %u static entries, "
           "discarded %u dynamic entries\n",
           bd_intf->if_name,
           new_table->entry_count,
           old_table->entry_count - new_table->entry_count);
}

static mac_table_entry_t *
dp_bd_mac_lookup(dp_ctx_t *dp_ctx, uint32_t bd_ifindex, uint8_t *mac)
{
    return mac_table_lookup(dp_ctx->intf_table[bd_ifindex]->mac_table,
                            DEFAULT_VLAN_ID, mac);
}

/* Does the entry have a CP-learned nexthop ? */
static bool
dp_mac_entry_has_cp_learned(mac_table_entry_t *existing)
{
    const mac_oif_list_t *list = existing ? mac_table_entry_get_oifs(existing) : NULL;

    for (uint16_t i = 0; list && i < list->count; i++) {
        if (list->oifs[i]->flags & EVPN_CONTROL_PLANE)
            return true;
    }

    return false;
}

static void
dp_mac_table_handle_create(dp_ctx_t *dp_ctx,
                           dp_msg_t *dp_msg,
                           mac_update_msg_t *mac_update_msg,
                           mac_table_t *mac_table,
                           uint16_t table_vlan,
                           uint32_t overlay_vlan,
                           mac_fwd_object_t *tmpl)
{
    bool is_bd = (dp_msg->component_type == BD_MAC_TABLE);
    bool is_dp = (mac_update_msg->flags & MAC_DATA_PLANE) != 0;
    bool is_cp = (mac_update_msg->flags & EVPN_CONTROL_PLANE) != 0;
    bool had_cp_learned = false;
    mac_table_entry_t *existing = NULL;
    bool notify_cp;

    if (is_dp) {
        existing = is_bd ?
            dp_bd_mac_lookup(dp_ctx, overlay_vlan,
                             (uint8_t *)mac_update_msg->mac_addr) :
            mac_table_lookup(mac_table, table_vlan,
                             (uint8_t *)mac_update_msg->mac_addr);
        had_cp_learned = tmpl->fwd_type == L2_FWD_PORT &&
                         dp_mac_entry_has_cp_learned(existing);
    }

    /* A CP-learned BD MAC replaces the DP-learned nexthops */
    mac_table_entry_add(dp_ctx, mac_table,
                        mac_update_msg->mac_addr,
                        table_vlan,
                        mac_update_msg->flags,
                        tmpl,
                        mac_update_msg->ip_addr,
                        is_bd && is_cp && !is_dp);

    /*
     * Notify CP on BD DP learn when:
     *  1. Fresh MAC (no prior entry), or
     *  2. Prior entry had CP nexthops (so CP can withdraw tunnels).
     */
    notify_cp = is_bd && is_dp && (!existing || had_cp_learned);
    if (notify_cp) {
        dp_bd_mac_notify_cp(dp_ctx, overlay_vlan,
                            mac_update_msg->mac_addr, true,
                            mac_update_msg->ip_addr);
    }
}

static void
dp_mac_table_handle_delete(dp_ctx_t *dp_ctx,
                           dp_msg_t *dp_msg,
                           mac_update_msg_t *mac_update_msg,
                           mac_table_t *mac_table,
                           uint16_t table_vlan,
                           uint32_t overlay_vlan,
                           mac_fwd_object_t *tmpl)
{
    mac_table_entry_delete(dp_ctx, mac_table,
                           mac_update_msg->mac_addr,
                           table_vlan,
                           tmpl);

    if (dp_msg->component_type == BD_MAC_TABLE &&
        (mac_update_msg->flags & MAC_DATA_PLANE)) {
        dp_bd_mac_notify_cp(dp_ctx, overlay_vlan,
                            mac_update_msg->mac_addr, false,
                            mac_update_msg->ip_addr);
    }
}

/* Mac Table Updates */
void
dp_mac_table_process_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg)
{
    mac_update_msg_t *mac_update_msg;
    mac_fwd_object_t tmpl;
    mac_table_t *mac_table;
    uint16_t table_vlan;
    uint32_t overlay_vlan;

    mac_update_msg = (mac_update_msg_t *)dp_msg->data;

    assert(dp_msg->component_type == MAC_TABLE ||
           dp_msg->component_type == BD_MAC_TABLE);

    /* A learn job may have been queued before the BD was deleted */
    if (dp_msg->component_type == BD_MAC_TABLE &&
        (mac_update_msg->bd_ifindex >= DP_MAX_INTF ||
         !dp_ctx->intf_table[mac_update_msg->bd_ifindex] ||
         !dp_ctx->intf_table[mac_update_msg->bd_ifindex]->mac_table)) {

        tracer(dp_ctx->dptr, DL2SW,
               "MAC update dropped, there is no BD with ifindex %u\n",
               mac_update_msg->bd_ifindex);
        cp2dp_msg_free(dp_msg);
        return;
    }

    mac_table = (dp_msg->component_type == MAC_TABLE) ?
                dp_ctx->mac_table :
                dp_ctx->intf_table[mac_update_msg->bd_ifindex]->mac_table;

    table_vlan = (dp_msg->component_type == BD_MAC_TABLE) ?
                 DEFAULT_VLAN_ID : mac_update_msg->table_vlan_id;

    overlay_vlan = (dp_msg->component_type == BD_MAC_TABLE) ?
                   mac_update_msg->bd_ifindex : mac_update_msg->table_vlan_id;

    dp_mac_fwd_object_init_from_spec(dp_ctx, &tmpl,
                                     &mac_update_msg->fwd,
                                     overlay_vlan);

    if (dp_mac_table_is_invalid_l2_fwding(dp_ctx,
                                          (uint8_t)dp_msg->component_type,
                                          overlay_vlan, &tmpl)) {
        assert(0);
    }

    switch (dp_msg->opr_type) {
    case DP_CLEAR:
        dp_bd_mac_table_clear(dp_ctx, mac_update_msg->bd_ifindex);
        break;

    case DP_CREATE:
        dp_mac_table_handle_create(dp_ctx, dp_msg, mac_update_msg,
                                   mac_table, table_vlan, overlay_vlan, &tmpl);
        break;

    case DP_DEL:
        dp_mac_table_handle_delete(dp_ctx, dp_msg, mac_update_msg,
                                   mac_table, table_vlan, overlay_vlan, &tmpl);
        break;

    case DP_UPDATE:
    case DP_READ:
    default:
        break;
    }

    cp2dp_msg_free(dp_msg);
}

void
np_recv_cp_pkt_block(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg)
{
    struct rte_mbuf *mbuf;
    gen_proto_id_t hdr_type;
    dp_raw_pkt_info_t *pkt_info;
    uint8_t vrf_id = dp_msg->vrf_id;

    dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, vrf_id);

    pkt_info = *(dp_raw_pkt_info_t **)dp_msg->data;

    mbuf = 
        dp_pkt_mbuf_copy_and_wrap_raw_pkt_copy(dp_ctx,
        pkt_info->pkt, pkt_info->pkt_size);
    
    pkt_mbuf_update_new_hdr_type(mbuf, (gen_proto_id_t)pkt_info->lead_proto);
    pkt_mbuf_set_flags(mbuf, PKT_MBUF_F_LOCAL_PKT);
    
    switch (dp_msg->opr_type)
    {
        case DP_L3_NORTHBOUND_IN:
        {
            hdr_type = (gen_proto_id_t)pkt_info->lead_proto;

            switch (hdr_type)
            {
            case IP_PROTO_IP_IN_IP:
                dp_send_ip_data(dp_ctx, vrf, mbuf);
                break;
            case IP_PROTO_IPv6:
                dp_send_ip6_data(dp_ctx, vrf, mbuf);
                break;
            default:
                break;
            }
        }
    break;

    default:
        break;
    }

    pkt_mbuf_dereference(mbuf);
    XFREE(pkt_info);
    cp2dp_msg_free(dp_msg);
}

void
dp_fib_table_process_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg) {
    
    char nh_str[48];
    char route_str[48];
    fib_error_t rc;
    fib_t *fib = NULL;
    fib_nh_t *nh = NULL;
    fib_update_msg_t *fib_update_msg;

    assert(dp_msg->component_type == FIB_TABLE);

    fib_update_msg = (fib_update_msg_t *)dp_msg->data;

    tracer (dp_ctx->dptr, DFIB, 
        "FIB : Recvd fib update message : Route:%s vrf:%d idx[%u %u] ops:%d\n", 
            cmn_prefix_to_string(&fib_update_msg->prefix, &route_str), 
            fib_update_msg->target_fib_vrf_id,
            fib_update_msg->inhidx >> 31, 
            fib_update_msg->nhidx & 0x00000000FFFFFFFF, 
            dp_msg->opr_type);

    switch (dp_msg->opr_type) {
        
        case DP_CREATE:
        {
            fib = fib_get (dp_ctx, 
                    (AFI_T)fib_update_msg->target_fib_afi,
                     fib_update_msg->target_fib_vrf_id);
        
            if (!fib) {
                tracer (dp_ctx->dptr, DFIB | DERR, 
                       "FIB : FIB not initialized for AFI:%d VRF:%d\n",
                       fib_update_msg->target_fib_afi, 
                       fib_update_msg->target_fib_vrf_id);
                cp2dp_msg_free(dp_msg);
                return;
            }

            tracer (dp_ctx->dptr, DFIB_DET, "FIB[%s] : route=%s nh_idx=%u\n",
                    fib->name, route_str, fib_update_msg->nhidx);

            /* Create nexthop from forwarding info */
            fib_nh_t nh_template;
            memset (&nh_template, 0, sizeof(fib_nh_t));
            avltree_node_init (&nh_template.idx_glue);

            fib_set_nh_idx (&nh_template.cnhidx, 
                    fib_update_msg->inhidx, fib_update_msg->nhidx);

            nh_template.fwd_info = 
                (fib_nh_fwd_info_t *)calloc(1, sizeof(fib_nh_fwd_info_t));

            rtm_fib_copy_fwd_info (dp_ctx, 
                &fib_update_msg->fwd_info, nh_template.fwd_info);
            
            nh = fib_nh_lookup(fib, &nh_template);

            if (!nh) {

                nh = fib_nh_create(fib, &nh_template);
           
                if (!nh) {
                    tracer (dp_ctx->dptr, DFIB | DERR, 
                        "FIB[%s] : Error : Route %s : Failed to create nexthop %s\n", 
                        fib->name,
                        route_str,
                        cmn_prefix_to_string(&nh_template.fwd_info->nh_addr, &nh_str));
                    free (nh_template.fwd_info);
                    cp2dp_msg_free(dp_msg);
                    return;
                }
                tracer (dp_ctx->dptr, DFIB_DET, 
                    "FIB[%s] : Route %s : New nexthop %s Created and Registered\n", 
                    fib->name,
                    route_str,
                    cmn_prefix_to_string(&nh_template.fwd_info->nh_addr, &nh_str));
                fib_register_nh(fib, nh);
            }
            else {
                tracer (dp_ctx->dptr, DFIB_DET, 
                    "FIB[%s] : Route %s : Existing nexthop %s Reused\n", 
                    fib->name, route_str,
                    cmn_prefix_to_string(&nh_template.fwd_info->nh_addr, &nh_str));
            }

            free(nh_template.fwd_info);

            rc = fib_add_route(dp_ctx,
                    fib, 
                    &fib_update_msg->prefix, 
                    fib_update_msg->inhidx,
                    fib_update_msg->nhidx, nh);
            
            if (rc != FIB_ERROR_SUCCESS) {
                tracer (dp_ctx->dptr, DFIB | DERR, 
                       "FIB[%s] : Failed to add route %s, error: %s\n",
                       fib->name, route_str, fib_error_str(rc));
                /* Free the nexthop only if no other route is using it */
                fib_nh_reference(nh);
                fib_nh_dereference(dp_ctx, fib, nh);
            } else {
                tracer (dp_ctx->dptr, DFIB_DET, "FIB[%s] : fib_add_route OK route=%s\n",
                        fib->name, route_str);
            }
            break;
        }
            
        case DP_DEL:
        {   
            fib = fib_get (dp_ctx, 
                    (AFI_T)fib_update_msg->target_fib_afi,
                     fib_update_msg->target_fib_vrf_id);

            if (!fib) {
                tracer (dp_ctx->dptr, DFIB | DERR, 
                       "FIB : FIB not initialized for AFI:%d VRF:%d\n",
                       fib_update_msg->target_fib_afi, 
                       fib_update_msg->target_fib_vrf_id);
                cp2dp_msg_free(dp_msg);
                return;
            }
            
            rc = fib_del_route(dp_ctx, fib, 
                    &fib_update_msg->prefix, 
                    fib_update_msg->inhidx,
                    fib_update_msg->nhidx);
            
            if (rc != FIB_ERROR_SUCCESS) {
                tracer (dp_ctx->dptr, DFIB | DERR, 
                       "FIB[%s] : Failed to delete route, error: %s\n",
                       fib->name, fib_error_str(rc));
            }
            break;
        }
            
        case DP_UPDATE:
            // Handle FIB entry updates if needed
            break;
            
        case DP_READ:
            // Handle FIB reads if needed
            break;
            
        default:
            break;
    }
    
    cp2dp_msg_free(dp_msg);
}

/* Remove the ARP entries learned on an interface which leaves the VRF. Those of a BD are
 * learned on its ACs. The ones learned from the overlay stay until they age out : they are
 * on a steering interface, which is shared by all the BDs and never deleted. */
static void
dp_vrf_purge_intf_arp_entries(dp_ctx_t *dp_ctx, dp_vrf_t *vrf, dp_intf_t *intf)
{
    arp_entry_delete_by_interface(dp_ctx, vrf->arp_table, intf);

    if (intf->if_type != DP_INTF_TYPE_BD)
        return;

    for (int i = 0; i < MAX_BD_MEMBER_PORTS; i++) {
        if (intf->mports[i])
            arp_entry_delete_by_interface(dp_ctx, vrf->arp_table, intf->mports[i]);
    }
}

void
dp_vrf_table_process_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg) {

    assert(dp_msg->component_type == VRF_TABLE);

    switch (dp_msg->opr_type) {
        
        case DP_CREATE:
        {
            dp_vrf_create_msg_t *vrf_msg = (dp_vrf_create_msg_t *)dp_msg->data;
            dp_vrf_t *vrf = dp_create_vrf(dp_ctx, dp_ctx->ctx_name, vrf_msg->vrf_name, vrf_msg->vrf_id);
            if (vrf_msg->vrf_id == DEFAULT_VRF) dp_ctx->default_vrf = vrf;
            break;
        }
        
        case DP_DEL:
        {
            dp_vrf_create_msg_t *vrf_msg = (dp_vrf_create_msg_t *)dp_msg->data;
            dp_delete_vrf(dp_ctx, vrf_msg->vrf_id);
            if (vrf_msg->vrf_id == DEFAULT_VRF) dp_ctx->default_vrf = NULL;
            break;
        }
        
        case DP_UPDATE:
        {
            dp_vrf_intf_update_msg_t *msg = (dp_vrf_intf_update_msg_t *)dp_msg->data;
            switch (msg->op_code) {

                case DP_VRF_INTF_OP_ADD:
                {
                    dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, msg->vrf_id);
                    dp_intf_t *intf = dp_ctx->intf_table[msg->ifindex];
                    assert (intf && vrf);
                    assert (!intf->vrf);
                    intf->vrf = vrf;
                    tracer (dp_ctx->dptr, DCONF, 
                        "Interface if_name=%s bound to VRF %s, %p\n", intf->if_name, vrf->vrf_name, intf);
                }
                break;
                case DP_VRF_INTF_OP_DEL:
                {
                    dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, msg->vrf_id);
                    dp_intf_t *intf = dp_ctx->intf_table[msg->ifindex];
                    assert(intf && vrf);
                    assert(intf->vrf && (intf->vrf == vrf));
                    intf->vrf = NULL;
                    dp_vrf_purge_intf_arp_entries(dp_ctx, vrf, intf);
                    tracer (dp_ctx->dptr, DCONF, 
                        "Interface if_name=%s Unbound from VRF %s\n", intf->if_name, vrf->vrf_name);                    
                }   
                break;
            }
        }
        break;
        case DP_READ:
        default:
            break;
    }
    
    cp2dp_msg_free(dp_msg);
}


void 
dp_intf_table_process_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg){

    dp_intf_t *intf = NULL;
    char ip_str[INET_ADDRSTRLEN];
    char ipv6_str[INET6_ADDRSTRLEN];

    assert (dp_msg->component_type == INTF_TABLE);

    switch (dp_msg->opr_type) {

        case DP_CREATE:
        {
            dp_intf_cp2dp_msg_hdr_t *msg = 
                (dp_intf_cp2dp_msg_hdr_t *)dp_msg->data;

            tracer(dp_ctx->dptr, DCONF, 
                "Creating interface if_name=%s iftype=%u\n",
                msg->intf_name, msg->iftype);

            intf = dp_ctx->intf_table[msg->port_id];
            assert (!intf);
            intf = dp_create_interface(msg->port_id, msg->iftype, 
                        &msg->mac_addr, (uint16_t)msg->vlan_id);

            /* Packet threads can find the interface as soon as it is in a table */
            intf->dp_ctx = dp_ctx;
            strncpy(intf->if_name, msg->intf_name, sizeof (msg->intf_name));

            switch (msg->update_code) {

                case CP2DP_CODE_INTF_PHYSICAL:

                    if (intf->if_type == DP_INTF_TYPE_VLAN) {
                        dp_insert_vlan_interface (dp_ctx, intf);
                    }
                    
                    else if (intf->if_type == DP_INTF_TYPE_PHY)
                    {
                        /* Initialize log file */
                        char intf_log_file_name[128];
                        snprintf(intf_log_file_name, sizeof(intf_log_file_name),
                                 "logs/%s-%s.txt",
                                 dp_ctx->ctx_name, intf->if_name);

                        intf->log_info.log_file = fopen(intf_log_file_name, "w");
                    }
                    break;
                case CP2DP_CODE_INTF_RMAC:
                    intf->vrf = NULL;
                    break;
                case CP2DP_CODE_INTF_VLAN_FLOOD:
                    intf->vrf = NULL;
                    break;
                case CP2DP_CODE_INTF_NVE:
                    intf->vrf = dp_ctx->default_vrf;
                    break;
                case CP2DP_CODE_INTF_HOST_PATH:
                    intf->vrf = dp_ctx->default_vrf;
                    break;
                case CP2DP_CODE_INTF_BD_RMAC:
                    intf->vrf = NULL;
                    break;
                default: 
                    break;
            }

            dp_insert_interface(dp_ctx, intf);

            tracer(dp_ctx->dptr, DCONF, 
                "Interface if_name=%s created successfully\n",
                intf->if_name);

            /* Do any processing on interface creation */
            switch (intf->if_type) {

                case DP_INTF_TYPE_BD:
                {
                    init_mac_table(&(intf->mac_table), dp_ctx->ctx_name,
                                   intf->if_name);

                    mac_addr_t mac_addr;
                    mac_fwd_object_t tmpl;
                    mac_fwd_object_spec_t spec;

                    layer2_fill_with_broadcast_mac (mac_addr.mac);
                    mac_fwd_object_spec_from_ifindex(&spec, BD_FLOOD_IFINDEX, 0,
                                                       intf->port_id);
                    dp_mac_fwd_object_init_from_spec(dp_ctx, &tmpl, &spec,
                                                     intf->port_id);

                    mac_table_entry_add(
                            dp_ctx,
                            intf->mac_table, 
                            mac_addr.mac,
                            DEFAULT_VLAN_ID,
                            MAC_STATIC,
                            &tmpl,
                            0, false);

                    /* EVPN ARP Suppression Cache init */
                    arp_sup_cache_init(&intf->arp_sup_cache_db);
                }
                break;
            }
        }   
        break;

        case DP_DEL:
        {
            dp_intf_cp2dp_msg_hdr_t *msg = 
                (dp_intf_cp2dp_msg_hdr_t *)dp_msg->data;
            char if_name_saved[IF_NAME_SIZE] = {0};
            
            intf = dp_ctx->intf_table[msg->port_id];
            assert (intf);

            if (intf->if_type == DP_INTF_TYPE_VLAN) {
                dp_remove_vlan_interface(dp_ctx, intf->vlan_id);
            }

            /* Delink from forwarding table; free after grace period on DP timer. */
            dp_ctx->intf_table[msg->port_id] = NULL;
            dp_schedule_interface_delete(dp_ctx, intf);
            tracer (dp_ctx->dptr, DCONF,
                "Interface port_id=%u delinked, delete scheduled in %d ms\n",
                msg->port_id, DP_INTF_DELETE_GRACE_MS);
        }
        break;

        case DP_UPDATE:
        {
            dp_intf_cp2dp_msg_hdr_t *msg = 
                (dp_intf_cp2dp_msg_hdr_t *)dp_msg->data;

            intf = dp_ctx->intf_table[msg->port_id];
            assert (intf);

            /* Process update based on update_code */
            switch (msg->update_code) {

                case CP2DP_CODE_INTF_ADD_ACL:
                {
                    dp_intf_acl_update_t *acl_update = 
                        (dp_intf_acl_update_t *)(msg + 1);
                    
                    tracer(dp_ctx->dptr, DCONF, 
                        "Adding ACL %p to if_name=%s layer=%u ingress=%u\n",
                        (void*)acl_update->acl, intf->if_name, acl_update->layer, acl_update->ingress);
                    
                    mtrie_t *acl = (mtrie_t *)acl_update->acl;

                    switch (acl_update->layer) {

                        case 2: // L2 ACL
                            if (acl_update->ingress)
                                intf->l2_acl_ingress.store(acl, std::memory_order_release);
                            else
                                intf->l2_acl_egress.store(acl, std::memory_order_release);
                            break;
                            
                        case 3: // L3 ACL
                            if (acl_update->ingress)
                                intf->l3_acl_ingress.store(acl, std::memory_order_release);
                            else
                                intf->l3_acl_egress.store(acl, std::memory_order_release);
                            break;
                        default:
                            assert(0);
                    }
           
                }
                break;

                case CP2DP_CODE_INTF_IPV4_ADDR:
                {
                    dp_intf_ipv4_addr_update_t *ipv4_update = 
                        (dp_intf_ipv4_addr_update_t *)(msg + 1);
                    
                    ip_ntop(ipv4_update->ipv4_addr, (c_string)ip_str);
                    
                    tracer(dp_ctx->dptr, DCONF, 
                        "Updating IPv4 address on if_name=%s to %s/%u\n",
                        intf->if_name, ip_str, ipv4_update->mask);
                    
                    intf->ip_addr = ipv4_update->ipv4_addr;
                    intf->mask = ipv4_update->mask;
                }
                break;

                case CP2DP_CODE_INTF_IPV6_ADDR:
                {
                    dp_intf_ipv6_addr_update_t *ipv6_update = 
                        (dp_intf_ipv6_addr_update_t *)(msg + 1);
                    
                    inet_ntop(AF_INET6, ipv6_update->ipv6_addr, ipv6_str, sizeof(ipv6_str));
                    
                    tracer(dp_ctx->dptr, DCONF, 
                        "Updating IPv6 address on if_name=%s to %s/%u\n",
                        intf->if_name, ipv6_str, ipv6_update->prefix_len);
                    
                    memcpy(intf->v6addr, ipv6_update->ipv6_addr, 16);
                    intf->v6mask = ipv6_update->prefix_len;
                }
                break;

                case CP2DP_CODE_INTF_VLAN_BIND:
                {
                    dp_intf_vlan_bind_t *vlan_bind = 
                        (dp_intf_vlan_bind_t *)(msg + 1);

                    /* Look up the VLAN interface */
                    dp_intf_t *vlan_intf = dp_ctx->intf_table[vlan_bind->vlan_port_id];
                
                    if (!dp_is_eligble_l2_port(intf->if_type)) {
                        assert (0);
                    }

                    if (vlan_bind->add) {
                        dp_vlan_bind_port (vlan_intf, intf, (DP_IntfL2Mode)vlan_bind->l2_mode);
                    }
                    else {
                        dp_vlan_unbind_port (vlan_intf, intf, (DP_IntfL2Mode)vlan_bind->l2_mode, true);
                    }
                    tracer(dp_ctx->dptr, DCONF, 
                        "%sBinding %s with %s l2_mode=%s\n",
                        vlan_bind->add ? "" : "Un",
                        vlan_intf->if_name, intf->if_name,
                        dp_intf_mode_str((DP_IntfL2Mode)vlan_bind->l2_mode));
                }
                break;

                case CP2DP_CODE_INTF_ADMIN_DOWN:
                {
                    dp_intf_admin_down_t *admin_down = 
                        (dp_intf_admin_down_t *)(msg + 1);
                    
                    tracer(dp_ctx->dptr, DCONF, 
                        "Setting admin status on if_name=%s to %s\n",
                        intf->if_name, admin_down->status ? "DOWN" : "UP");
                    
                    intf->is_up = !admin_down->status;  /* status true means down, so invert */
                }
                break;

                case CP2DP_CODE_INTF_SW:
                {
                    dp_intf_boolean_property_t *sw_status = 
                        (dp_intf_boolean_property_t *)(msg+1);
                    tracer(dp_ctx->dptr, DCONF, 
                        "Setting switchport on if_name=%s to %d\n",
                        intf->if_name, sw_status->enable ? 1 : 0);
                    intf->switchport = sw_status->enable;
                }
                break;

                case CP2DP_CODE_INTF_VLAN_VNI:
                {
                    dp_intf_vlan_vni_t *vni_msg = 
                        (dp_intf_vlan_vni_t *)(msg + 1);
                    
                    if (vni_msg->add){
                        assert(!intf->vni_id);
                        intf->vni_id = vni_msg->vni_id;
                        vlan_vni_ht_add_mapping(dp_ctx,
                                                intf->vlan_id, intf->vni_id);
                    }
                    else {
                        assert (intf->vni_id == vni_msg->vni_id);
                        intf->vni_id = 0;
                        vlan_vni_ht_remove_mapping(dp_ctx, intf->vlan_id);
                    } 
                }
                break;

                /* When TSP is attached/detached from an ethernet interface*/
                case CP2DP_CODE_INTF_VLAN_GRP_BIND:
                {
                    dp_intf_vlan_grp_bind_t *vlan_grp_bind =
                        (dp_intf_vlan_grp_bind_t *)(msg + 1);

                    dp_intf_t *vlan_intf;

                    DP_FOR_ALL_INTF(dp_ctx, vlan_intf)
                    {
                        if (vlan_intf->if_type != DP_INTF_TYPE_VLAN) {
                            continue;
                        }

                        if (!dp_bitmap_at(vlan_grp_bind->vlan_bitmapp, vlan_intf->vlan_id)) {
                            continue;
                        }

                        if (vlan_grp_bind->add) {
                            dp_vlan_bind_port(vlan_intf, intf, DP_LAN_TRUNK_MODE);
                        }
                        else {
                            dp_vlan_unbind_port(vlan_intf, intf, DP_LAN_TRUNK_MODE, false);
                        }

                    } DP_FOR_ALL_INTF_END;

                    if (!vlan_grp_bind->add) {
                     intf->l2_mode = DP_LAN_MODE_NONE;   
                    }

                    tracer(dp_ctx->dptr, DCONF,
                           "DP INTF: Interface if_name=%s %sbound %s VLAN group\n",
                           intf->if_name, vlan_grp_bind->add ? "" : "Un",
                           vlan_grp_bind->add ? "to" : "from");
                }
                break;


                /* When vlan is added/deleted to existing TSP*/
                case CP2DP_CODE_INTF_GRP_VLAN_BIND:
                {
                    dp_intf_grp_bind_t *intf_grp_bind = 
                        (dp_intf_grp_bind_t *)(msg + 1);
                    
                    dp_intf_t *vlan_intf = intf;
                    dp_intf_t *member_intf;
                    uint32_t count = 0;

                    DP_FOR_ALL_INTF(dp_ctx, member_intf) {

                        /* Filter interfaces which cannot be member ports of a vlan*/
                        if (member_intf->if_type == DP_INTF_TYPE_VLAN       || 
                            member_intf->if_type == DP_INTF_TYPE_GRE_TUNNEL ||
                            member_intf->if_type == DP_INTF_TYPE_LOOPBACK   ||
                            member_intf->if_type == DP_INTF_TYPE_NVE) {

                             continue;
                        }

                        if (!dp_bitmap_at(intf_grp_bind->if_bitmapp, member_intf->port_id)) {
                            continue;
                        }

                        if (intf_grp_bind->add)
                            dp_vlan_bind_port(vlan_intf, member_intf, DP_LAN_TRUNK_MODE);
                        else 
                            dp_vlan_unbind_port(vlan_intf, member_intf, DP_LAN_TRUNK_MODE, true);

                        count++;

                    } DP_FOR_ALL_INTF_END;

                    tracer(dp_ctx->dptr, DCONF, 
                        ("DP INTF : %u member ports successfully %s %s %s\n", 
                            count, intf_grp_bind->add ? "Added" : "Removed",
                            intf_grp_bind->add ? "to" : "from",
                            vlan_intf->if_name));
                }
                break;

                case CP2DP_CODE_ACCESS_INTF_VLAN_ADD: 
                {
                    dp_intf_t *vlan_intf = dp_look_up_interface_by_vlan_id (
                            dp_ctx, msg->vlan_id);
                    dp_vlan_bind_port(vlan_intf, intf,  DP_LAN_ACCESS_MODE);
                }
                 break;

                case CP2DP_CODE_ACCESS_INTF_VLAN_DEL:
                {
                    dp_intf_t *vlan_intf = dp_look_up_interface_by_vlan_id(
                        dp_ctx, msg->vlan_id);
                    dp_vlan_unbind_port(vlan_intf, intf, DP_LAN_ACCESS_MODE, false);
                }
                break;


                case CP2DP_CODE_INTF_ACCESS_MODE:
                {
                    dp_intf_boolean_property_t *bool_msg = (dp_intf_boolean_property_t *)(msg +1);
                    if (bool_msg->enable) {
                        intf->l2_mode = DP_LAN_ACCESS_MODE;
                    } else {
                         intf->l2_mode = DP_LAN_MODE_NONE;
                    }
                }
                break;

                case CP2DP_CODE_BD_AC_BIND:
                {
                    uint8_t zero_mac_addr[6] = {0};

                    dp_intf_bd_ac_bind_t *bind_msg =
                        (dp_intf_bd_ac_bind_t *)(msg + 1);

                    dp_intf_t *bd_intf = dp_ctx->intf_table[bind_msg->bd_port_id];
                    dp_intf_t *phy_intf = dp_ctx->intf_table[bind_msg->ac_port_id];

                    if (!bd_intf || !phy_intf) {
                        assert (0);
                    }

                    assert(bd_intf->if_type == DP_INTF_TYPE_BD);

                    /* This AC must not exist in BD already */
                    if (bd_has_ac_member(bd_intf, phy_intf->port_id)) {
                        assert (0);
                    }

                    if (!dp_is_eligble_l2_port(phy_intf->if_type)) {
                        assert (0);
                    }

                    /* Dynamically create AC */
                    dp_intf_t *ac_intf = bd_ac_create(dp_ctx, bind_msg->ac_port_id);
                    bd_add_ac(bd_intf, ac_intf);
                    tracer(dp_ctx->dptr, DCONF,
                        "Bind AC %s to BD %s\n", ac_intf->if_name, bd_intf->if_name);
                }
                break;

                case CP2DP_CODE_BD_AC_UNBIND:
                {
                    uint8_t zero_mac_addr[6] = {0};

                    dp_intf_bd_ac_bind_t *bind_msg =
                        (dp_intf_bd_ac_bind_t *)(msg + 1);

                    dp_intf_t *bd_intf = dp_ctx->intf_table[bind_msg->bd_port_id];
                    dp_intf_t *phy_intf = dp_ctx->intf_table[bind_msg->ac_port_id];

                    assert (bd_intf && phy_intf);
                    assert(bd_intf->if_type == DP_INTF_TYPE_BD);

                    /* This AC must exist in BD already */
                    if (!bd_has_ac_member(bd_intf, phy_intf->port_id)) {
                        assert (0);
                    }

                    /* Dynamically create AC */
                    bd_del_ac (bd_intf, phy_intf->port_id);
                    tracer(dp_ctx->dptr, DCONF,
                        "UnBind AC %u from BD %s\n", phy_intf->port_id, bd_intf->if_name);
                }
                break;

                case CP2DP_CODE_BD_AC_ENCAP_8021Q:
                {
                    dp_intf_bd_ac_encap_8021q_t *encap_msg =
                        (dp_intf_bd_ac_encap_8021q_t *)(msg + 1);

                    dp_intf_t *phy_intf =
                        dp_ctx->intf_table[encap_msg->ac_port_id];
                    assert(phy_intf);
                    assert(phy_intf->ac_intf);
                    assert(phy_intf->ac_intf->if_type == DP_INTF_TYPE_AC);

                    bd_ac_configure_8021q_tag(phy_intf->ac_intf,
                                             encap_msg->encap_8021q_tag);
                    tracer(dp_ctx->dptr, DCONF,
                        "AC on %s encap 802.1Q tag set to %u\n",
                        phy_intf->if_name, encap_msg->encap_8021q_tag);
                }
                break;

                case CP2DP_CODE_INTF_GRE_TUNNEL:
                {
                    dp_intf_gre_tunnel_update_t *gre_upd =
                        (dp_intf_gre_tunnel_update_t *)(msg + 1);
                    char lcl_str[32];
                    char src_str[32];
                    char dst_str[32];

                    ip_ntop(gre_upd->lcl_ip, (c_string)lcl_str);
                    ip_ntop(gre_upd->tunnel_src_ip, (c_string)src_str);
                    ip_ntop(gre_upd->tunnel_dst_ip, (c_string)dst_str);

                    tracer(dp_ctx->dptr, DCONF,
                        "Updating GRE tunnel on if_name=%s "
                        "lcl=%s/%u src=%s dst=%s up=%u\n",
                        intf->if_name, lcl_str, gre_upd->mask,
                        src_str, dst_str, gre_upd->tunnel_up);

                    intf->ip_addr = gre_upd->lcl_ip;
                    intf->mask = gre_upd->mask;
                    intf->gre_tunnel_src_ip = gre_upd->tunnel_src_ip;
                    intf->gre_tunnel_dst_ip = gre_upd->tunnel_dst_ip;
                    intf->is_tunnel_up = gre_upd->tunnel_up ? true : false;
                }
                break;

                case CP2DP_CODE_BD_ENABLE_PKT_TRAP_Q:
                {
                    assert (intf->if_type == DP_INTF_TYPE_BD);

                    dp_intf_bd_pkt_trap_q_t *trap_q = 
                        (dp_intf_bd_pkt_trap_q_t *)(msg + 1);

                    if (trap_q->pkt_q_ptr) {
                        assert (!intf->lmac_queue);
                        intf->lmac_queue = (pkt_q_t *)trap_q->pkt_q_ptr;
                        tracer(dp_ctx->dptr, DCONF, "Trap Q %p Enabled for BD:%s\n",
                            (void *)intf->lmac_queue, intf->if_name);

                        /* Replay all local entries to control plane */
                        bd_mac_table_replay_local_macs(intf);
                    }
                    else {
                        assert (intf->lmac_queue);
                        intf->lmac_queue = NULL;
                        tracer(dp_ctx->dptr, DCONF, "Trap Q Disabled for BD:%s\n", intf->if_name);
                    }
                }
                break;

                case ARP_SUP_CACHE:
                {
                    dp_intf_arp_sup_cache_t *asc;
                    mac_addr_t mac;
                    char ip_str[IPV4_ADDR_LEN_STR];

                    assert(intf->if_type == DP_INTF_TYPE_BD);
                    assert(intf->arp_sup_cache_db);

                    asc = (dp_intf_arp_sup_cache_t *)(msg + 1);

                    if (asc->add) {
                        memcpy(mac.mac, asc->mac_addr, MAC_ADDR_SIZE);
                        if (!arp_sup_cache_entry_insert(dp_ctx, intf->arp_sup_cache_db,
                                                       asc->ip_addr, &mac)) {
                            tracer(dp_ctx->dptr, DCONF | DERR,
                                   "ARP_SUP_CACHE: insert failed BD %s IP %s\n",
                                   intf->if_name,
                                   ip_ntop(asc->ip_addr, (c_string)ip_str));
                        } else {
                            tracer(dp_ctx->dptr, DCONF,
                                   "ARP_SUP_CACHE: inserted BD %s IP %s → "
                                   "%02x:%02x:%02x:%02x:%02x:%02x\n",
                                   intf->if_name,
                                   ip_ntop(asc->ip_addr, (c_string)ip_str),
                                   mac.mac[0], mac.mac[1], mac.mac[2],
                                   mac.mac[3], mac.mac[4], mac.mac[5]);
                        }
                    } else {
                        if (!arp_sup_cache_entry_delete(dp_ctx, intf->arp_sup_cache_db,
                                                       asc->ip_addr)) {
                            tracer(dp_ctx->dptr, DCONF | DERR,
                                   "ARP_SUP_CACHE: delete miss BD %s IP %s\n",
                                   intf->if_name,
                                   ip_ntop(asc->ip_addr, (c_string)ip_str));
                        } else {
                            tracer(dp_ctx->dptr, DCONF,
                                   "ARP_SUP_CACHE: deleted BD %s IP %s\n",
                                   intf->if_name,
                                   ip_ntop(asc->ip_addr, (c_string)ip_str));
                        }
                    }
                }
                break;

                default:
                    tracer(dp_ctx->dptr, DCONF, 
                        "Unknown update code %u for if_name=%s\n",
                        msg->update_code, intf->if_name);
                    break;
            }
        }
        break;

        case DP_READ:
            tracer(dp_ctx->dptr, DCONF, "Read operation (not implemented)\n");
            break;

        case DP_L3_NORTHBOUND_IN:
            tracer(dp_ctx->dptr, DCONF, "L3 northbound operation (not applicable)\n");
            break;

        default:
            tracer(dp_ctx->dptr, DCONF, "Unknown operation type %d\n", dp_msg->opr_type);
            break;
    }

EXIT:
    cp2dp_msg_free(dp_msg);
}

void 
dp_generic_process_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg) {

    dp_generic_msg_t *gen_msg;
    
    assert(dp_msg->component_type == DP_GENERICS);

    gen_msg = (dp_generic_msg_t *)dp_msg->data;

    switch (dp_msg->opr_type)
    {
        case DP_CREATE:

            switch (gen_msg->opcode)
            {
                case DP_GENERIC_ANYCAST_GW_MAC:
                    memcpy(dp_ctx->anycast_gw_mac.mac, gen_msg->u.mac_addr, 6);
                break;


                case DP_PING_REQ:
                {
                    dp_handle_ping_request (dp_ctx, (ping_ctx_t *)gen_msg->u.ping.pctx);
                }
                break;

                case DP_TRAP_RULE:
                {
                    dp_intf_t *intf = dp_ctx->intf_table[gen_msg->u.trap_rule.ifindex];
                    if (!intf) break;
                    trap_rule_t *trap_rule = (trap_rule_t *)calloc (1, sizeof (trap_rule_t));
                    trap_rule->id = gen_msg->u.trap_rule.id;
                    trap_rule->proto = gen_msg->u.trap_rule.proto;
                    trap_rule->trap_fn = (bool (*)(struct rte_mbuf *))gen_msg->u.trap_rule.trap_examine_fn;
                    trap_rule->trap_app_cbk = (void (*)(void *, struct rte_mbuf *))gen_msg->u.trap_rule.trap_app_cbk;
                    trap_rule->ev_dis = (event_dispatcher_t *)gen_msg->u.trap_rule.ev_dis;
                    trap_rule->pkt_q = (pkt_q_t *)gen_msg->u.trap_rule.pkt_q;
                    trap_rule->consume = false;
                    trap_rule->next = NULL;
                    dp_trap_rule_install(&intf->trap_rule_table, trap_rule);
                }
                break;

            }
            break;

        case DP_UPDATE:
            switch (gen_msg->opcode)
            {
                case DP_GENERIC_RTR_ID:
                    dp_ctx->rtr_id = gen_msg->u.rtr_id;
                    break;

                case DP_GENERIC_ANYCAST_GW_MAC:
                    memcpy(dp_ctx->anycast_gw_mac.mac, gen_msg->u.mac_addr, 6);
                    break;

            }
            break;

        case DP_DEL:
            switch (gen_msg->opcode)
            {
                case DP_GENERIC_ANYCAST_GW_MAC:
                    memset(dp_ctx->anycast_gw_mac.mac, 0, 6);
                break;

                case DP_TRAP_RULE:
                {
                    trap_rule_t trap_rule;
                    dp_intf_t *intf = dp_ctx->intf_table[gen_msg->u.trap_rule.ifindex];
                    if (!intf) break;
                    trap_rule.id = gen_msg->u.trap_rule.id;
                    trap_rule.proto = gen_msg->u.trap_rule.proto;
                    trap_rule.trap_fn = (bool (*)(struct rte_mbuf *))gen_msg->u.trap_rule.trap_examine_fn;
                    trap_rule.trap_app_cbk = (void (*)(void *, struct rte_mbuf *))gen_msg->u.trap_rule.trap_app_cbk;
                    trap_rule.ev_dis = (event_dispatcher_t *)gen_msg->u.trap_rule.ev_dis;
                    trap_rule.pkt_q = (pkt_q_t *)gen_msg->u.trap_rule.pkt_q;
                    trap_rule.consume = false;
                    trap_rule.next = NULL;
                    dp_trap_rule_uninstall(&intf->trap_rule_table, &trap_rule);
                }
                break;

            }
            break;
    }

    cp2dp_msg_free(dp_msg);
}

/* Is the interface on which an ARP packet was received still in the VRF ? */
static bool
dp_arp_iif_is_in_vrf(const dp_intf_t *iif, const dp_vrf_t *vrf)
{
    switch (iif->if_type) {
        case DP_INTF_TYPE_AC:
            return iif->bd_intf && iif->bd_intf->vrf == vrf;
        case DP_INTF_TYPE_MPLS_TO_BD_STEER:
        case DP_INTF_TYPE_SRV6_TO_BD_STEER:
            /* Shared by all the BDs */
            return true;
        default:
            return iif->vrf == vrf;
    }
}

/*
 * dp_arp_table_process_msg — ARP table handler running on dp_ev_dis.
 *
 * ARP_MSG_RESOLVE:   create a sane entry for the target IP, then send an
 *                    ARP broadcast request.
 * ARP_MSG_UPDATE_FROM_PKT: install/update a full ARP entry from a received
 *                    ARP packet (reply or overheard request).
 * ARP_MSG_DELETE:    remove a specific ARP entry.
 */
void
dp_arp_table_process_msg(dp_ctx_t *dp_ctx, dp_msg_t *dp_msg)
{
    assert(dp_msg->component_type == ARP_TABLE);

    arp_update_msg_t *am = (arp_update_msg_t *)dp_msg->data;
    dp_vrf_t *vrf = dp_look_up_vrf(dp_ctx, (int16_t)am->vrf_id);
    if (!vrf) {
        cp2dp_msg_free(dp_msg);
        return;
    }

    dp_intf_t *intf = (am->oif_ifindex < DP_MAX_INTF)
                      ? dp_ctx->intf_table[am->oif_ifindex]
                      : NULL;

    switch (am->op) {

        case ARP_MSG_RESOLVE:
            create_update_arp_sane_entry(dp_ctx, vrf, vrf->arp_table,
                                         am->ip_addr);
            send_arp_broadcast_request(dp_ctx, vrf, intf, am->ip_addr);
            break;

        case ARP_MSG_UPDATE_FROM_PKT: {
            /* The AC may have been unbound since the packet was received */
            if (intf && am->iif_is_ac)
                intf = intf->ac_intf;
            if (!intf) {
                tracer(dp_ctx->dptr, DARP | DERR,
                       "ARP_MSG_UPDATE_FROM_PKT: intf not found for port_id=%u — "
                       "ARP entry not updated\n", am->oif_ifindex);
                break;
            }
            /* The job may have been queued before the interface left the VRF, do not
             * bring back an entry which has just been purged */
            if (!dp_arp_iif_is_in_vrf(intf, vrf)) {
                tracer(dp_ctx->dptr, DARP,
                       "ARP_MSG_UPDATE_FROM_PKT: %s is not in VRF %s anymore — "
                       "ARP entry not updated\n", intf->if_name, vrf->vrf_name);
                break;
            }
            /* Build a minimal arp_hdr_t from the message fields. */
            arp_hdr_t fake_hdr;
            memset(&fake_hdr, 0, sizeof(fake_hdr));
            fake_hdr.src_ip = htonl(am->ip_addr);
            memcpy(fake_hdr.src_mac.mac, am->src_mac, 6);
            arp_table_update_from_arp_pkt(dp_ctx, vrf, vrf->arp_table,
                                            &fake_hdr, intf);
            break;
        }

        case ARP_MSG_DELETE:
            arp_entry_delete(dp_ctx, vrf, am->ip_addr, am->proto);
            break;

        default:
            break;
    }

    cp2dp_msg_free(dp_msg);
}

void
dp_flow_mgr_recv_flow_msg (dp_ctx_t *dp_ctx, dp_msg_t *dp_msg) {

    switch (dp_msg->opr_type) {

        case DP_CREATE:
            dp_flow_mgr_instantiate_flow (dp_ctx, dp_msg);
            break;

        case DP_DEL:
         
            break;

        case DP_UPDATE:
     
            break;

        default:
            break;
    }

    cp2dp_msg_free(dp_msg);
}

void 
cp2dp_task_handler  (event_dispatcher_t *ev_dis,  void *arg, uint32_t arg_size) {

    // This function is the task handler for the task submitted to the Data Path (DP)

    dp_msg_t *dp_msg = (dp_msg_t *)arg;
    dp_ctx_t *dp_ctx = (dp_ctx_t *)ev_dis->app_data;

    dp_uapi_trace_dp_msg (dp_ctx, dp_msg);

    switch (dp_msg->component_type) {

        case MAC_TABLE:
        case BD_MAC_TABLE:
            dp_mac_table_process_msg (dp_ctx, dp_msg);
            break;
        case PKT_BLOCK:
            np_recv_cp_pkt_block (dp_ctx, dp_msg);
            break;
        case FIB_TABLE:
            dp_fib_table_process_msg (dp_ctx, dp_msg);
            break;
        case VRF_TABLE:
            dp_vrf_table_process_msg (dp_ctx, dp_msg);
            break;
        case INTF_TABLE:
            dp_intf_table_process_msg(dp_ctx, dp_msg);
            break;
        case DP_GENERICS:
            dp_generic_process_msg(dp_ctx, dp_msg);
            break;
        case ARP_TABLE:
            dp_arp_table_process_msg(dp_ctx, dp_msg);
            break;
        case FLOW_UPDATES:
            dp_flow_mgr_recv_flow_msg (dp_ctx,  dp_msg);
            break;
            break;
        default:
            break;
    }
}
