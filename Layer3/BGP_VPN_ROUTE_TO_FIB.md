# From BGP to the FIB: how received L3VPN and EVPN routes are installed

This document follows a route from the moment GoBGP hands it to a node until the
datapath can forward with it. It covers:

- **L3VPN** (VPNv4) routes, which end up in a customer VRF, e.g. `red.inet.0`
- **EVPN Type-5** (IP prefix) routes, which also end up in a customer VRF
- **EVPN Type-2** (MAC/IP) and **Type-3** (IMET) routes, which end up in a MAC VRF, e.g. `red.mac.10`

It describes the receive side only. Line numbers were correct when this was
written; if one has drifted, search for the function name.

## 1. The short version

1. A watcher thread receives best paths and withdrawals from GoBGP and queues them to the control-plane (CP) thread.
2. The CP stores each route in a per-address-family **BGP Global RIB**.
3. The route's **Route Target (RT)** selects the VRFs or EVPN instances that import it.
4. It is installed in the **RTM** (routing table) of each one. Its nexthop is the remote PE, so it is an *indirect* nexthop.
5. The RTM **resolves** the remote PE through `0.inet.3`, which supplies the outgoing interface, gateway and transport labels. Until that succeeds the route stays in the RTM and is not sent to the datapath.
6. The resolved route is sent to the datapath (DP) thread, which programs the **VRF FIB** or the **bridge-domain MAC table**.

| Route | Imported by | Routing table | Forwarding table |
|---|---|---|---|
| VPNv4 | VRF `import-rt` | `<vrf>.inet.0` | FIB `<vrf>.inet` |
| EVPN Type-5 | VRF `import-rt` | `<vrf>.inet.0` | FIB `<vrf>.inet` |
| EVPN Type-2 | EVPN instance `import-rt` | `type2_rib`, then `<vrf>.mac.<bd-id>` | BD MAC table |
| EVPN Type-3 | EVPN instance `import-rt` | `type3_rib`, then `<vrf>.mac.<bd-id>` as `ff:ff:ff:ff:ff:ff` | BD MAC table (flood entry) |

### Terms

| Term | Meaning |
|---|---|
| RTM | One routing table instance, named `<vrf>.<inet\|inet6\|mpls\|mac>.<id>`. The default VRF is named `0`. |
| INH | Indirect nexthop. Here, the remote PE's address. |
| DNH | Direct nexthop: outgoing interface, gateway and transport labels. |
| `0.inet.3` | Table of MPLS transport routes (LDP, SR), used to resolve INHs. |
| PPT-DB | Presentation DB: what an RTM has already advertised, used to work out what changed. |
| BD | Bridge domain. |

## 2. Flowchart

```mermaid
flowchart TD
    G["GoBGP daemon<br/>best path or withdrawal"] -->|"gRPC WatchEvent"| W

    subgraph T1["BGP watcher thread"]
        W["bgp_monitor_dispatch<br/>match AFI/SAFI"] --> Q["bgp_monitor_recv_global_rib_cbk<br/>enqueue on bgp_route_pkt_q"]
    end

    Q --> U

    subgraph T2["Control-plane thread"]
        U["bgp_global_rib_route_update<br/>store in Global RIB"] --> AF{"Address family?"}

        AF -->|"VPNv4"| V4["bgp_global_rib_export_vpnv4_route_cb"]
        AF -->|"EVPN"| EV{"Route type?"}

        EV -->|"Type-5"| T5["bgp_global_rib_export_evpn_type5_route_cb"]
        EV -->|"Type-2 / Type-3"| RTE{"RT matches<br/>EVPN instance?"}

        V4 --> RTV{"RT matches<br/>VRF import-rt?"}
        T5 --> RTV

        RTV -->|"no"| X1["Kept in Global RIB only"]
        RTE -->|"no"| X1

        RTV -->|"yes"| L3R["RTM: vrf.inet.0"]
        RTE -->|"yes, Type-2"| M2["type2_rib<br/>mobility check"]
        RTE -->|"yes, Type-3"| M3["type3_rib<br/>broadcast MAC"]
        M2 --> L2R["RTM: vrf.mac.bd-id"]
        M3 --> L2R

        L3R --> RES{"Remote PE resolved<br/>in 0.inet.3?"}
        L2R --> RES

        RES -->|"no"| UNR["Wait on unresolvable_paths<br/>not sent to datapath"]
        UNR -->|"transport route appears"| RES
        RES -->|"yes"| PPT["Presentation<br/>diff against PPT-DB"]

        PPT -->|"IPv4 route"| F3["rtm_fib_update<br/>VPN label + transport labels"]
        PPT -->|"MAC route"| F2["rtm_l2_fib_update<br/>EVPN label + transport labels"]
    end

    F3 -->|"async message"| D3
    F2 -->|"async message"| D2

    subgraph T3["Datapath thread"]
        D3["dp_fib_table_process_msg"] --> FIB[("VRF FIB<br/>vrf.inet")]
        D2["dp_mac_table_process_msg"] --> MAC[("BD MAC table")]
    end
```

Withdrawals take the same path. Each install becomes an uninstall, and the
presentation step emits deletes.

### Threads

| Thread | Work | Hands over through |
|---|---|---|
| BGP watcher (one pthread per node) | Reads the GoBGP stream | `bgp->bgp_route_pkt_q` |
| CP event dispatcher, `EV(node)` | Global RIB, import, RTM, resolution, presentation | `dp_uapi_submit_dp_msg()` |
| DP event dispatcher, `EV_DP(dp_ctx)` | FIB and MAC table writes | – |

All RIB and RTM work runs on the CP thread. Resolution and presentation run as
separate jobs on it, so a route does not reach the FIB in the same call that
installs it in the RTM.

## 3. Step by step

### 3.1 Enabling the address family

Nothing is received until a neighbor is configured with the address family
([bgp_cli.cpp](../Layer5/bgp_cli.cpp)):

| Command: `config <node> protocol bgp <as> neighbor <ip> ...` | Global RIB created | Import callback |
|---|---|---|
| `address-family ipv4-vpn` | `vpnv4_rib` (AFI 1, SAFI 128) | `bgp_global_rib_export_vpnv4_route_cb` |
| `address-family l2vpn-evpn` | `evpn_rib` (AFI 25, SAFI 70) | `bgp_global_rib_export_evpn_route_cb` |

This also starts the watcher thread if it is not already running.

"Export" in these names means *from the Global RIB into the VRFs*. In BGP terms
it is the import step.

### 3.2 Receiving from GoBGP

1. `bgp_monitor_thread_fn` ([bgp_route.cpp:948](../Layer5/bgp_route.cpp#L948)) keeps a `WatchEvent` stream open to the local GoBGP daemon and reconnects every 3 seconds if it drops. The first answer includes all existing best paths.
2. `WatchRoutes` / `FillRouteInfo` ([gobgp_grpc.cpp:1543](../Layer5/gobgp/gobgp-grpc/gobgp_grpc.cpp#L1543)) decode the nexthop, MED, local preference, labels, RT, mobility sequence and the raw NLRI bytes.
3. `bgp_monitor_dispatch` ([bgp_route.cpp:870](../Layer5/bgp_route.cpp#L870)) picks the subscription for the AFI/SAFI.
4. `bgp_monitor_recv_global_rib_cbk` ([bgp_global_rib.cpp:284](../Layer5/bgp_global_rib.cpp#L284)) copies the route and queues it to the CP thread. If the queue is full, the route is dropped and a FATAL trace is logged.

GoBGP has already run best-path selection, so the node receives only best paths.

### 3.3 Global RIB

`bgp_global_rib_route_update` ([bgp_global_rib.cpp:185](../Layer5/bgp_global_rib.cpp#L185))
adds the route to, or deletes it from, the RIB for its address family, and then
calls the import callback.

**The key is the route's identity, not the full NLRI.** The label travels inside
the NLRI, but the RFCs treat it as an attribute of the route.
`bgp_nlri_key_identity` ([bgp_nlri_key.cpp](../Layer5/bgp_rib/bgp_nlri_key.cpp))
derives the key:

| Route | Key | Left out | Reference |
|---|---|---|---|
| VPNv4 | RD, prefix | label | RFC 8277, 2.4 and 2.5 |
| EVPN Type-2 | RD, Ethernet tag, MAC, IP | label, ESI | RFC 7432, 7.2 |
| EVPN Type-5 | RD, Ethernet tag, prefix | label, ESI, gateway | RFC 9136, 3.1 |
| EVPN Type-3, IPv4 unicast | full NLRI | – | |

The full NLRI, with its label, is stored next to the attributes.

**When a known route arrives again with something changed**, `bgp_rib_route_add`
([bgp_rib.cpp](../Layer5/bgp_rib/bgp_rib.cpp)) uninstalls the old version using the
old label and attributes, then installs the new one. This step is needed because
GoBGP sends no withdrawal for the old version: the new path replaces it implicitly.
For example, when PE `R3` changes the label of `10.0.0.2/32` from 500 to 600:

```text
uninstall  10.0.0.2/32 -> PE 122.1.1.3, label 500
install    10.0.0.2/32 -> PE 122.1.1.3, label 600
```

An unchanged route is not uninstalled, so GoBGP replaying its table after a
reconnect does not disturb the FIB.

A route that no VRF wants still stays here, so it can be imported later without
asking GoBGP again. `bgp_global_rib_export_all` replays the RIB into one target when:

- a VRF is created, or its `import-rt` changes ([vrf_cli.cpp](../vrf/vrf_cli.cpp))
- a BD is attached to an EVPN instance ([evpn.cpp](../Layer2/Evpn/evpn.cpp))
- an EVPN instance's `import-rt` changes ([evpn_cli.cpp](../Layer2/Evpn/evpn_cli.cpp))

If no `import-rt` is configured, the default is `0:<vrf-id>` for a VRF and
`0:<bd-id>` for an EVPN instance.

### 3.4 Import: L3VPN (VPNv4)

`bgp_global_rib_export_vpnv4_route_cb` ([bgp_rib_vpnv4.cpp:461](../Layer5/bgp_rib/bgp_rib_vpnv4.cpp#L461)):

1. Ignores the route if the nexthop is empty or is this node's own router-id.
2. Decodes the NLRI into RD, prefix and VPN label.
3. Builds a nexthop template: indirect, protocol BGP / `BGP_VPN`, action FORWARD, metric = MED (0 if absent), gateway = remote PE/32, `vpn_label` = NLRI label.
4. For every customer VRF whose `import-rt` equals the route's RT, calls `cp_rtm_install_route()` on `<vrf>.inet.0`.

The RD only keeps routes unique in the Global RIB. It plays no part in choosing the VRF.

### 3.5 Import: EVPN

`bgp_global_rib_export_evpn_route_cb` ([bgp_rib_evpn.cpp:1087](../Layer5/bgp_rib/bgp_rib_evpn.cpp#L1087))
makes the same own-nexthop check and then branches on the route type.

**Type-5 (IP prefix)** is handled by `bgp_global_rib_export_evpn_type5_route_cb`
([bgp_rib_evpn.cpp:898](../Layer5/bgp_rib/bgp_rib_evpn.cpp#L898)). It behaves like
VPNv4: match the VRF `import-rt`, then install in `<vrf>.inet.0`, with
sub-protocol `BGP_EVPN`. From here on it is an ordinary IPv4 route.

**Type-2 and Type-3** match the `import-rt` of each EVPN instance, and
`bgp_evpn_install_to_mac_vrf` ([bgp_rib_evpn.cpp:1039](../Layer5/bgp_rib/bgp_rib_evpn.cpp#L1039))
hands them to the MAC VRF of the attached BD.

*Type-2*, `mac_vrf_evpn_route_type2_remote_import` ([mac_vrf.cpp:693](../vrf/mac_vrf.cpp#L693)),
looks up MAC + IP in `type2_rib`:

| Existing entry | Action |
|---|---|
| None | Store it, add the IP-to-MAC binding to the ARP suppression cache, install the MAC in the RTM |
| Local, received sequence ≤ local | Ignore: the host is still here |
| Local, received sequence higher | The host moved: withdraw the local route from BGP and install the remote one |
| Remote, received sequence ≤ existing | Ignore |
| Remote, received sequence higher | Update in place |

If the PE that owns the entry changes its route, the Global RIB has already removed
the old version (section 3.3), so the new one is stored as a fresh entry whatever
its sequence.

*Type-3*, `mac_vrf_evpn_route_type3_remote_import` ([mac_vrf.cpp:1071](../vrf/mac_vrf.cpp#L1071)),
stores the remote PE in `type3_rib` and adds it as a nexthop of
`ff:ff:ff:ff:ff:ff`. These nexthops form a **flood list**, not an ECMP group
(`RTM_INH_F_NO_ECMP`): every remote PE gets a copy of broadcast, unknown-unicast
and multicast traffic.

Both are installed in `<vrf>.mac.<bd-id>` as a /48 MAC prefix with action TUNNEL,
gateway = remote PE/32 and the EVPN label as `vpn_label`.

### 3.6 RTM install and best path

`rtm_install_route` ([rtm_priv_api.cpp:1324](../RTM/rtm_priv_api.cpp#L1324)) finds
or creates the route, adds the nexthop and reselects the active nexthops.

`rtm_nh_compare` ([rtm_nh.cpp:286](../RTM/rtm_nh.cpp#L286)) orders nexthops by
admin distance, then action, then metric (lowest wins). A tie gives ECMP.
`BGP_VPN` and `BGP_EVPN` both have admin distance 20.

### 3.7 Resolving the remote PE

When a nexthop becomes active, `rtm_nh_set_active`
([rtm_nh.cpp:381](../RTM/rtm_nh.cpp#L381)) tries to resolve it at once:

1. `rtm_get_resolver_rtm` ([rtm_resolution.cpp:1006](../RTM/rtm_resolution.cpp#L1006)) picks the table to search. For VPNv4 and EVPN with an IPv4 nexthop it is `0.inet.3`.
2. `rtm_get_resolver_route` ([rtm_resolution.cpp:889](../RTM/rtm_resolution.cpp#L889)) does a longest-prefix match on the remote PE. The route it finds must itself be resolved.
3. On success, that route's DNHs are copied under the INH. Several DNHs mean several transport paths to the same PE.
4. On failure, the INH goes on `rtm->unresolvable_paths`.

**If the transport route arrives later**, the change in `0.inet.3` triggers
`rtm_schedule_nh_resolution_worker_of_dependent_rtms`
([rtm_resolution.cpp:488](../RTM/rtm_resolution.cpp#L488)). It schedules
re-resolution of every customer `inet.0` table and every MAC VRF table, so BGP
and the IGP/LDP can converge in either order.

### 3.8 Presentation

`rtm_schedule_route_advertisement` ([rtm_presentation.cpp:1411](../RTM/rtm_presentation.cpp#L1411))
queues the route. `rtm_ppt_route_advertise`
([rtm_presentation.cpp:1005](../RTM/rtm_presentation.cpp#L1005)) then compares its
current (INH, DNH) pairs with the PPT-DB and emits only the differences, deletes
before adds.

`rtm_distribute_presentation_data` ([rtm_presentation.cpp:1284](../RTM/rtm_presentation.cpp#L1284))
sends each one on:

- **IPv4 route:** to `rtm_fib_update`, and to the distribution manager, which redistributes it to other protocols (e.g. ISIS towards the CE)
- **MAC route:** to `rtm_l2_fib_update` only

### 3.9 Building the forwarding entry

`rtm_fib_update` ([rtm_fib_interface.cpp:252](../RTM/rtm_fib_interface.cpp#L252))
and `rtm_l2_fib_update` ([rtm_fib_interface.cpp:367](../RTM/rtm_fib_interface.cpp#L367))
merge the two nexthops into one entry:

| Field | Taken from |
|---|---|
| Outgoing interface, gateway | DNH |
| Bottom label (S bit set) | INH `vpn_label`, pushed first |
| Labels above it | DNH transport labels |

Example with illustrative values: PE `R0` receives `10.0.0.2/32` from PE `R3`.

```text
BGP route      10.0.0.2/32   nexthop 122.1.1.3   VPN label 500    -> red.inet.0
Resolved by    122.1.1.3/32  in 0.inet.3: oif eth2, gateway 20.1.1.2, push 17003

FIB red.inet   10.0.0.2/32   oif eth2, gateway 20.1.1.2
                             labels: [ 17003 (top) | 500 (bottom, S=1) ]
```

Routes in `0.inet.3` itself are never downloaded to a FIB. They exist only to
resolve other routes.

### 3.10 Programming the datapath

The CP sends an asynchronous message and the DP thread applies it in
`cp2dp_task_handler` ([dp-prog-api.cpp:1311](../datapath/dp-program/dp-prog-api.cpp#L1311)):

| | L3VPN and EVPN Type-5 | EVPN Type-2 and Type-3 |
|---|---|---|
| CP sends with | [`cp2dp_fib_update`](../dpal/cp2dp.cpp#L460) | [`cp2dp_bd_mac_table_entry_add_mpls`](../dpal/cp2dp.cpp#L305) |
| DP handles in | [`dp_fib_table_process_msg`](../datapath/dp-program/dp-prog-api.cpp#L319) | [`dp_mac_table_process_msg`](../datapath/dp-program/dp-prog-api.cpp#L201) |
| DP writes with | [`fib_add_route`](../datapath/FIB/fib_route.cpp#L104) | `mac_table_entry_add` |
| Packets use it in | [`vpnv4_ingress_pe_encap_mpls`](../datapath/Layer3/L3vpn/vpnv4.cpp#L101) | [`l2_mpls_tunnel_forwarding`](../datapath/Layer2/MacNexthop/L2FwdObject.cpp#L110) |

A MAC learned from BGP replaces nexthops the datapath had learned for that MAC.

The egress PE's label lookup (`0.mpls.0`) is not part of this path. Each PE
installs those entries itself when it allocates a VPN or EVPN label.

## 4. Withdrawals

1. GoBGP sends the withdrawal. The Global RIB entry is found by route identity. Its **stored** label and attributes are used for the uninstall, because those in a withdrawal are missing or meaningless (RFC 8277, 2.4).
2. The import callback uninstalls the route from each matching VRF. For Type-2, a withdrawal is ignored if the entry was learned from another PE, or if it has an older mobility sequence than the entry.
3. `rtm_uninstall_route` ([rtm_priv_api.cpp:1526](../RTM/rtm_priv_api.cpp#L1526)) removes the nexthop, and removes the route once it has none left.
4. Presentation emits deletes, and the DP removes the FIB or MAC entry.

If only the transport route to the PE goes away, and no other route in
`0.inet.3` covers the PE, the BGP route stays in the RTM as unresolved and its
forwarding entry is removed.

## 5. Finding where a route got stuck

Check in this order and stop at the first place the route is missing. The
examples use node `R0`, VRF `red`, EVPN instance 1 and BD 10.

| # | Question | Command |
|---|---|---|
| 1 | Did GoBGP receive it? | `show R0 protocol bgp routes ipv4 vpn` or `... routes l2vpn-evpn <mac\|imet\|prefix>` |
| 2 | Is it in the Global RIB? | `show R0 protocol bgp global-rib ipv4-vpn` or `... l2vpn-evpn` |
| 3 | Was it imported? | `show R0 rtm red.inet.0` or `show R0 rtm red.mac.10` |
| 4 | For Type-2/3, did the MAC VRF accept it? | `show R0 protocol l2vpn evpn instance 1 mac-routes` or `imet-routes` |
| 5 | Is the PE resolved? | `show R0 rtm red.inet.0 unresolvable-routes` and `show R0 rtm 0.inet.3` |
| 6 | Was it advertised to the FIB? | `show R0 rtm red.inet.0 ppt-db` |
| 7 | Is it in the datapath? | `show R0 data-path fib red.inet` or `show R0 data-path bridge-domain 10 mac-address-table` |

| Missing at | Usual cause |
|---|---|
| 2 | Address family not enabled on the neighbor |
| 3 | RT does not match `import-rt`, or the nexthop is this node's own router-id |
| 4 | RT mismatch, no BD attached to the instance, or a lower mobility sequence |
| 5 | No LDP/SR route to the remote PE in `0.inet.3` |

A working L3VPN configuration is in [bgp_vpnv4.ut](../Layer5/bgp_vpnv4.ut).

## 6. Limitations to know about

These come from reading the code. They have not been reproduced on a running
topology.

- **Only one RT is used.** If a route carries several RTs, only the first is kept and matched ([gobgp_grpc.cpp](../Layer5/gobgp/gobgp-grpc/gobgp_grpc.cpp)).
- **No VPNv6.** There is no Global RIB for it, so only IPv4 L3VPN routes are imported.
- **An EVPN Type-5 default route is not imported.** A prefix length of 0 is rejected.
- **Type-2 MAC-only and MAC+IP routes share one MAC entry.** They are separate in `type2_rib` but map to the same RTM nexthop when they come from the same PE, so withdrawing one can remove the MAC while the other is still valid.
