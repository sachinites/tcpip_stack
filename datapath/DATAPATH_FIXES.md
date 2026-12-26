# Datapath concurrency and lifetime fixes

- **Branch:** `DCB`, changes on top of commit `8b1a8c57`
- **Date:** 2026-12-26
- **Not covered:** the flow manager (`datapath/flows`)

## Background

All datapath tables follow one rule: **only the `dp_ev_dis` thread writes them; packet threads only read, without locks.** Anything a packet thread may still be using is first unlinked, then freed after a grace period (2 s for table entries, 3 s for interfaces, 4 s for VRFs).

Most issues below are places where this rule was broken. In DPDK mode the poll threads run in parallel with `dp_ev_dis`, so the races can occur there. In socket mode received packets are processed on `dp_ev_dis` itself.

**Reproduced** tells how the issue was confirmed: "Yes" means the failure was triggered on the old code, "No" means it was found by reading the code.

## 1. FIB, interfaces and shared hash code

| # | Issue | Root cause | Fix | Reproduced |
|---|---|---|---|---|
| 1 | MPLS label lookup unsafe during route updates | Packet threads searched a `c-hashtable` with no lock while `dp_ev_dis` changed it | Two-level array indexed by label; atomic pointers, blocks never freed | No |
| 2 | VLAN interface lookup unsafe during VLAN changes | Same: unlocked `c-hashtable` | Array `vlan_intf_table[vlan_id]` with atomic load/store | No |
| 3 | Use-after-free on route or nexthop delete | Both were freed at once; the nexthop was freed before its slot in the route was cleared | Clear the slot first, free 2 s later | No |
| 4 | Hash tables fill up although nearly empty (ARP, MAC, ARP suppression) | In lock-free mode, `rte_hash_del_key()` does not give the key slot back | New `dp_hash_gc`: slots are reused by a later add, after at least 2 s | No |
| 5 | Use-after-free on ARP suppression delete | Entry freed at once while packet threads could be reading it | Freed after the grace period, together with its slot | No |
| 6 | Crash on an access port with no VLAN bound | `vlan_intf` was dereferenced without a NULL check while it can be unbound | Read once, check, drop the packet | No |

## 2. ARP and VRF

| # | Issue | Root cause | Fix | Reproduced |
|---|---|---|---|---|
| 7 | Full ARP table leaks entries or crashes | Return code of the hash add was ignored, or wrapped in `assert()` | Check it; the caller frees the entry on failure | No |
| 8 | Double free or leak while learning ARP (DPDK mode) | Packet threads wrote the ARP table directly from 9 places | They only look up, and post a job to `dp_ev_dis` if something changed | No |
| 9 | Use-after-free on VRF delete | The purger thread destroyed the ARP table with no grace period | Destroyed on `dp_ev_dis` after 4 s | No |
| 10 | `show arp` crashes after an attachment circuit (AC) is deleted | Entries kept a pointer (`oif`) to the freed AC | Purge its entries in `bd_del_ac()` | Yes |
| 11 | Same crash after an interface leaves its VRF | Purge ran only at free time, when `intf->vrf` was already NULL; late learn jobs put entries back | Purge at unbind; drop learn jobs if the interface has left the VRF | Yes |
| 12 | Packets were queued on unresolved ARP entries | Old pending-list design | Pending list removed. By design, packets that trigger ARP are dropped | Design change |

## 3. MAC, bridge domain and VXLAN

| # | Issue | Root cause | Fix | Reproduced |
|---|---|---|---|---|
| 13 | Frames dropped during a MAC move, or flooded wrongly | Nexthop list edited in place while being read; a move detached the old port before attaching the new one | Build a new list, swap it in atomically, free the old one later | Yes |
| 14 | Use-after-free when the nexthop list grows | `realloc()` can free the old array while it is being read | Same as 13 | No |
| 15 | Crash when an AC is removed from its bridge domain (BD) | `ac->bd_intf` was read several times and could turn NULL in between | Read once, check for NULL | No |
| 16 | Stale nexthops stay after EVPN replaces a learned MAC | The loop skipped the nexthop that detach had moved into the current slot | Loop fixed | Yes |
| 17 | Crash on an unknown MAC with tracing on | Trace line dereferenced a NULL entry | NULL check | Yes |
| 18 | Crash when a learn job runs after its BD is deleted | Handler did not check that the BD still exists | Check, drop the job | Yes |
| 19 | MACs learned in a BD never expire | The aging scan covered only the global table | Scan every BD too: 300 s limit, every 30 s. This limit also applies to VLAN MACs (30 minutes before) | No |
| 20 | EVPN keeps advertising an aged-out MAC | Notification was silently lost when the control-plane queue was full | Delete the MAC only once its notification is queued | Yes |
| 21 | VNI lookup can crash during updates | Readers took the mutex, the writer did not | The writer takes it too | No |
| 22 | VLAN-VNI mappings never removed | A VNI already set to 0 was passed where a VLAN ID was expected | Pass the VLAN ID | No |

## 4. Event dispatcher and CLI

| # | Issue | Root cause | Fix | Reproduced |
|---|---|---|---|---|
| 23 | Use-after-free or double free with synchronous jobs | The caller took "I woke up" as "the job finished" and freed a task still in use | The dispatcher owns the task; the caller waits on a separate object with a `done` flag | Yes |
| 24 | 10 s stall when a job is posted from the dispatcher's own thread | It waited for a job only it could run | Run the callback directly | Yes |
| 25 | CLI job may read freed arguments after a timeout | The job shared the CLI's TLV pointers | Each job gets its own copy | No |

**Rule for callers of `task_create_new_job_synchronous()`:** it returns `false` if the job was cancelled or did not finish within 10 s. After a timeout the job still runs later, so never pass it a pointer to memory that is released or reused on return.

## Testing

- The full program builds and links with ASAN and UBSAN.
- Stress tests against the real datapath code pass for ARP learning and purge, VRF delete, VNI lookup, MAC moves, flooding, AC removal and MAC aging.
- The dispatcher tests pass under ASAN and TSAN.
- The `show` commands for ARP, MAC, BD MAC and BD ARP suppression were run in the real CLI.
- **Not tested:** real NICs in DPDK mode, where most of these races would occur, and rows 1-6 have no dedicated test.

## Still open

- **Lost notifications:** when the control-plane queue is full, MAC learns and BD table clears can still be lost, so EVPN misses a MAC or keeps advertising a cleared one. This is now traced as an error.
- **ARP floods:** learn jobs have no rate limit, so a flood can back up `dp_ev_dis`.

## Building

The top-level `make` does not rebuild the libraries. Remove them first:

```
rm libs/libstd.a datapath/libdp.a && make
```
