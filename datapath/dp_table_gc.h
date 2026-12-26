/*
 * =============================================================================
 * File: dp_table_gc.h
 * Description: Periodic GC scans for ARP and MAC table entries.
 * =============================================================================
 *
 * Replaces per-entry wheel-timer elements with two periodic timers on dp_ev_dis:
 *   - ARP : every DP_TABLE_SCAN_INTERVAL_SECS, walks all VRF ARP tables and deletes
 *     the entries idle for that long, or never used by the data path.
 *   - MAC : every DP_MAC_AGING_SCAN_INTERVAL_SECS, walks the VLAN MAC table and the
 *     MAC table of each BD, and deletes the learned MACs idle for DP_MAC_AGING_SECS.
 *     Static and control plane MACs do not age. The control plane is told about the
 *     BD MACs which are deleted.
 * ARP is not scanned at the MAC rate, a new entry would be deleted before its first use.
 *
 * Concurrency:
 *   - The scan callback runs exclusively on dp_ev_dis (single-writer).
 *   - last_used is written by forwarding threads via relaxed atomic stores;
 *     the scan reads it with __atomic_load_n(__ATOMIC_RELAXED).
 * =============================================================================
 */

#ifndef __DP_TABLE_GC_H__
#define __DP_TABLE_GC_H__

typedef struct dp_ctx_ dp_ctx_t;

/* A learned MAC is deleted when no frame came from it or was sent to it for this long.
 * The scan interval adds to it, so a MAC stays 300 to 330 seconds. */
#define DP_MAC_AGING_SECS                300
#define DP_MAC_AGING_SCAN_INTERVAL_SECS  30

/* ARP idle window: entries unused for this many seconds are deleted. */
#define DP_TABLE_SCAN_INTERVAL_SECS  (30 * 60)   /* 30 minutes */

/* Max entries collected for deletion at a time.
 * Stack-allocated; keep modest to avoid large stack frames. */
#define DP_TABLE_GC_MAX_BATCH  512

/* Register the scan timers on DP_TIMER(dp_ctx).  Call once after
 * the tables and wheel timer are initialised. */
void dp_table_gc_start(dp_ctx_t *dp_ctx);

/* Cancel the scan timers (call during dp_ctx teardown). */
void dp_table_gc_stop(dp_ctx_t *dp_ctx);

#endif /* __DP_TABLE_GC_H__ */
