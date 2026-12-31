// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#ifndef PHANTUN_STATS_H
#define PHANTUN_STATS_H

#include <linux/percpu.h>
#include <linux/types.h>

/* The only list of counters: X(sysfs file name, id). The file names under
 * /sys/module/phantun/stats/ are public and must not change.
 */
#define PHT_STAT_LIST(X)                                                                           \
    X(flows_created, PHT_STAT_FLOWS_CREATED)                                                       \
    X(flows_established, PHT_STAT_FLOWS_ESTABLISHED)                                               \
    X(flows_current, PHT_STAT_FLOWS_CURRENT)                                                       \
    X(half_open_rejected, PHT_STAT_HALF_OPEN_REJECTED)                                             \
    X(handshake_retries_exhausted, PHT_STAT_HANDSHAKE_RETRIES_EXHAUSTED)                           \
    X(established_liveness_timeouts, PHT_STAT_ESTABLISHED_LIVENESS_TIMEOUTS)                       \
    X(replacements_accepted, PHT_STAT_REPLACEMENTS_ACCEPTED)                                       \
    X(replacement_quarantine_dropped, PHT_STAT_REPLACEMENT_QUARANTINE_DROPPED)                     \
    X(replacement_protect_dropped, PHT_STAT_REPLACEMENT_PROTECT_DROPPED)                           \
    X(retired_evicted, PHT_STAT_RETIRED_EVICTED)                                                   \
    X(collisions_won, PHT_STAT_COLLISIONS_WON)                                                     \
    X(collisions_lost, PHT_STAT_COLLISIONS_LOST)                                                   \
    X(request_payloads_injected, PHT_STAT_REQUEST_PAYLOADS_INJECTED)                               \
    X(response_payloads_injected, PHT_STAT_RESPONSE_PAYLOADS_INJECTED)                             \
    X(shaping_payloads_dropped, PHT_STAT_SHAPING_PAYLOADS_DROPPED)                                 \
    X(rst_sent, PHT_STAT_RST_SENT)                                                                 \
    X(idle_acks_suppressed, PHT_STAT_IDLE_ACKS_SUPPRESSED)                                         \
    X(route_cache_hits, PHT_STAT_ROUTE_CACHE_HITS)                                                 \
    X(route_cache_misses, PHT_STAT_ROUTE_CACHE_MISSES)                                             \
    X(udp_packets_queued, PHT_STAT_UDP_PACKETS_QUEUED)                                             \
    X(udp_packets_dropped, PHT_STAT_UDP_PACKETS_DROPPED)                                           \
    X(udp_queue_full_dropped, PHT_STAT_UDP_QUEUE_FULL_DROPPED)                                     \
    X(udp_raw_inbound_dropped, PHT_STAT_UDP_RAW_INBOUND_DROPPED)                                   \
    X(udp_translation_failed_dropped, PHT_STAT_UDP_TRANSLATION_FAILED_DROPPED)                     \
    X(udp_reinject_failed_dropped, PHT_STAT_UDP_REINJECT_FAILED_DROPPED)                           \
    X(tcp_protocol_rejected, PHT_STAT_TCP_PROTOCOL_REJECTED)                                       \
    X(tcp_misaligned_syn_rejected, PHT_STAT_TCP_MISALIGNED_SYN_REJECTED)                           \
    X(tcp_unknown_tuple_rejected, PHT_STAT_TCP_UNKNOWN_TUPLE_REJECTED)                             \
    X(bad_checksum_dropped, PHT_STAT_BAD_CHECKSUM_DROPPED)                                         \
    X(oversized_payloads_dropped, PHT_STAT_OVERSIZED_PAYLOADS_DROPPED)

#define PHT_STAT_ENUM_ENTRY(_name, _id) _id,

enum pht_stat_id {
    PHT_STAT_LIST(PHT_STAT_ENUM_ENTRY) /* one "id," per counter */
    PHT_STAT_COUNT,
};

#undef PHT_STAT_ENUM_ENTRY

DECLARE_PER_CPU(s64[PHT_STAT_COUNT], pht_stats);

static inline void pht_stats_inc(enum pht_stat_id id) { this_cpu_inc(pht_stats[id]); }

static inline void pht_stats_add(enum pht_stat_id id, unsigned int count) {
    this_cpu_add(pht_stats[id], count);
}

static inline void pht_stats_dec(enum pht_stat_id id) { this_cpu_dec(pht_stats[id]); }

void pht_stats_reset(void);
int pht_stats_init_sysfs(void);
void pht_stats_exit_sysfs(void);

#endif
