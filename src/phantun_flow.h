// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#ifndef PHANTUN_FLOW_H
#define PHANTUN_FLOW_H

#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/refcount.h>
#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/timer.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "phantun.h"
#include "phantun_packet.h"

#define PHT_FLOW_BUCKETS 256U
#define PHT_FLOW_GC_INTERVAL_SEC 30U

/* Role is per flow generation, not per node. */
enum pht_flow_role {
    /* Local outbound UDP created the flow and emitted the opening SYN. */
    PHT_FLOW_ROLE_INITIATOR = 0,
    /* Inbound bare SYN created the flow and this host answered with SYN|ACK. */
    PHT_FLOW_ROLE_RESPONDER,
};

/* Admission charge origin survives role changes during simultaneous open. */
enum pht_half_open_origin {
    PHT_HALF_OPEN_NONE = 0,
    PHT_HALF_OPEN_LOCAL,
    PHT_HALF_OPEN_REMOTE,
};

enum pht_flow_state {
    /* Local SYN sent; waiting for a valid SYN|ACK or a tie-break SYN collision. */
    PHT_FLOW_STATE_SYN_SENT = 0,
    /* Remote bare SYN accepted; SYN|ACK sent; waiting for the final ACK. */
    PHT_FLOW_STATE_SYN_RCVD,
    /* Three-way handshake complete; UDP <-> fake-TCP translation is live. */
    PHT_FLOW_STATE_ESTABLISHED,
    /* Terminal state. Normally unhashed immediately; hashed only as an
     * allocation-failure fallback preserving previous-generation sequence
     * metadata until atomic replacement or GC.
     */
    PHT_FLOW_STATE_DEAD,
};

enum pht_flow_complete_result {
    PHT_FLOW_COMPLETE_WON = 0,
    PHT_FLOW_COMPLETE_ALREADY_ESTABLISHED,
    PHT_FLOW_COMPLETE_STALE,
};

enum pht_flow_queue_result {
    PHT_FLOW_QUEUE_QUEUED,
    PHT_FLOW_QUEUE_FULL,
    PHT_FLOW_QUEUE_RETRY,
};

/* Packets a flow generates for itself, as opposed to translated UDP payloads.
 * pht_flow_send_control() maps each kind to its header fields.
 */
enum pht_control_kind {
    /* Timer-driven SYN or SYN|ACK, chosen by the current half-open state. */
    PHT_CONTROL_HANDSHAKE_RETRY,
    PHT_CONTROL_SYNACK,
    PHT_CONTROL_HANDSHAKE_REQUEST,
    PHT_CONTROL_HANDSHAKE_RESPONSE,
    PHT_CONTROL_IDLE_ACK,
    /* The same packet as an idle ACK, but a probe is not flow activity. */
    PHT_CONTROL_KEEPALIVE,
    /* An established payload could not be sent locally. */
    PHT_CONTROL_SEND_FAILURE_RST,
    /* Retry exhaustion, liveness timeout or table destruction. */
    PHT_CONTROL_TEARDOWN_RST,
};

struct pht_flow_handshake_complete_args {
    enum pht_flow_state expected_state;
    u32 peer_syn_next;
    u32 remote_payload_seq;
    size_t remote_payload_len;
    size_t local_control_len;
    bool reserve_one_shot_shaping_rx;
};

/* Flow identity is already local-oriented at packet boundaries: local is this
 * host/netns and remote is the peer, independent of packet direction.
 */

struct net;
struct pht_flow_table;

/* Single-entry route cache for established payload sends. Protected by the
 * owning flow lock. The cache is empty while @dst is NULL; otherwise it owns
 * one reference and @key/@cookie identify the route generation that produced it.
 */
struct pht_flow_tx_dst_cache {
    struct dst_entry *dst;
    struct pht_tx_route_key key;
    u32 cookie;
    int ifindex;
};

/* Sequence windows of an ESTABLISHED generation displaced by a replacement
 * bare SYN; the new generation quarantines them.
 */
struct pht_prev_generation {
    u32 local_seq_start;
    u32 local_seq_end;
    u32 remote_seq_start;
    u32 remote_seq_end;
};

struct pht_flow {
    refcount_t refs;
    /*
     * lock protects mutable protocol state: state/seq/ack tracking, rolling
     * sequence-window lower edges, persistent local-outbound transmit policy
     * metadata, the per-generation fake-TCP dst cache, quarantine/reserved
     * shaping flags, replacement-protection deadline, the one-skb queue, retry
     * counters, timestamps, and retransmit bookkeeping.
     *
     * It does not protect refs, hash/list membership, the timer object itself,
     * or immutable identity/config fields set at create time.
     */
    spinlock_t lock;
    /* Serializes established-state transmit so flow->seq reservation and
     * rollback happen in wire order. This supplements, not replaces, @lock.
     */
    spinlock_t tx_lock;
    /* hnode owns the table reference while hashed. gc_node is process-context
     * teardown owned by the GC/destroy path. keepalive_node carries a temporary
     * ref while GC drops bucket locks to transmit. finalize_node transfers the
     * table reference to process context for blocking timer shutdown.
     */
    struct hlist_node hnode;
    struct list_head gc_node;
    struct list_head keepalive_node;
    struct list_head finalize_node;
    struct timer_list retransmit_timer;
    struct pht_flow_table *table;
    struct pht_endpoint_pair endpoints;
    enum pht_flow_role role;
    enum pht_flow_state state;
    u32 seq;
    u32 ack;
    u32 local_isn;
    /* Next remote sequence immediately after the peer's opening SYN. */
    u32 peer_syn_next;
    /* Rolling lower edges used only by quarantine/current-generation packet
     * classification. They intentionally do not recompute from local_isn or
     * peer_syn_next: modulo distance to those fixed starts becomes ambiguous
     * after a full u32 wrap. Keep these close enough to seq/ack that every
     * signed TCP sequence comparison spans less than half of the sequence
     * space.
     */
    u32 local_seq_window_start;
    u32 remote_seq_window_start;
    /* Cached local transmit policy context for synthetic fake-TCP packets that
     * have no current outbound UDP skb to copy from (retransmits, keepalives,
     * local teardown RSTs, and control payloads). This is not generic per-flow
     * packet metadata: only local outbound UDP metadata may be stored here.
     * Inbound fake-TCP metadata is reply-scoped and must not be persisted.
     */
    struct pht_tx_meta local_tx_meta;
    /* Established payload fake-TCP route cache for this live generation.
     * Low-rate control packets always use fresh uncached route lookup.
     */
    struct pht_flow_tx_dst_cache tx_dst_cache;
    /* Valid only while quarantine_prev_active. Used only to absorb delayed
     * packets after ESTABLISHED accepts a replacement bare SYN.
     */
    struct pht_prev_generation quarantine_prev;
    /* Bounded one-skb queue used only while a flow is half-open. */
    struct sk_buff *queued_skb;
    /* Valid only while queued_skb != NULL. Publish the skb and its metadata
     * together under flow->lock; an empty queue's metadata is not transmit policy.
     */
    struct pht_tx_meta queued_tx_meta;
    unsigned int retries_done;
    unsigned int max_retries;
    unsigned long last_activity_jiffies;
    unsigned long last_inbound_jiffies;
    /* Periodic probe deadline, independent of RX and ordinary/control TX.
     * Failed probes reserve an interval; 64 bits survive 32-bit jiffies wraps.
     */
    u64 next_probe_jiffies;
    /* 64-bit so an expired ACK-suppression marker can never become recent
     * again when 32-bit jiffies wraps on long-lived receive-heavy flows.
     */
    u64 last_established_payload_tx_jiffies;
    unsigned long quarantine_until_jiffies;
    unsigned long replacement_protect_until_jiffies;
    /* Last successful routed egress device toward the remote peer. Used only
     * for best-effort invalidation when that device goes away.
     */
    int egress_ifindex;
    /* A pending one-shot slot suppresses at most one payload candidate per
     * direction/generation. Consumption clears it regardless of later progress.
     * opening_rx_* marks the winning final ACK's payload so stale SYN_RCVD
     * snapshots cannot reinject it while the winner finalizes it; ordinary
     * established application duplicates remain deliverable.
     */
    u32 one_shot_shaping_rx_seq;
    u32 opening_rx_seq_start;
    u32 opening_rx_seq_end;
    bool one_shot_shaping_rx_pending;
    bool opening_rx_payload_claimed;
    bool retransmit_armed;
    bool quarantine_prev_active;
    bool replacement_protect_active;
    /* Protected by table->half_open_lock, not inferred from state or role. */
    enum pht_half_open_origin half_open_origin;
    /* Protected by @lock. Set by teardown paths that owe the peer a best-effort
     * RST and consumed once by finalization, before it drops the table-owned
     * reference. Never cleared elsewhere: paths racing to unhash the same flow
     * must not lose another path's request.
     */
    bool finalize_send_rst;
};

struct pht_flow_bucket {
    spinlock_t lock;
    struct hlist_head head;
    /* Same bucket lock protects bounded previous-generation sequence records
     * used only for local reopen ISN selection after terminal teardown.
     */
    struct hlist_head retired_head;
};

struct pht_flow_table {
    struct pht_flow_bucket buckets[PHT_FLOW_BUCKETS];
    struct delayed_work gc_work;
    /* Packet hooks detach by unhashing immediately, then queue the former
     * table reference here so timer_shutdown_sync() runs only from workqueue
     * context.
     */
    struct work_struct finalize_work;
    struct list_head finalize_list;
    spinlock_t finalize_lock;
    unsigned long keepalive_interval_jiffies;
    unsigned long liveness_timeout_jiffies;
    unsigned long idle_ack_suppression_window_jiffies;
    unsigned long hard_idle_timeout_jiffies;
    unsigned long handshake_timeout_jiffies;
    unsigned long replacement_protect_jiffies;
    unsigned long gc_interval_jiffies;
    unsigned int handshake_retries;
    unsigned int half_open_limit;
    unsigned int half_open_current;
    unsigned int half_open_remote_limit;
    unsigned int half_open_remote_current;
    /* Per-table jhash seed keeps bucket selection stable for one table instance
     * while preventing a fixed, attacker-known collision set across netns or
     * module reloads.
     */
    u32 hash_seed;
    /* Per-netns cookie used as a private reinjection mark in shared skb->mark
     * space. The random high-bit value avoids common low firewall marks but
     * cannot prevent collisions. A matching mark is cleared on any packet,
     * but only UDP receives the reinjection exemption; TCP is still classified.
     */
    u32 reinject_mark;
    /* Serializes total/remote admission and token release/transfer. Lock order
     * is bucket -> flow -> admission; established flows carry no charge.
     */
    spinlock_t half_open_lock;
    struct net *net;
    /* Immutable and outlives the table. */
    const struct phantun_config *cfg;
};

bool pht_flow_state_is_half_open(enum pht_flow_state state);

int pht_flow_table_init(struct pht_flow_table *table, struct net *net,
                        const struct phantun_config *cfg);
void pht_flow_table_destroy(struct pht_flow_table *table);

struct pht_flow *pht_flow_lookup(struct pht_flow_table *table, const struct pht_endpoint_pair *ep);
struct pht_flow *pht_flow_create(struct pht_flow_table *table, const struct pht_endpoint_pair *ep,
                                 enum pht_flow_role role, enum pht_flow_state state);
int pht_flow_insert(struct pht_flow_table *table, struct pht_flow *flow);
bool pht_flow_lookup_retired_seq(struct pht_flow_table *table, const struct pht_endpoint_pair *ep,
                                 u32 *prev_seq);
int pht_flow_replace_dead(struct pht_flow_table *table, struct pht_flow *dead_flow,
                          struct pht_flow *new_flow);
/* Atomically yield a local SYN_SENT initiator to an unpublished SYN_RCVD
 * responder on the same tuple/table. @new_flow must have an empty queue and no
 * admission charge or timer. Caller retains both references on every outcome.
 * Success transfers the local charge, queue+metadata and local transmit policy,
 * then starts a full responder retry/lifetime budget. Finalization owns the old
 * table reference and drains any in-flight retry callback.
 * -EAGAIN means old state/ownership changed; failure leaves the old flow intact.
 */
int pht_flow_yield_initiator(struct pht_flow_table *table, struct pht_flow *old_flow,
                             struct pht_flow *new_flow);
/* Both end a generation. pht_flow_retire() remembers its last local sequence,
 * so that a local reopen of the tuple picks an ISN away from it.
 * pht_flow_discard() remembers nothing; it is for an opening packet that could
 * not be sent and for a generation displaced by the peer's new SYN.
 */
void pht_flow_retire(struct pht_flow *flow);
void pht_flow_discard(struct pht_flow *flow);

void pht_flow_get(struct pht_flow *flow);
void pht_flow_put(struct pht_flow *flow);
/* Send the payload of the UDP packet described by @view as fake TCP. Consumes @skb. */
int pht_flow_emit_established_payload(struct pht_flow *flow, const struct pht_endpoint_pair *ep,
                                      u32 seq, u32 ack, struct sk_buff *skb,
                                      const struct pht_l4_view *view,
                                      const struct pht_tx_meta *meta, int *out_ifindex);
void pht_flow_touch_inbound(struct pht_flow *flow);

/* Caller holds flow->lock; both liveness clocks describe the same RX event. */
static inline void pht_flow_touch_inbound_locked(struct pht_flow *flow) {
    unsigned long now = jiffies;

    lockdep_assert_held(&flow->lock);
    flow->last_inbound_jiffies = now;
    flow->last_activity_jiffies = now;
}

void pht_flow_set_egress_ifindex(struct pht_flow *flow, int ifindex);
/* Send one control packet; the caller holds a flow reference but no flow lock.
 * @meta, when set, comes from the inbound fake-TCP packet being answered: it
 * applies to this packet only and is never persisted in the flow. NULL selects
 * the flow's cached local_tx_meta.
 */
int pht_flow_send_control(struct pht_flow *flow, enum pht_control_kind kind,
                          const struct pht_tx_meta *meta);
enum pht_flow_queue_result pht_flow_queue_half_open_skb(struct pht_flow *flow, struct sk_buff *skb,
                                                        const struct pht_tx_meta *meta);
void pht_flow_set_queued_skb(struct pht_flow *flow, struct sk_buff *skb,
                             const struct pht_tx_meta *meta);
/* Transfer the packet and its metadata; initialize @meta even for an empty queue. */
struct sk_buff *pht_flow_take_queued_skb(struct pht_flow *flow, struct pht_tx_meta *meta);
enum pht_flow_complete_result
pht_flow_complete_handshake(struct pht_flow *flow,
                            const struct pht_flow_handshake_complete_args *args,
                            bool *drop_open_payload);
void pht_flow_arm_retransmit(struct pht_flow *flow);
void pht_flow_cancel_retransmit(struct pht_flow *flow);
unsigned int pht_flow_invalidate_egress_ifindex(struct pht_flow_table *table, int ifindex);
unsigned int pht_flow_invalidate_local_addr(struct pht_flow_table *table,
                                            const struct pht_addr *addr);

#endif
