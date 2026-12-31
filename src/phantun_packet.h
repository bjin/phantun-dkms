// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#ifndef PHANTUN_PACKET_H
#define PHANTUN_PACKET_H

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/uidgid.h>

struct dst_entry;
struct net;
struct nf_hook_state;
#define PHT_MAX_PACKET_LEN 1500U
#define PHT_V4_DEFAULT_TTL 64
#define PHT_V4_MAX_TCP_PAYLOAD_LEN                                                                 \
    (PHT_MAX_PACKET_LEN - sizeof(struct iphdr) - sizeof(struct tcphdr))
#define PHT_V4_MAX_UDP_PAYLOAD_LEN                                                                 \
    (PHT_MAX_PACKET_LEN - sizeof(struct iphdr) - sizeof(struct udphdr))
#define PHT_V6_DEFAULT_HOP_LIMIT 64
#define PHT_V6_MAX_TCP_PAYLOAD_LEN                                                                 \
    (PHT_MAX_PACKET_LEN - sizeof(struct ipv6hdr) - sizeof(struct tcphdr))
#define PHT_V6_MAX_UDP_PAYLOAD_LEN                                                                 \
    (PHT_MAX_PACKET_LEN - sizeof(struct ipv6hdr) - sizeof(struct udphdr))
/* As in the kernel's UDP GRO. TCP GRO merges more small segments than that, but
 * applications that enable UDP_GRO rely on this limit; wireguard-go fails.
 */
#define PHT_MAX_UDP_GRO_SEGS 64U
#define PHT_TCP_DEFAULT_WINDOW 0xffffU
#define PHT_TCP_WINDOW_SCALE 14U

#define PHT_TCP_FLAG_FIN 0x01U
#define PHT_TCP_FLAG_SYN 0x02U
#define PHT_TCP_FLAG_RST 0x04U
#define PHT_TCP_FLAG_PSH 0x08U
#define PHT_TCP_FLAG_ACK 0x10U
#define PHT_TCP_FLAG_URG 0x20U

struct pht_addr {
    u8 family;

    union {
        __be32 v4;
        struct in6_addr v6;
    };
};

static inline bool pht_addr_equal(const struct pht_addr *a, const struct pht_addr *b) {
    if (!a || !b || a->family != b->family)
        return false;

    switch (a->family) {
    case AF_INET:
        return a->v4 == b->v4;
    case AF_INET6:
        return !memcmp(&a->v6, &b->v6, sizeof(a->v6));
    default:
        return false;
    }
}

struct pht_endpoint_pair {
    struct pht_addr local_addr;
    struct pht_addr remote_addr;
    __be16 local_port;
    __be16 remote_port;
    int scope_ifindex;
};

static inline bool pht_endpoint_pair_equal(const struct pht_endpoint_pair *a,
                                           const struct pht_endpoint_pair *b) {
    return a && b && a->local_port == b->local_port && a->remote_port == b->remote_port &&
           a->scope_ifindex == b->scope_ifindex && pht_addr_equal(&a->local_addr, &b->local_addr) &&
           pht_addr_equal(&a->remote_addr, &b->remote_addr);
}

/*
 * Per-send transmit metadata captured at the interception point. These fields
 * are copied onto the generated fake-TCP skb and, where the kernel route lookup
 * consumes them, into pht_tx_route_key. priority stays per-skb policy state;
 * oif is only an explicit socket/device binding, not the resolved egress dev.
 * The packet helpers below require a non-NULL pointer; pht_tx_meta_init()
 * supplies the neutral defaults.
 */
struct pht_tx_meta {
    u32 mark;
    u32 priority;
    int oif;
    u8 v4_tos;
    u8 v6_priority;
    u8 v6_flow_lbl[3];
    kuid_t uid;
};

/*
 * Exact key for a fake-TCP route lookup. Keep this limited to flowi inputs:
 * endpoint identity, scope/oif fallback, mark, uid, IPv4 TOS, and IPv6
 * priority/flowlabel. skb->priority is applied to each emitted skb by
 * pht_tx_meta but is deliberately not a route-cache discriminator.
 * pht_tx_route_key_init() guarantees that both addresses in @ep share one
 * family, which also selects the union member.
 */
struct pht_tx_route_key {
    struct pht_endpoint_pair ep;
    u32 mark;
    int oif;
    kuid_t uid;

    union {
        u8 v4_tos;

        struct {
            u8 priority;
            u8 flow_lbl[3];
        } v6;
    };
};

/*
 * Fresh lookup result. The dst pointer owns the lookup reference until the
 * caller either attaches it to an skb or transfers it into a flow-owned cache.
 * IPv6 stores rt6_get_cookie() so dst_check() validates against the same
 * generation that produced the route; IPv4 uses cookie 0.
 */
struct pht_tx_route_result {
    struct dst_entry *dst;
    u32 cookie;
    int ifindex;
};

/*
 * Parsed L3/L4 view into an skb. Header pointers and payload offsets borrow
 * the skb's current linear/nonlinear data; callers must not keep this after
 * the skb is modified or freed. payload_offset/payload_len describe exactly
 * the bytes translated between UDP payload and fake-TCP payload. protocol is
 * IPPROTO_TCP or IPPROTO_UDP on success and selects the L4 header union.
 * Parsing may pull headers but leaves the transport-header position intact
 * so unowned packets can resume normal extension-header processing.
 */
struct pht_l4_view {
    u8 family;
    u8 protocol;

    union {
        struct iphdr *iph;
        struct ipv6hdr *ip6h;
    };

    union {
        struct tcphdr *tcp;
        struct udphdr *udp;
    };

    unsigned int ip_hdr_len;
    unsigned int l4_hdr_len;
    unsigned int payload_offset;
    unsigned int payload_len;
};

/* How many datagrams a GSO or ordinary @skb carries. */
static inline unsigned int pht_datagram_count(const struct sk_buff *skb,
                                              const struct pht_l4_view *view) {
    const unsigned int gso_size = skb_shinfo(skb)->gso_size;

    return gso_size ? DIV_ROUND_UP(view->payload_len, gso_size) : 1;
}

void pht_packet_init(void);
unsigned int pht_fake_tcp_max_payload_len(u8 family);
unsigned int pht_udp_max_payload_len(u8 family);
void pht_tx_meta_init(struct pht_tx_meta *meta);

int pht_tx_route_key_init(struct pht_tx_route_key *key, const struct pht_endpoint_pair *ep,
                          const struct pht_tx_meta *meta);
bool pht_tx_route_key_equal(const struct pht_tx_route_key *a, const struct pht_tx_route_key *b);
int pht_tx_fake_tcp_route(struct net *net, const struct pht_tx_route_key *key,
                          struct pht_tx_route_result *route);
int pht_tx_fake_tcp_with_dst(struct net *net, struct sk_buff *skb, u8 family,
                             struct dst_entry *dst);
bool pht_batch_can_become_fake_tcp(const struct sk_buff *skb, const struct pht_l4_view *view);
int pht_udp_to_fake_tcp(struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                        const struct pht_l4_view *view, u32 seq, u32 ack,
                        const struct pht_tx_meta *meta);

int pht_parse_ipv4_udp(struct sk_buff *skb, struct pht_l4_view *view);
int pht_parse_ipv4_transport(struct sk_buff *skb, struct pht_l4_view *view);
int pht_validate_ipv4_tcp_checksums(const struct sk_buff *skb, const struct pht_l4_view *view);
int pht_parse_ipv6_udp(struct sk_buff *skb, struct pht_l4_view *view);
int pht_parse_ipv6_transport(struct sk_buff *skb, struct pht_l4_view *view);
int pht_validate_ipv6_tcp_checksums(const struct sk_buff *skb, const struct pht_l4_view *view);

int pht_emit_fake_tcp(struct net *net, const struct pht_endpoint_pair *ep, u32 seq, u32 ack,
                      u8 flags, const void *payload, size_t payload_len,
                      const struct pht_tx_meta *meta, int *out_ifindex);
bool pht_batch_can_become_udp(const struct sk_buff *skb, const struct pht_l4_view *view);
int pht_deliver_fake_tcp_payload(struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                                 const struct pht_l4_view *view, const struct nf_hook_state *state,
                                 u32 reinject_mark);

#endif
