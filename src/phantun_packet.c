// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#include <linux/bottom_half.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/jhash.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
#include <linux/random.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/uidgid.h>

#include <net/dst.h>
#include <net/dst_metadata.h>
#include <net/ip.h>
#include <net/route.h>
#include <net/tcp.h>
#if IS_ENABLED(CONFIG_IPV6)
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/ipv6.h>
#endif
#include <net/netfilter/nf_conntrack.h>

#include "phantun_compat.h" // IWYU pragma: keep
#include "phantun_packet.h"
#include "phantun_stats.h"

static u32 pht_tx_hash_seed __ro_after_init;

void __init pht_packet_init(void) { pht_tx_hash_seed = get_random_u32(); }

unsigned int pht_fake_tcp_max_payload_len(u8 family) {
    switch (family) {
    case AF_INET:
        return PHT_V4_MAX_TCP_PAYLOAD_LEN;
#if IS_ENABLED(CONFIG_IPV6)
    case AF_INET6:
        return PHT_V6_MAX_TCP_PAYLOAD_LEN;
#endif
    default:
        return 0;
    }
}

unsigned int pht_udp_max_payload_len(u8 family) {
    switch (family) {
    case AF_INET:
        return PHT_V4_MAX_UDP_PAYLOAD_LEN;
#if IS_ENABLED(CONFIG_IPV6)
    case AF_INET6:
        return PHT_V6_MAX_UDP_PAYLOAD_LEN;
#endif
    default:
        return 0;
    }
}

void pht_tx_meta_init(struct pht_tx_meta *meta) {
    memset(meta, 0, sizeof(*meta));
    meta->uid = GLOBAL_ROOT_UID;
}

int pht_tx_route_key_init(struct pht_tx_route_key *key, const struct pht_endpoint_pair *ep,
                          const struct pht_tx_meta *meta) {
    if (!key || !ep)
        return -EINVAL;
    if (ep->local_addr.family != ep->remote_addr.family)
        return -EINVAL;

    memset(key, 0, sizeof(*key));
    key->ep = *ep;
    key->mark = meta->mark;
    key->oif = meta->oif;
    key->uid = meta->uid;

    switch (ep->local_addr.family) {
    case AF_INET:
        key->v4_tos = meta->v4_tos;
        return 0;
#if IS_ENABLED(CONFIG_IPV6)
    case AF_INET6:
        key->v6.priority = meta->v6_priority;
        memcpy(key->v6.flow_lbl, meta->v6_flow_lbl, sizeof(key->v6.flow_lbl));
        return 0;
#endif
    default:
        return -EAFNOSUPPORT;
    }
}

bool pht_tx_route_key_equal(const struct pht_tx_route_key *a, const struct pht_tx_route_key *b) {
    if (!a || !b)
        return false;
    if (a->mark != b->mark || a->oif != b->oif || !uid_eq(a->uid, b->uid) ||
        !pht_endpoint_pair_equal(&a->ep, &b->ep))
        return false;

    switch (a->ep.local_addr.family) {
    case AF_INET:
        return a->v4_tos == b->v4_tos;
    case AF_INET6:
        return a->v6.priority == b->v6.priority &&
               !memcmp(a->v6.flow_lbl, b->v6.flow_lbl, sizeof(a->v6.flow_lbl));
    default:
        return false;
    }
}

static int pht_tx_fake_tcp_route_v4(struct net *net, const struct pht_tx_route_key *key,
                                    struct pht_tx_route_result *route) {
    struct flowi4 fl4;
    struct rtable *rt;

    if (!net || !key || !route || key->ep.local_addr.family != AF_INET)
        return -EINVAL;

    memset(route, 0, sizeof(*route));
    memset(&fl4, 0, sizeof(fl4));
    flowi4_init_output(&fl4, key->oif, key->mark, key->v4_tos, RT_SCOPE_UNIVERSE, IPPROTO_TCP, 0,
                       key->ep.remote_addr.v4, key->ep.local_addr.v4, key->ep.remote_port,
                       key->ep.local_port, key->uid);
    rt = ip_route_output_key(net, &fl4);
    if (IS_ERR(rt))
        return PTR_ERR(rt);

    route->dst = &rt->dst;
    route->cookie = 0;
    route->ifindex = rt->dst.dev ? rt->dst.dev->ifindex : 0;
    return 0;
}

#if IS_ENABLED(CONFIG_IPV6)
static __be32 pht_tx_route_key_v6_flowlabel(const struct pht_tx_route_key *key) {
    if (!key)
        return 0;

    return htonl(((u32)(key->v6.priority & 0x0f) << 24) | ((u32)key->v6.flow_lbl[0] << 16) |
                 ((u32)key->v6.flow_lbl[1] << 8) | key->v6.flow_lbl[2]) &
           IPV6_FLOWINFO_MASK;
}

static int pht_tx_fake_tcp_route_v6(struct net *net, const struct pht_tx_route_key *key,
                                    struct pht_tx_route_result *route) {
    struct flowi6 fl6;
    struct dst_entry *dst;
    int ret;

    if (!net || !key || !route || key->ep.local_addr.family != AF_INET6)
        return -EINVAL;

    memset(route, 0, sizeof(*route));
    memset(&fl6, 0, sizeof(fl6));
    fl6.flowi6_proto = IPPROTO_TCP;
    fl6.flowi6_oif = key->oif ? key->oif : key->ep.scope_ifindex;
    fl6.flowi6_mark = key->mark;
    fl6.flowi6_uid = key->uid;
    fl6.flowlabel = pht_tx_route_key_v6_flowlabel(key);
    fl6.daddr = key->ep.remote_addr.v6;
    fl6.saddr = key->ep.local_addr.v6;
    fl6.fl6_dport = key->ep.remote_port;
    fl6.fl6_sport = key->ep.local_port;

    dst = ip6_route_output(net, NULL, &fl6);
    ret = dst->error;
    if (ret) {
        dst_release(dst);
        return ret;
    }

    route->dst = dst;
    route->cookie = rt6_get_cookie(dst_rt6_info(dst));
    route->ifindex = dst->dev ? dst->dev->ifindex : 0;
    return 0;
}
#else
static int pht_tx_fake_tcp_route_v6(struct net *net, const struct pht_tx_route_key *key,
                                    struct pht_tx_route_result *route) {
    return -EAFNOSUPPORT;
}
#endif

int pht_tx_fake_tcp_route(struct net *net, const struct pht_tx_route_key *key,
                          struct pht_tx_route_result *route) {
    if (!key)
        return -EINVAL;

    switch (key->ep.local_addr.family) {
    case AF_INET:
        return pht_tx_fake_tcp_route_v4(net, key, route);
    case AF_INET6:
        return pht_tx_fake_tcp_route_v6(net, key, route);
    default:
        return -EAFNOSUPPORT;
    }
}

int pht_tx_fake_tcp_with_dst(struct net *net, struct sk_buff *skb, u8 family,
                             struct dst_entry *dst) {
    int ret;

    if (!net || !skb || !dst) {
        dst_release(dst);
        kfree_skb(skb);
        return -EINVAL;
    }

    nf_ct_set(skb, NULL, IP_CT_UNTRACKED);

    skb_dst_set(skb, dst);
    skb->dev = dst->dev;
    switch (family) {
    case AF_INET:
        skb->protocol = htons(ETH_P_IP);
        ret = ip_local_out(net, NULL, skb);
        return net_xmit_eval(ret);
#if IS_ENABLED(CONFIG_IPV6)
    case AF_INET6:
        skb->protocol = htons(ETH_P_IPV6);
        ret = ip6_local_out(net, NULL, skb);
        return net_xmit_eval(ret);
#endif
    default:
        kfree_skb(skb);
        return -EAFNOSUPPORT;
    }
}

/* L3 parsing supplies the final transport protocol and offset. Publish header
 * pointers only after every pull: pskb_may_pull() can relocate the skb head.
 * Do not move skb->transport_header while inspecting unowned traffic: IPv6
 * input still needs it to point at the next extension header after NF_ACCEPT.
 */
static int pht_parse_transport_l4(struct sk_buff *skb, struct pht_l4_view *view,
                                  unsigned int total_len) {
    unsigned int l4_len;

    if (total_len < view->ip_hdr_len)
        return -EINVAL;
    l4_len = total_len - view->ip_hdr_len;

    switch (view->protocol) {
    case IPPROTO_UDP: {
        struct udphdr *uh;
        unsigned int udp_len;

        if (l4_len < sizeof(*uh) || !pskb_may_pull(skb, view->ip_hdr_len + sizeof(*uh)))
            return -EINVAL;
        uh = (struct udphdr *)(skb_network_header(skb) + view->ip_hdr_len);
        udp_len = ntohs(uh->len);
        if (udp_len < sizeof(*uh) || udp_len > l4_len)
            return -EINVAL;
        view->udp = uh;
        view->l4_hdr_len = sizeof(*uh);
        view->payload_len = udp_len - sizeof(*uh);
        break;
    }
    case IPPROTO_TCP: {
        struct tcphdr *th;
        unsigned int tcp_len;

        if (l4_len < sizeof(*th) || !pskb_may_pull(skb, view->ip_hdr_len + sizeof(*th)))
            return -EINVAL;
        th = (struct tcphdr *)(skb_network_header(skb) + view->ip_hdr_len);
        tcp_len = th->doff * 4;
        if (tcp_len < sizeof(*th) || tcp_len > l4_len ||
            !pskb_may_pull(skb, view->ip_hdr_len + tcp_len))
            return -EINVAL;
        view->tcp = (struct tcphdr *)(skb_network_header(skb) + view->ip_hdr_len);
        view->l4_hdr_len = tcp_len;
        view->payload_len = l4_len - tcp_len;
        break;
    }
    default:
        return -EPROTO;
    }

    view->payload_offset = view->ip_hdr_len + view->l4_hdr_len;
    return 0;
}

/* required_protocol == 0 discovers TCP or UDP for the ingress dispatcher;
 * LOCAL_OUT requires UDP and rejects other protocols before pulling L4.
 */
static int pht_parse_ipv4_l4(struct sk_buff *skb, u8 required_protocol, struct pht_l4_view *view) {
    struct iphdr *iph;
    unsigned int total_len;
    int ret;

    if (!skb || !view)
        return -EINVAL;
    memset(view, 0, sizeof(*view));
    if (!pskb_may_pull(skb, sizeof(struct iphdr)))
        return -EINVAL;
    iph = ip_hdr(skb);
    if (!iph || iph->version != 4 || iph->ihl < 5)
        return -EINVAL;
    if (required_protocol && iph->protocol != required_protocol)
        return -EPROTO;
    if (iph->frag_off & htons(IP_MF | IP_OFFSET))
        return -EINVAL;
    total_len = ntohs(iph->tot_len);
    if (skb->len < total_len)
        return -EINVAL;

    view->family = AF_INET;
    view->protocol = iph->protocol;
    view->ip_hdr_len = iph->ihl * 4;
    ret = pht_parse_transport_l4(skb, view, total_len);
    if (ret)
        return ret;
    view->iph = ip_hdr(skb);
    return 0;
}

int pht_parse_ipv4_udp(struct sk_buff *skb, struct pht_l4_view *view) {
    return pht_parse_ipv4_l4(skb, IPPROTO_UDP, view);
}

int pht_parse_ipv4_transport(struct sk_buff *skb, struct pht_l4_view *view) {
    return pht_parse_ipv4_l4(skb, 0, view);
}

int pht_validate_ipv4_tcp_checksums(const struct sk_buff *skb, const struct pht_l4_view *view) {
    unsigned int ip_tot_len, tcp_len;
    __wsum csum;

    if (!skb || !view || !view->iph || !view->tcp)
        return -EINVAL;

    /*
     * Skip software TCP checksum verification if the stack/NIC has already
     * validated the checksum for this packet.
     *
     * CHECKSUM_PARTIAL is accepted here only for plain outer IPv4/TCP packets,
     * where the skb checksum state is known to refer to this TCP header.
     */
    if (skb_csum_unnecessary(skb) || skb->ip_summed == CHECKSUM_PARTIAL)
        return 0;

    ip_tot_len = ntohs(view->iph->tot_len);
    if (ip_tot_len < view->ip_hdr_len || ip_tot_len > skb->len) {
        pht_stats_inc(PHT_STAT_BAD_CHECKSUM_DROPPED);
        return -EBADMSG;
    }

    tcp_len = ip_tot_len - view->ip_hdr_len;
    csum = skb_checksum(skb, view->ip_hdr_len, tcp_len, 0);
    if (tcp_v4_check(tcp_len, view->iph->saddr, view->iph->daddr, csum)) {
        pht_stats_inc(PHT_STAT_BAD_CHECKSUM_DROPPED);
        return -EBADMSG;
    }
    return 0;
}

#if IS_ENABLED(CONFIG_IPV6)
static int pht_parse_ipv6_l4(struct sk_buff *skb, u8 required_protocol, struct pht_l4_view *view) {
    struct ipv6hdr *ip6h;
    unsigned int total_len;
    unsigned int offset = sizeof(struct ipv6hdr);
    unsigned short frag_off = 0;
    int flags = 0;
    int nexthdr;
    int ret;

    if (!skb || !view)
        return -EINVAL;
    memset(view, 0, sizeof(*view));
    if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
        return -EINVAL;
    ip6h = ipv6_hdr(skb);
    if (!ip6h || ip6h->version != 6)
        return -EINVAL;
    total_len = sizeof(*ip6h) + ntohs(ip6h->payload_len);
    if (skb->len < total_len)
        return -EINVAL;

    nexthdr = ip6h->nexthdr;
    if (nexthdr != IPPROTO_UDP && nexthdr != IPPROTO_TCP) {
        /* A zero input starts at the outer IPv6 header; a nonzero offset
         * asks ipv6_find_hdr() to parse an inner IPv6 header instead.
         * Discover UDP/TCP in one extension-header walk.
         */
        offset = 0;
        nexthdr = ipv6_find_hdr(skb, &offset, -1, &frag_off, &flags);
        if (nexthdr < 0)
            return nexthdr;
        if (flags & IP6_FH_F_FRAG)
            return -EINVAL;
    }
    if (required_protocol && nexthdr != required_protocol)
        return -EPROTO;
    if (offset < sizeof(*ip6h))
        return -EINVAL;

    view->family = AF_INET6;
    view->protocol = nexthdr;
    view->ip_hdr_len = offset;
    ret = pht_parse_transport_l4(skb, view, total_len);
    if (ret)
        return ret;
    view->ip6h = ipv6_hdr(skb);
    return 0;
}

int pht_parse_ipv6_udp(struct sk_buff *skb, struct pht_l4_view *view) {
    return pht_parse_ipv6_l4(skb, IPPROTO_UDP, view);
}

int pht_parse_ipv6_transport(struct sk_buff *skb, struct pht_l4_view *view) {
    return pht_parse_ipv6_l4(skb, 0, view);
}

int pht_validate_ipv6_tcp_checksums(const struct sk_buff *skb, const struct pht_l4_view *view) {
    unsigned int total_len, tcp_len;
    __wsum csum;

    if (!skb || !view || !view->ip6h || !view->tcp)
        return -EINVAL;

    if (skb_csum_unnecessary(skb) || skb->ip_summed == CHECKSUM_PARTIAL)
        return 0;

    total_len = sizeof(*view->ip6h) + ntohs(view->ip6h->payload_len);
    if (total_len < view->ip_hdr_len || total_len > skb->len) {
        pht_stats_inc(PHT_STAT_BAD_CHECKSUM_DROPPED);
        return -EBADMSG;
    }

    tcp_len = total_len - view->ip_hdr_len;
    csum = skb_checksum(skb, view->ip_hdr_len, tcp_len, 0);
    if (tcp_v6_check(tcp_len, &view->ip6h->saddr, &view->ip6h->daddr, csum)) {
        pht_stats_inc(PHT_STAT_BAD_CHECKSUM_DROPPED);
        return -EBADMSG;
    }
    return 0;
}
#else
int pht_parse_ipv6_udp(struct sk_buff *skb, struct pht_l4_view *view) { return -EAFNOSUPPORT; }

int pht_parse_ipv6_transport(struct sk_buff *skb, struct pht_l4_view *view) {
    return -EAFNOSUPPORT;
}

int pht_validate_ipv6_tcp_checksums(const struct sk_buff *skb, const struct pht_l4_view *view) {
    return -EAFNOSUPPORT;
}
#endif

static unsigned int pht_ip_hdr_len(u8 family) {
    return family == AF_INET6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
}

/* Write the IP header of a generated or translated packet whose network header
 * offset and length are set. @meta supplies the fields that a transmitted packet
 * takes from its context. The IPv4 header checksum is left at zero. Any family
 * other than AF_INET6 is laid out as IPv4.
 */
static void pht_write_ip_header(struct sk_buff *skb, u8 protocol, const struct pht_addr *saddr,
                                const struct pht_addr *daddr, const struct pht_tx_meta *meta) {
    struct iphdr *iph;

    if (saddr->family == AF_INET6) {
        struct ipv6hdr *ip6h = ipv6_hdr(skb);

        skb->protocol = htons(ETH_P_IPV6);
        memset(ip6h, 0, sizeof(*ip6h));
        ip6h->version = 6;
        ip6h->payload_len = htons(skb->len - sizeof(*ip6h));
        ip6h->nexthdr = protocol;
        ip6h->hop_limit = PHT_V6_DEFAULT_HOP_LIMIT;
        ip6h->saddr = saddr->v6;
        ip6h->daddr = daddr->v6;
        if (meta) {
            ip6h->priority = meta->v6_priority & 0x0f;
            memcpy(ip6h->flow_lbl, meta->v6_flow_lbl, sizeof(ip6h->flow_lbl));
        }
        return;
    }

    iph = ip_hdr(skb);
    skb->protocol = htons(ETH_P_IP);
    memset(iph, 0, sizeof(*iph));
    iph->version = 4;
    iph->ihl = sizeof(*iph) / 4;
    iph->tos = meta ? meta->v4_tos : 0;
    iph->ttl = PHT_V4_DEFAULT_TTL;
    iph->protocol = protocol;
    iph->frag_off = htons(IP_DF);
    iph->tot_len = htons(skb->len);
    iph->saddr = saddr->v4;
    iph->daddr = daddr->v4;
}

/* Add the generated packet's pseudo-header to @csum and fold the result. */
static __sum16 pht_pseudo_header_csum(const struct sk_buff *skb, u8 protocol, __wsum csum) {
    const unsigned int l4_len = skb->len - skb_transport_offset(skb);
    const struct iphdr *iph;

#if IS_ENABLED(CONFIG_IPV6)
    if (skb->protocol == htons(ETH_P_IPV6)) {
        const struct ipv6hdr *ip6h = ipv6_hdr(skb);

        return csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr, l4_len, protocol, csum);
    }
#endif
    iph = ip_hdr(skb);
    return csum_tcpudp_magic(iph->saddr, iph->daddr, l4_len, protocol, csum);
}

/* Leave the checksum at @check in the L4 header to the device or the stack's
 * software fallback.
 */
static void pht_set_partial_csum(struct sk_buff *skb, u8 protocol, __sum16 *check) {
    *check = ~pht_pseudo_header_csum(skb, protocol, 0);
    skb->ip_summed = CHECKSUM_PARTIAL;
    skb->csum_start = skb_transport_header(skb) - skb->head;
    skb->csum_offset = (unsigned char *)check - skb_transport_header(skb);
}

/* The hash that selects transmit queues and fair-queueing buckets. TCP packets
 * normally inherit it from their socket. Without one, the stack would dissect
 * every packet for it. All packets of a tuple have to share the hash, control
 * packets included, or they could overtake each other.
 */
static u32 pht_tx_hash(const struct pht_endpoint_pair *ep) {
    const u32 ports = ((u32)(__force u16)ep->local_port << 16) | (__force u16)ep->remote_port;
    const u32 seed = pht_tx_hash_seed;

#if IS_ENABLED(CONFIG_IPV6)
    if (ep->local_addr.family == AF_INET6)
        return jhash_3words(__ipv6_addr_jhash(&ep->local_addr.v6, seed),
                            __ipv6_addr_jhash(&ep->remote_addr.v6, seed), ports, seed);
#endif
    return jhash_3words((__force u32)ep->local_addr.v4, (__force u32)ep->remote_addr.v4, ports,
                        seed);
}

/* Write the headers of a fake-TCP packet at skb->data, in front of its payload,
 * and apply the transmit metadata. ip_local_out() computes the IPv4 header
 * checksum.
 */
static void pht_write_fake_tcp_headers(struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                                       u32 seq, u32 ack, u8 flags, unsigned int tcp_hdr_len,
                                       const struct pht_tx_meta *meta) {
    struct tcphdr *th;

    skb_reset_mac_header(skb);
    skb_reset_network_header(skb);
    skb_set_transport_header(skb, pht_ip_hdr_len(ep->local_addr.family));
    pht_write_ip_header(skb, IPPROTO_TCP, &ep->local_addr, &ep->remote_addr, meta);

    th = tcp_hdr(skb);
    memset(th, 0, sizeof(*th));
    th->source = ep->local_port;
    th->dest = ep->remote_port;
    th->seq = htonl(seq);
    th->ack_seq = htonl(ack);
    th->doff = tcp_hdr_len / 4;
    th->window = htons(PHT_TCP_DEFAULT_WINDOW);
    th->fin = !!(flags & PHT_TCP_FLAG_FIN);
    th->syn = !!(flags & PHT_TCP_FLAG_SYN);
    th->rst = !!(flags & PHT_TCP_FLAG_RST);
    th->psh = !!(flags & PHT_TCP_FLAG_PSH);
    th->ack = !!(flags & PHT_TCP_FLAG_ACK);
    th->urg = !!(flags & PHT_TCP_FLAG_URG);
    pht_set_partial_csum(skb, IPPROTO_TCP, &th->check);

    skb->mark = meta->mark;
    skb->priority = meta->priority;
    __skb_set_sw_hash(skb, pht_tx_hash(ep), true);
}

/* Consumes @skb. */
static int pht_tx_fake_tcp(struct net *net, struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                           const struct pht_tx_meta *meta, int *out_ifindex) {
    struct pht_tx_route_key key;
    struct pht_tx_route_result route;
    int ret;

    if (out_ifindex)
        *out_ifindex = 0;

    ret = pht_tx_route_key_init(&key, ep, meta);
    if (!ret)
        ret = pht_tx_fake_tcp_route(net, &key, &route);
    if (ret) {
        kfree_skb(skb);
        return ret;
    }

    if (out_ifindex)
        *out_ifindex = route.ifindex;
    return pht_tx_fake_tcp_with_dst(net, skb, ep->local_addr.family, route.dst);
}

int pht_emit_fake_tcp(struct net *net, const struct pht_endpoint_pair *ep, u32 seq, u32 ack,
                      u8 flags, const void *payload, size_t payload_len,
                      const struct pht_tx_meta *meta, int *out_ifindex) {
    static const u8 wscale_option[] = {TCPOPT_NOP, TCPOPT_WINDOW, TCPOLEN_WINDOW,
                                       PHT_TCP_WINDOW_SCALE};
    const unsigned int option_len = flags & PHT_TCP_FLAG_SYN ? sizeof(wscale_option) : 0;
    const unsigned int tcp_hdr_len = sizeof(struct tcphdr) + option_len;
    unsigned int max_payload_len;
    unsigned int hdr_len;
    struct sk_buff *skb;

    if (!ep || (payload_len && !payload))
        return -EINVAL;
    max_payload_len = pht_fake_tcp_max_payload_len(ep->local_addr.family);
    if (!max_payload_len)
        return -EAFNOSUPPORT;
    if (payload_len > max_payload_len)
        return -EMSGSIZE;

    hdr_len = pht_ip_hdr_len(ep->local_addr.family) + tcp_hdr_len;
    skb = alloc_skb(LL_MAX_HEADER + hdr_len + payload_len, GFP_ATOMIC);
    if (!skb)
        return -ENOMEM;

    skb_reserve(skb, LL_MAX_HEADER + hdr_len);
    if (payload_len)
        skb_put_data(skb, payload, payload_len);
    skb_push(skb, hdr_len);
    memcpy(skb->data + hdr_len - option_len, wscale_option, option_len);
    pht_write_fake_tcp_headers(skb, ep, seq, ack, flags, tcp_hdr_len, meta);
    return pht_tx_fake_tcp(net, skb, ep, meta, out_ifindex);
}

/* Whether the datagrams of a UDP GSO @skb can stay together as one TCP GSO skb.
 * Otherwise, some of them have to be refused, which needs a look at each.
 */
bool pht_batch_can_become_fake_tcp(const struct sk_buff *skb, const struct pht_l4_view *view) {
    const unsigned int hdr_len = pht_ip_hdr_len(view->family) + sizeof(struct tcphdr);
    const unsigned int gso_size = skb_shinfo(skb)->gso_size;
    const struct dst_entry *dst = skb_dst(skb);

    if ((skb_shinfo(skb)->gso_type & ~SKB_GSO_DODGY) != SKB_GSO_UDP_L4)
        return false;
    /* What fits with a UDP header may not with the longer TCP header. */
    return view->payload_len > gso_size && hdr_len + view->payload_len <= IP_MAX_MTU &&
           gso_size <= pht_fake_tcp_max_payload_len(view->family) && dst &&
           hdr_len + gso_size <= dst_mtu(dst);
}

/* Change the protocol of a GSO @skb, whose shared info must be private. The
 * payload boundaries stay the same.
 */
static void pht_set_gso_type(struct sk_buff *skb, const struct pht_l4_view *view,
                             unsigned int type) {
    struct skb_shared_info *shinfo = skb_shinfo(skb);

    shinfo->gso_type = type | (shinfo->gso_type & SKB_GSO_DODGY);
    shinfo->gso_segs = pht_datagram_count(skb, view);
}

/* Move the packet towards the end of its buffer until it has @headroom in front,
 * if the free space there is large enough and nothing else refers to the buffer.
 * Sockets leave too little headroom in every datagram, and moving one costs a
 * fraction of what skb_cow_head() needs to replace the buffer.
 */
static void pht_move_into_tailroom(struct sk_buff *skb, unsigned int headroom) {
    const int shift = (int)headroom - (int)skb_headroom(skb);

    /* A paged skb has no tailroom. skb_cow_head() gets by with skb_header_cloned(),
     * but here the payload moves as well, and TCP inside a tunnel shares it with
     * its retransmit queue.
     */
    if (shift <= 0 || skb_tailroom(skb) < shift || skb_cloned(skb))
        return;
    memmove(skb->data + shift, skb->data, skb->len);
    __skb_put(skb, shift);
    __skb_pull(skb, shift);
    skb_headers_offset_update(skb, shift);
}

/* Turn an outbound UDP packet into the fake-TCP packet that carries its payload.
 * The payload stays in its buffer if possible, and the new headers replace everything
 * in front of it, including IPv4 options and IPv6 extension headers. A UDP GSO skb becomes
 * a TCP one. The stack numbers the IPv4 IDs of its segments from zero, the ID of
 * all other fake-TCP packets.
 *
 * The result has to pass for a newly generated packet, so nothing may stay that
 * describes the UDP one: route, conntrack entry, encapsulation offsets, the hash
 * of an inner flow, the delivery time, or the permission to fragment. @meta has
 * what is meant to be propagated. Only the flags in skb_shared_info stay, because
 * other skbs can share it.
 *
 * The packet still belongs to its socket until it has left the host, for TCP inside
 * a tunnel to the inner one. Without that, neither the send buffer nor TCP small
 * queues would limit how much a sender puts into the queue of a slow device.
 *
 * @view describes @skb on entry, and its header pointers are invalid on return.
 * The caller keeps @skb on failure.
 */
int pht_udp_to_fake_tcp(struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                        const struct pht_l4_view *view, u32 seq, u32 ack,
                        const struct pht_tx_meta *meta) {
    const unsigned int hdr_len = pht_ip_hdr_len(view->family) + sizeof(struct tcphdr);
    const struct dst_entry *dst = skb_dst(skb);
    unsigned int headroom = dst ? LL_RESERVED_SPACE(dst->dev) : LL_MAX_HEADER;

    /* Sockets reserve just enough for the UDP packet. Make room for the link
     * layer as well, or the IP layer has to reallocate the buffer once more.
     */
    if (hdr_len > view->payload_offset)
        headroom += hdr_len - view->payload_offset;
    if (pskb_trim(skb, view->payload_offset + view->payload_len))
        return -ENOMEM;
    pht_move_into_tailroom(skb, headroom);
    if ((skb_is_gso(skb) && skb_unclone(skb, GFP_ATOMIC)) || skb_cow_head(skb, headroom))
        return -ENOMEM;
    /* An encapsulated packet can leave its own checksum to the device. The device
     * will only get to know about ours, so complete that one here.
     */
    if (skb->ip_summed == CHECKSUM_PARTIAL &&
        skb_checksum_start_offset(skb) >= view->payload_offset && skb_checksum_help(skb))
        return -ENOMEM;

    skb_scrub_packet(skb, true);
    skb_set_queue_mapping(skb, 0);
    skb_set_dst_pending_confirm(skb, 0);
    SKB_RESET_DELIVERY_TIME_COMPAT(skb);
    skb->encapsulation = 0;
    /* Select the transmit queue by the hash, even if the socket has used another one.
     * Several connections inside a tunnel would otherwise spread one fake-TCP flow
     * over several queues, and reorder it.
     */
    skb->ooo_okay = 1;
    memset(skb->cb, 0, sizeof(skb->cb));
    if (skb_is_gso(skb))
        pht_set_gso_type(skb, view, view->family == AF_INET6 ? SKB_GSO_TCPV6 : SKB_GSO_TCPV4);

    __skb_pull(skb, view->payload_offset);
    __skb_push(skb, hdr_len);
    pht_write_fake_tcp_headers(skb, ep, seq, ack, PHT_TCP_FLAG_ACK, sizeof(struct tcphdr), meta);
    return 0;
}

/* Whether the segments that GRO merged into @skb can be handed on as one skb,
 * which looks as if GRO had merged datagrams. The UDP stack splits it for sockets
 * that did not ask for that.
 */
bool pht_batch_can_become_udp(const struct sk_buff *skb, const struct pht_l4_view *view) {
    const struct skb_shared_info *shinfo = skb_shinfo(skb);

    /* The checksum in the TCP header cannot be verified, as it is not one of the
     * whole batch. GRO has checked those of the segments.
     */
    if (skb->ip_summed != CHECKSUM_PARTIAL && !skb_csum_unnecessary(skb))
        return false;
    /* Every segment still has its own TCP header. */
    if (shinfo->gso_type & SKB_GSO_FRAGLIST)
        return false;
    return shinfo->gso_size <= pht_udp_max_payload_len(view->family) &&
           view->payload_len > shinfo->gso_size &&
           view->payload_len <= shinfo->gso_size * PHT_MAX_UDP_GRO_SEGS;
}

/* Turn a fake-TCP packet with a verified checksum into the UDP datagram it
 * carries. The payload stays where it is: a UDP header and a new IP header go
 * directly in front of it, and the link-layer header follows them. A TCP GSO skb
 * becomes a UDP one with the same payload boundaries.
 *
 * The result has to pass for a newly received datagram, so nothing that the
 * stack or an earlier hook attached to the TCP packet may stay: its mark,
 * conntrack entry, IPsec path, tunnel metadata or socket would classify the
 * datagram. skb->hash may, as it still selects one value per flow.
 *
 * @view describes @skb on entry, and its header pointers are invalid on return.
 */
static int pht_fake_tcp_to_udp(struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                               const struct pht_l4_view *view) {
    const unsigned int ip_hdr_len = pht_ip_hdr_len(view->family);
    const unsigned int tcp_len = view->l4_hdr_len + view->payload_len;
    const unsigned int udp_len = sizeof(struct udphdr) + view->payload_len;
    const unsigned int shift = view->payload_offset - sizeof(struct udphdr) - ip_hdr_len;
    /* UDP segmentation fills in the checksums and expects a seed. */
    const bool partial = skb->ip_summed == CHECKSUM_PARTIAL || skb_is_gso(skb);
    struct udphdr *uh;
    __wsum csum = 0;

    if (pskb_trim(skb, view->payload_offset + view->payload_len) ||
        (skb_is_gso(skb) && skb_unclone(skb, GFP_ATOMIC)) ||
        skb_ensure_writable(skb, view->payload_offset))
        return -ENOMEM;

    if (skb_is_gso(skb))
        pht_set_gso_type(skb, view, SKB_GSO_UDP_L4);

    /* A verified TCP segment and its pseudo-header sum up to zero. The negated
     * sum of all but the payload and the addresses is therefore the sum of just
     * these, which is what the UDP checksum needs of them.
     */
    if (!partial)
        csum = ~csum_partial(skb->data + view->ip_hdr_len, view->l4_hdr_len,
                             csum_tcpudp_nofold(0, 0, tcp_len, IPPROTO_TCP, 0));

    if (skb_mac_header_was_set(skb)) {
        memmove(skb_mac_header(skb) + shift, skb_mac_header(skb), -skb_mac_offset(skb));
        skb->mac_header += shift;
    }
    __skb_pull(skb, shift);
    skb_reset_network_header(skb);
    skb_set_transport_header(skb, ip_hdr_len);
    pht_write_ip_header(skb, IPPROTO_UDP, &ep->remote_addr, &ep->local_addr, NULL);
    if (view->family == AF_INET)
        ip_send_check(ip_hdr(skb));

    uh = udp_hdr(skb);
    uh->source = ep->remote_port;
    uh->dest = ep->local_port;
    uh->len = htons(udp_len);
    uh->check = 0;
    if (partial) {
        /* So do GRO and local senders for TCP. */
        pht_set_partial_csum(skb, IPPROTO_UDP, &uh->check);
    } else {
        uh->check = csum_fold(
            csum_partial(uh, sizeof(*uh), csum_tcpudp_nofold(0, 0, udp_len, IPPROTO_UDP, csum)));
        if (!uh->check)
            uh->check = CSUM_MANGLED_0;
        skb->ip_summed = CHECKSUM_UNNECESSARY;
        skb->csum_level = 0;
    }

    skb_orphan(skb);
    skb_dst_drop(skb);
    skb_ext_reset(skb);
    nf_reset_ct(skb);
    skb->pkt_type = PACKET_HOST;
    skb->mark = 0;
    skb->priority = 0;
    return 0;
}

/* The state that the IP layer sets up before PRE_ROUTING. It may describe IPv4
 * options or IPv6 extension headers that did not survive the translation.
 */
static void pht_reset_ip_control_block(struct sk_buff *skb, u8 family) {
#if IS_ENABLED(CONFIG_IPV6)
    if (family == AF_INET6) {
        memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));
        IP6CB(skb)->iif = skb->dev->ifindex;
        IP6CB(skb)->nhoff = offsetof(struct ipv6hdr, nexthdr);
        return;
    }
#endif
    memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
    IPCB(skb)->iif = skb->skb_iif;
}

/* Whether calling the hook's okfn resumes the interrupted receive. That is so
 * for the IP receive functions, which route the packet afterwards. br_netfilter
 * would go on bridging the original frame, and VRF ignores okfn and goes on with
 * the skb that it passed to the hook. An okfn for packets that already have a
 * route, such as SRv6 decapsulation, needs that route, but it is not one for the
 * datagram.
 */
static bool pht_can_resume_receive(const struct sk_buff *skb, const struct nf_hook_state *state) {
#if IS_ENABLED(CONFIG_BRIDGE_NETFILTER)
    if (nf_bridge_info_exists(skb))
        return false;
#endif
    return !netif_is_l3_master(state->in) && !skb_valid_dst(skb);
}

/* Deliver the payload of a fake-TCP packet, which has a verified checksum and is
 * described by @view, as the UDP datagram it carries. Consumes @skb.
 *
 * All PRE_ROUTING hooks run again for the datagram, so that conntrack and
 * firewalls treat it like any other. Our own recognizes the table-private mark,
 * clears it, and does not drop the datagram as raw UDP.
 *
 * This happens before the current hook returns, which keeps the datagrams of a
 * flow in order. Neither returning NF_ACCEPT nor queueing with netif_rx() would:
 * segments split off a GSO skb cannot take the first way, and both ways put a
 * packet behind others that arrived later but take the other one.
 */
int pht_deliver_fake_tcp_payload(struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                                 const struct pht_l4_view *view, const struct nf_hook_state *state,
                                 u32 reinject_mark) {
    const bool resume = pht_can_resume_receive(skb, state);
    int ret;

    ret = pht_fake_tcp_to_udp(skb, ep, view);
    if (ret) {
        kfree_skb(skb);
        return ret;
    }

    skb->mark = reinject_mark;
    if (!resume) {
        /* Start over from the device. The VLAN tag and the queue belong to the
         * frame that has already been received there.
         */
        __vlan_hwaccel_clear_tag(skb);
        skb_set_queue_mapping(skb, 0);
        return netif_rx(skb) == NET_RX_DROP ? -ENOBUFS : 0;
    }

    pht_reset_ip_control_block(skb, view->family);
    /* An NFQUEUE verdict on an earlier hook calls this one from process context. */
    local_bh_disable();
    NF_HOOK(state->pf, NF_INET_PRE_ROUTING, state->net, state->sk, skb, state->in, NULL,
            state->okfn);
    local_bh_enable();
    return 0;
}
