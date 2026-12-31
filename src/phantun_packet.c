// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#include <linux/bottom_half.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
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

static void pht_tx_meta_apply_skb(struct sk_buff *skb, const struct pht_tx_meta *meta) {
    if (!skb)
        return;

    skb->mark = meta->mark;
    skb->priority = meta->priority;
}

static void pht_tx_meta_apply_ipv4_header(struct sk_buff *skb, const struct pht_tx_meta *meta) {
    struct iphdr *iph;

    if (!skb)
        return;

    iph = ip_hdr(skb);
    if (!iph || iph->tos == meta->v4_tos)
        return;

    iph->tos = meta->v4_tos;
    iph->check = 0;
    ip_send_check(iph);
}

#if IS_ENABLED(CONFIG_IPV6)

static void pht_tx_meta_apply_ipv6_header(struct sk_buff *skb, const struct pht_tx_meta *meta) {
    struct ipv6hdr *ip6h;

    if (!skb)
        return;

    ip6h = ipv6_hdr(skb);
    if (!ip6h)
        return;

    ip6h->priority = meta->v6_priority & 0x0f;
    memcpy(ip6h->flow_lbl, meta->v6_flow_lbl, sizeof(ip6h->flow_lbl));
}
#endif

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

static int pht_tx_apply_fake_tcp_meta(struct sk_buff *skb, u8 family,
                                      const struct pht_tx_meta *meta) {
    switch (family) {
    case AF_INET:
        pht_tx_meta_apply_ipv4_header(skb, meta);
        break;
#if IS_ENABLED(CONFIG_IPV6)
    case AF_INET6:
        pht_tx_meta_apply_ipv6_header(skb, meta);
        break;
#endif
    default:
        return -EAFNOSUPPORT;
    }

    pht_tx_meta_apply_skb(skb, meta);
    return 0;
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

/* Write the complete IP header of a generated or translated packet, whose
 * network header offset is already set. Any family other than AF_INET6 is laid
 * out as IPv4.
 */
static void pht_write_ip_header(struct sk_buff *skb, u8 protocol, const struct pht_addr *saddr,
                                const struct pht_addr *daddr, unsigned int l4_len) {
    struct iphdr *iph;

    if (saddr->family == AF_INET6) {
        struct ipv6hdr *ip6h = ipv6_hdr(skb);

        skb->protocol = htons(ETH_P_IPV6);
        memset(ip6h, 0, sizeof(*ip6h));
        ip6h->version = 6;
        ip6h->payload_len = htons(l4_len);
        ip6h->nexthdr = protocol;
        ip6h->hop_limit = PHT_V6_DEFAULT_HOP_LIMIT;
        ip6h->saddr = saddr->v6;
        ip6h->daddr = daddr->v6;
        return;
    }

    iph = ip_hdr(skb);
    skb->protocol = htons(ETH_P_IP);
    memset(iph, 0, sizeof(*iph));
    iph->version = 4;
    iph->ihl = sizeof(*iph) / 4;
    iph->ttl = PHT_V4_DEFAULT_TTL;
    iph->protocol = protocol;
    iph->frag_off = htons(IP_DF);
    iph->tot_len = htons(sizeof(*iph) + l4_len);
    iph->saddr = saddr->v4;
    iph->daddr = daddr->v4;
    ip_send_check(iph);
}

/* Allocate a generated packet with a completed IP header and a zero-filled L4
 * header. The region at @payload is uninitialized: the caller must write
 * exactly payload_len bytes there before checksum completion. Callers must
 * first reject unsupported families, for which the payload limits return zero.
 */
static struct sk_buff *pht_alloc_ip_skb(u8 protocol, const struct pht_addr *saddr,
                                        const struct pht_addr *daddr, unsigned int l4_hdr_len,
                                        size_t payload_len, void **payload) {
    const unsigned int ip_hdr_len = pht_ip_hdr_len(saddr->family);
    unsigned int l4_len;
    struct sk_buff *skb;

    if (saddr->family != daddr->family)
        return NULL;
    if (payload_len > PHT_MAX_PACKET_LEN - ip_hdr_len - l4_hdr_len)
        return NULL;

    l4_len = l4_hdr_len + (unsigned int)payload_len;
    skb = alloc_skb(LL_MAX_HEADER + ip_hdr_len + l4_len, GFP_ATOMIC);
    if (!skb)
        return NULL;

    skb_reserve(skb, LL_MAX_HEADER);
    skb_reset_mac_header(skb);
    skb_reset_network_header(skb);
    skb_put(skb, ip_hdr_len + l4_len);
    skb_set_transport_header(skb, ip_hdr_len);
    skb->ip_summed = CHECKSUM_NONE;
    pht_write_ip_header(skb, protocol, saddr, daddr, l4_len);
    memset(skb_transport_header(skb), 0, l4_hdr_len);

    *payload = skb_transport_header(skb) + l4_hdr_len;
    return skb;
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

/* The payload region is uninitialized; see pht_alloc_ip_skb(). */
static struct sk_buff *pht_build_fake_tcp_uninit(const struct pht_endpoint_pair *ep, u32 seq,
                                                 u32 ack, u8 flags, size_t payload_len,
                                                 void **payload) {
    const bool add_wscale = !!(flags & PHT_TCP_FLAG_SYN);
    const unsigned int tcp_hdr_len = sizeof(struct tcphdr) + (add_wscale ? 4 : 0);
    struct sk_buff *skb;
    struct tcphdr *th;

    skb = pht_alloc_ip_skb(IPPROTO_TCP, &ep->local_addr, &ep->remote_addr, tcp_hdr_len, payload_len,
                           payload);
    if (!skb)
        return NULL;

    th = tcp_hdr(skb);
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

    if (add_wscale) {
        u8 *opt = (u8 *)(th + 1);

        opt[0] = TCPOPT_NOP;
        opt[1] = TCPOPT_WINDOW;
        opt[2] = TCPOLEN_WINDOW;
        opt[3] = PHT_TCP_WINDOW_SCALE;
    }
    return skb;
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

/* Consumes @skb. */
static int pht_tx_fake_tcp(struct net *net, struct sk_buff *skb, const struct pht_endpoint_pair *ep,
                           const struct pht_tx_meta *meta, int *out_ifindex) {
    struct pht_tx_route_key key;
    struct pht_tx_route_result route;
    int ret;

    if (out_ifindex)
        *out_ifindex = 0;

    ret = pht_tx_apply_fake_tcp_meta(skb, ep->local_addr.family, meta);
    if (!ret)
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
    unsigned int max_payload_len;
    struct sk_buff *skb;
    void *skb_payload;

    if (!ep || (payload_len && !payload))
        return -EINVAL;
    max_payload_len = pht_fake_tcp_max_payload_len(ep->local_addr.family);
    if (!max_payload_len)
        return -EAFNOSUPPORT;
    if (payload_len > max_payload_len)
        return -EMSGSIZE;

    skb = pht_build_fake_tcp_uninit(ep, seq, ack, flags, payload_len, &skb_payload);
    if (!skb)
        return -ENOMEM;

    if (payload_len)
        memcpy(skb_payload, payload, payload_len);
    pht_set_partial_csum(skb, IPPROTO_TCP, &tcp_hdr(skb)->check);
    return pht_tx_fake_tcp(net, skb, ep, meta, out_ifindex);
}

int pht_prepare_fake_tcp_ack_payload_from_skb(const struct pht_endpoint_pair *ep, u32 seq, u32 ack,
                                              const struct sk_buff *src,
                                              unsigned int payload_offset, size_t payload_len,
                                              const struct pht_tx_meta *meta,
                                              struct sk_buff **out_skb) {
    unsigned int max_payload_len;
    struct sk_buff *skb;
    void *payload;
    int ret = 0;

    if (out_skb)
        *out_skb = NULL;
    if (!ep || !out_skb)
        return -EINVAL;
    if (payload_len && !src)
        return -EINVAL;
    max_payload_len = pht_fake_tcp_max_payload_len(ep->local_addr.family);
    if (!max_payload_len)
        return -EAFNOSUPPORT;
    if (payload_len > max_payload_len)
        return -EMSGSIZE;

    skb = pht_build_fake_tcp_uninit(ep, seq, ack, PHT_TCP_FLAG_ACK, payload_len, &payload);
    if (!skb)
        return -ENOMEM;

    if (payload_len)
        ret = skb_copy_bits(src, payload_offset, payload, (int)payload_len);
    if (!ret) {
        pht_set_partial_csum(skb, IPPROTO_TCP, &tcp_hdr(skb)->check);
        ret = pht_tx_apply_fake_tcp_meta(skb, ep->local_addr.family, meta);
    }
    if (ret) {
        kfree_skb(skb);
        return ret;
    }

    *out_skb = skb;
    return 0;
}

/* Turn a fake-TCP packet with a verified checksum into the UDP datagram it
 * carries. The payload stays where it is: a UDP header and a new IP header go
 * directly in front of it, and the link-layer header follows them.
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
    const bool partial = skb->ip_summed == CHECKSUM_PARTIAL;
    struct udphdr *uh;
    __wsum csum = 0;

    if (pskb_trim(skb, view->payload_offset + view->payload_len) ||
        skb_ensure_writable(skb, view->payload_offset))
        return -ENOMEM;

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
    pht_write_ip_header(skb, IPPROTO_UDP, &ep->remote_addr, &ep->local_addr, udp_len);

    uh = udp_hdr(skb);
    uh->source = ep->remote_port;
    uh->dest = ep->local_port;
    uh->len = htons(udp_len);
    uh->check = 0;
    if (partial) {
        /* GRO and local senders leave only a seed in the TCP header. */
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
