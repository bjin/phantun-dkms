// SPDX-License-Identifier: GPL-2.0-or-later
//
// Copyright (C) 2026 Bin Jin. All Rights Reserved.
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/if_ether.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/uidgid.h>

#include <net/dst.h>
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
    key->family = ep->local_addr.family;
    key->local_addr = ep->local_addr;
    key->remote_addr = ep->remote_addr;
    key->local_port = ep->local_port;
    key->remote_port = ep->remote_port;
    key->scope_ifindex = ep->scope_ifindex;
    key->mark = meta->mark;
    key->oif = meta->oif;
    key->uid = meta->uid;

    switch (key->family) {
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
    if (a->family != b->family || a->local_port != b->local_port ||
        a->remote_port != b->remote_port || a->scope_ifindex != b->scope_ifindex ||
        a->mark != b->mark || a->oif != b->oif || !uid_eq(a->uid, b->uid) ||
        !pht_addr_equal(&a->local_addr, &b->local_addr) ||
        !pht_addr_equal(&a->remote_addr, &b->remote_addr))
        return false;

    switch (a->family) {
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

    if (!net || !key || !route || key->family != AF_INET)
        return -EINVAL;

    memset(route, 0, sizeof(*route));
    memset(&fl4, 0, sizeof(fl4));
    flowi4_init_output(&fl4, key->oif, key->mark, key->v4_tos, RT_SCOPE_UNIVERSE, IPPROTO_TCP, 0,
                       key->remote_addr.v4, key->local_addr.v4, key->remote_port, key->local_port,
                       key->uid);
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

    if (!net || !key || !route || key->family != AF_INET6)
        return -EINVAL;

    memset(route, 0, sizeof(*route));
    memset(&fl6, 0, sizeof(fl6));
    fl6.flowi6_proto = IPPROTO_TCP;
    fl6.flowi6_oif = key->oif ? key->oif : key->scope_ifindex;
    fl6.flowi6_mark = key->mark;
    fl6.flowi6_uid = key->uid;
    fl6.flowlabel = pht_tx_route_key_v6_flowlabel(key);
    fl6.daddr = key->remote_addr.v6;
    fl6.saddr = key->local_addr.v6;
    fl6.fl6_dport = key->remote_port;
    fl6.fl6_sport = key->local_port;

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

    switch (key->family) {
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

/* Allocate a generated packet with a completed IP header and a zero-filled L4
 * header. The region at @payload is uninitialized: the caller must write
 * exactly payload_len bytes there before checksum completion.
 *
 * Any family other than AF_INET6 is laid out as IPv4, so callers must first
 * reject unsupported families, for which the payload limits return zero.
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
    memset(skb->data, 0, ip_hdr_len + l4_hdr_len);
    skb_set_transport_header(skb, ip_hdr_len);
    skb->ip_summed = CHECKSUM_NONE;

    if (saddr->family == AF_INET6) {
        struct ipv6hdr *ip6h = ipv6_hdr(skb);

        skb->protocol = htons(ETH_P_IPV6);
        ip6h->version = 6;
        ip6h->payload_len = htons(l4_len);
        ip6h->nexthdr = protocol;
        ip6h->hop_limit = PHT_V6_DEFAULT_HOP_LIMIT;
        ip6h->saddr = saddr->v6;
        ip6h->daddr = daddr->v6;
    } else {
        struct iphdr *iph = ip_hdr(skb);

        skb->protocol = htons(ETH_P_IP);
        iph->version = 4;
        iph->ihl = sizeof(*iph) / 4;
        iph->ttl = PHT_V4_DEFAULT_TTL;
        iph->protocol = protocol;
        iph->frag_off = htons(IP_DF);
        iph->tot_len = htons(ip_hdr_len + l4_len);
        iph->saddr = saddr->v4;
        iph->daddr = daddr->v4;
        ip_send_check(iph);
    }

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

/* Leave the TCP checksum to the device or the stack's software fallback. */
static void pht_fake_tcp_complete_skb(struct sk_buff *skb) {
    tcp_hdr(skb)->check = ~pht_pseudo_header_csum(skb, IPPROTO_TCP, 0);
    skb->ip_summed = CHECKSUM_PARTIAL;
    skb->csum_start = skb_transport_header(skb) - skb->head;
    skb->csum_offset = offsetof(struct tcphdr, check);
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
    return pht_tx_fake_tcp_with_dst(net, skb, key.family, route.dst);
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
    pht_fake_tcp_complete_skb(skb);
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
        pht_fake_tcp_complete_skb(skb);
        ret = pht_tx_apply_fake_tcp_meta(skb, ep->local_addr.family, meta);
    }
    if (ret) {
        kfree_skb(skb);
        return ret;
    }

    *out_skb = skb;
    return 0;
}

/* Build UDP from the remote to the local endpoint. The payload region is
 * uninitialized; see pht_alloc_ip_skb().
 */
static struct sk_buff *pht_build_udp_uninit(const struct pht_endpoint_pair *ep, size_t payload_len,
                                            void **payload) {
    struct sk_buff *skb;
    struct udphdr *uh;

    skb = pht_alloc_ip_skb(IPPROTO_UDP, &ep->remote_addr, &ep->local_addr, sizeof(*uh), payload_len,
                           payload);
    if (!skb)
        return NULL;

    uh = udp_hdr(skb);
    uh->source = ep->remote_port;
    uh->dest = ep->local_port;
    uh->len = htons(sizeof(*uh) + payload_len);
    return skb;
}

/* Add the header and pseudo-header to a checksum of the already-written
 * payload, relative to the start of that payload.
 */
static void pht_udp_complete_skb(struct sk_buff *skb, __wsum payload_csum) {
    struct udphdr *uh = udp_hdr(skb);

    uh->check = 0;
    uh->check =
        pht_pseudo_header_csum(skb, IPPROTO_UDP, csum_partial(uh, sizeof(*uh), payload_csum));
    if (!uh->check)
        uh->check = CSUM_MANGLED_0;
    skb->ip_summed = CHECKSUM_UNNECESSARY;
}

/* Callers bound payload_len to the family packet budget and require src for
 * nonempty payloads. The checksum is relative to payload start, independent
 * of source offset.
 */
static int pht_copy_payload_and_csum(const struct sk_buff *src, unsigned int payload_offset,
                                     size_t payload_len, void *payload, __wsum *payload_csum) {
    unsigned int head_len;
    int ret;

    *payload_csum = 0;
    if (!payload_len)
        return 0;
    if (payload_offset > INT_MAX)
        return -EFAULT;

    /* A head-bounded copy proves both the source range and contiguity, so
     * these payloads need no general skb traversal.
     */
    head_len = skb_headlen(src);
    if (payload_offset <= head_len && payload_len <= head_len - payload_offset) {
        *payload_csum =
            csum_partial_copy_nocheck(src->data + payload_offset, payload, (int)payload_len);
        return 0;
    }
    /* For fragmented sources, one checked copy followed by a contiguous
     * checksum avoids the per-fragment checksum folding of the fused walker.
     */
    ret = skb_copy_bits(src, (int)payload_offset, payload, (int)payload_len);
    if (ret)
        return ret;
    *payload_csum = csum_partial(payload, (int)payload_len, 0);
    return 0;
}

/* Re-enter through ingress so conntrack and LOCAL_IN firewall policy see the
 * packet exactly as a real receive. The PRE_ROUTING dispatcher clears the
 * table-private reinjection mark and exempts this manufactured UDP skb from
 * raw-UDP dropping. Consumes @skb.
 */
static int pht_reinject_udp(struct sk_buff *skb, struct net_device *dev, u32 reinject_mark) {
    skb->mark = reinject_mark;
    skb->dev = dev;
    skb->skb_iif = dev->ifindex;
    skb->pkt_type = PACKET_HOST;

    return netif_rx(skb) == NET_RX_DROP ? -ENOBUFS : 0;
}

int pht_reinject_udp_payload_from_skb(struct net_device *dev, const struct pht_endpoint_pair *ep,
                                      const struct sk_buff *src, unsigned int payload_offset,
                                      size_t payload_len, u32 reinject_mark) {
    unsigned int max_payload_len;
    struct sk_buff *skb;
    void *payload;
    __wsum payload_csum;
    int ret;

    if (!ep || !dev || !reinject_mark)
        return -EINVAL;
    if (payload_len && !src)
        return -EINVAL;
    max_payload_len = pht_udp_max_payload_len(ep->local_addr.family);
    if (!max_payload_len)
        return -EAFNOSUPPORT;
    if (payload_len > max_payload_len)
        return -EMSGSIZE;

    skb = pht_build_udp_uninit(ep, payload_len, &payload);
    if (!skb)
        return -ENOMEM;

    ret = pht_copy_payload_and_csum(src, payload_offset, payload_len, payload, &payload_csum);
    if (ret) {
        kfree_skb(skb);
        return ret;
    }

    pht_udp_complete_skb(skb, payload_csum);
    return pht_reinject_udp(skb, dev, reinject_mark);
}
