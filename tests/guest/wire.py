"""TCP/IP packet codec shared by the host tests and the guest scripts."""

import socket
import struct
from dataclasses import dataclass

ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD

TCP_FLAGS = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20}
U32 = 0xFFFFFFFF


def parse_flags(expr):
    """'syn|ack' -> 0x12; an empty expression means no flags."""
    value = 0
    for name in expr.split("|"):
        name = name.strip().lower()
        if name:
            value |= TCP_FLAGS[name]
    return value


def format_flags(value):
    names = [name for name, bit in TCP_FLAGS.items() if value & bit]
    return "|".join(names) or "none"


def is_ipv6(addr):
    return ":" in addr


def address_bytes(addr):
    return socket.inet_pton(socket.AF_INET6 if is_ipv6(addr) else socket.AF_INET, addr)


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def pseudo_header(src, dst, protocol, length):
    """src and dst are packed addresses of one family."""
    if len(src) == 16:
        return src + dst + struct.pack("!I3xB", length, protocol)
    return src + dst + struct.pack("!BBH", 0, protocol, length)


def _corrupt(value):
    # Not by inverting all bits: 0 and 0xFFFF are the same one's-complement value.
    return value ^ 1


def build_ip(
    src, dst, protocol, body, *, tos=0, ip_id=0, frag_off=0, ttl=64, corrupt_checksum=False, padded_header=False
):
    """Return a complete IPv4 or IPv6 packet, chosen by the address family.

    padded_header adds IPv4 NOP options, or IPv6 Hop-by-Hop and Destination Options headers.
    """
    src_bytes, dst_bytes = address_bytes(src), address_bytes(dst)
    if is_ipv6(src):
        if padded_header:
            # Each is 8 bytes long and contains one PadN option.
            for option_header in (socket.IPPROTO_DSTOPTS, socket.IPPROTO_HOPOPTS):
                body = struct.pack("!BBBB4x", protocol, 0, 1, 4) + body
                protocol = option_header
        return struct.pack("!IHBB", (6 << 28) | (tos << 20), len(body), protocol, ttl) + src_bytes + dst_bytes + body

    options = b"\x01" * 4 if padded_header else b""

    def header(check):
        length = 20 + len(options)
        fields = (0x40 | length // 4, tos, length + len(body), ip_id, frag_off, ttl, protocol, check)
        return struct.pack("!BBHHHBBH", *fields) + src_bytes + dst_bytes + options

    check = checksum(header(0))
    return header(_corrupt(check) if corrupt_checksum else check) + body


def build_tcp(
    src,
    dst,
    sport,
    dport,
    flags,
    *,
    seq=0,
    ack=0,
    payload=b"",
    window=65535,
    tcp_options=b"",
    partial_tcp_checksum=False,
    corrupt_tcp_checksum=False,
    **ip_options,
):
    """partial_tcp_checksum leaves only the seed that goes with CHECKSUM_PARTIAL."""
    if isinstance(payload, str):
        payload = payload.encode()
    header_len = 20 + len(tcp_options)

    def segment(check):
        header = (sport, dport, seq & U32, ack & U32, header_len // 4 << 4, parse_flags(flags), window, check, 0)
        return struct.pack("!HHIIBBHHH", *header) + tcp_options + payload

    pseudo = pseudo_header(address_bytes(src), address_bytes(dst), socket.IPPROTO_TCP, header_len + len(payload))
    check = ones_complement_sum(pseudo) if partial_tcp_checksum else checksum(pseudo + segment(0))
    if corrupt_tcp_checksum:
        check = _corrupt(check)
    return build_ip(src, dst, socket.IPPROTO_TCP, segment(check), **ip_options)


def build_echo_request(src, dst, ident, seq):
    """ICMP or ICMPv6 echo request, answered by the peer's kernel."""
    ipv6 = is_ipv6(src)
    protocol = socket.IPPROTO_ICMPV6 if ipv6 else socket.IPPROTO_ICMP
    kind = 128 if ipv6 else 8
    body = struct.pack("!BBHHH", kind, 0, 0, ident, seq)
    pseudo = pseudo_header(address_bytes(src), address_bytes(dst), protocol, len(body)) if ipv6 else b""
    return build_ip(src, dst, protocol, struct.pack("!BBHHH", kind, 0, checksum(pseudo + body), ident, seq), ttl=64)


@dataclass(frozen=True)
class Packet:
    """L3 view of one captured frame."""

    src: str
    dst: str
    protocol: int
    tos: int
    body: bytes


@dataclass(frozen=True)
class Segment:
    src: str
    dst: str
    sport: int
    dport: int
    flags: int
    seq: int
    ack: int
    payload: bytes
    tos: int
    # "valid", "partial_seed" (CHECKSUM_PARTIAL as emitted by the local stack) or "invalid".
    checksum: str
    # Kernel receive timestamp in seconds, when captured by the guest agent.
    time: float = 0.0

    def __str__(self):
        text = f"{format_flags(self.flags)} seq={self.seq} ack={self.ack}"
        return f"{text} payload={self.payload[:40]!r}({len(self.payload)})" if self.payload else text


def parse_ip(packet):
    """Return a Packet, or None for anything but a complete IPv4/IPv6 packet."""
    if len(packet) >= 20 and packet[0] >> 4 == 4:
        header_len = (packet[0] & 0x0F) * 4
        total_len = struct.unpack("!H", packet[2:4])[0]
        if len(packet) < total_len or total_len < header_len:
            return None
        return Packet(
            socket.inet_ntoa(packet[12:16]),
            socket.inet_ntoa(packet[16:20]),
            packet[9],
            packet[1],
            packet[header_len:total_len],
        )
    if len(packet) >= 40 and packet[0] >> 4 == 6:
        first_word, payload_len, protocol, _ = struct.unpack("!IHBB", packet[:8])
        if len(packet) < 40 + payload_len:
            return None
        return Packet(
            socket.inet_ntop(socket.AF_INET6, packet[8:24]),
            socket.inet_ntop(socket.AF_INET6, packet[24:40]),
            protocol,
            (first_word >> 20) & 0xFF,
            packet[40 : 40 + payload_len],
        )
    return None


def parse_tcp(packet, time=0.0):
    """Return the Segment carried by an IP packet, or None if it is not TCP."""
    ip = parse_ip(packet)
    if ip is None or ip.protocol != socket.IPPROTO_TCP or len(ip.body) < 20:
        return None
    sport, dport, seq, ack, offset, flags, _, check, _ = struct.unpack("!HHIIBBHHH", ip.body[:20])
    header_len = (offset >> 4) * 4
    if header_len < 20 or len(ip.body) < header_len:
        return None

    pseudo = pseudo_header(address_bytes(ip.src), address_bytes(ip.dst), ip.protocol, len(ip.body))
    if checksum(pseudo + ip.body) == 0:
        state = "valid"
    elif check == ones_complement_sum(pseudo):
        state = "partial_seed"
    else:
        state = "invalid"
    return Segment(ip.src, ip.dst, sport, dport, flags, seq, ack, ip.body[header_len:], ip.tos, state, time)


def parse_echo_reply(packet):
    """Return (ident, seq) of an ICMP/ICMPv6 echo reply, or None."""
    ip = parse_ip(packet)
    if (
        ip is None
        or len(ip.body) < 8
        or (ip.protocol, ip.body[0])
        not in (
            (socket.IPPROTO_ICMP, 0),
            (socket.IPPROTO_ICMPV6, 129),
        )
    ):
        return None
    return struct.unpack("!HH", ip.body[4:8])
