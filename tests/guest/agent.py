"""Persistent guest-side helper driven by tests/endpoints.py over one SSH channel.

One JSON request per stdin line, one JSON reply per stdout line. Requests run one
at a time, so when an open or send request returns, the socket is bound or the
packet has been handed to the kernel. Waits poll here, on the guest clock,
instead of through SSH round trips. Bytes travel as latin-1 strings.
"""

import errno
import fcntl
import json
import operator
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

SCENARIOS = os.fsencode(Path(__file__).resolve().parent / "scenarios.py")
STATS_ROOT = Path("/sys/module/phantun/stats")
POLL_SEC = 0.01
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
SIOCGIFHWADDR = 0x8927
# Not exposed by Python's socket module on every supported version.
SO_RCVBUFFORCE = 33
SO_TIMESTAMPNS = 35
SOL_UDP = 17
UDP_SEGMENT = 103
UDP_GRO = 104
SO_ZEROCOPY = 60
MSG_ZEROCOPY = 0x4000000
IP_OPTIONS = 4
IPV6_DSTOPTS = 59
IPV6_DONTFRAG = 62
SOL_PACKET = 263
PACKET_VNET_HDR = 15
VIRTIO_NET_HDR_F_NEEDS_CSUM = 1
VIRTIO_NET_HDR_GSO_TCPV4 = 1
VIRTIO_NET_HDR_GSO_TCPV6 = 4
ETH_HLEN = 14
TCP_HLEN = 20
TCP_CHECK_OFFSET = 16
COMPARISONS = {"==": operator.eq, "!=": operator.ne, ">=": operator.ge, "<=": operator.le}


class Namespace:
    """Run a block inside a named network namespace; sockets stay bound to it."""

    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.home = os.open("/proc/self/ns/net", os.O_RDONLY)
        if self.name:
            target = os.open(f"/run/netns/{self.name}", os.O_RDONLY)
            try:
                os.setns(target, os.CLONE_NEWNET)
            finally:
                os.close(target)

    def __exit__(self, *_):
        os.setns(self.home, os.CLONE_NEWNET)
        os.close(self.home)


def poll_until(check, timeout):
    """Return (last value, satisfied); check() returns such a pair."""
    deadline = time.monotonic() + timeout
    while True:
        value, done = check()
        if done or time.monotonic() >= deadline:
            return value, done
        time.sleep(POLL_SEC)


class Agent:
    def __init__(self):
        self.files = {}
        self.next_id = 0
        # Payloads that packets may still refer to, see op_udp_send().
        self.zerocopy_payloads = []

    def add(self, file):
        self.next_id += 1
        self.files[self.next_id] = file
        return self.next_id

    def op_reset(self, keep):
        """Close all other files and kill leftover scenarios: both would keep namespaces alive."""
        for id in [id for id in self.files if id != keep]:
            self.op_close(id)
        self.zerocopy_payloads.clear()
        for process in Path("/proc").glob("[0-9]*"):
            try:
                if SCENARIOS in (process / "cmdline").read_bytes().split(b"\0"):
                    os.kill(int(process.name), signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass  # It exited in the meantime.

    def op_close(self, id):
        self.files.pop(id).close()

    # UDP application sockets

    def op_udp_open(self, ns, addr, port, device=None, mark=None, tos=None, header_options=False, gro=False):
        """header_options adds 40 bytes of IPv4 options, or 32 bytes of IPv6 destination options."""
        ipv6 = ":" in addr
        with Namespace(ns):
            sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
        if device:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
        if mark is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if tos is not None:
            if ipv6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, tos)
            else:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        if header_options and ipv6:
            sock.setsockopt(socket.IPPROTO_IPV6, IPV6_DSTOPTS, bytes([0, 3, 1, 28]) + bytes(28))
        elif header_options:
            sock.setsockopt(socket.IPPROTO_IP, IP_OPTIONS, b"\x01" * 40)
        if gro:
            sock.setsockopt(SOL_UDP, UDP_GRO, 1)
        sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 8 << 20)
        sock.bind((addr, port))
        return self.add(sock)

    def op_udp_send(self, id, addr, port, payloads, gso=None, zerocopy=False):
        """With zerocopy, the payload is not in the packet's linear buffer, but in this process's memory.

        It has to stay unchanged there for as long as the packet exists, e.g. in the
        module's handshake queue. Keep it until the test is over.
        """
        sock = self.files[id]
        control = [(SOL_UDP, UDP_SEGMENT, struct.pack("@H", gso))] if gso else []
        if ":" in addr:
            # This is the default, but Linux 6.14 only fragments if told so.
            control.append((socket.IPPROTO_IPV6, IPV6_DONTFRAG, struct.pack("@i", 0)))
        if zerocopy:
            sock.setsockopt(socket.SOL_SOCKET, SO_ZEROCOPY, 1)
        for payload in payloads:
            data = payload.encode("latin-1")
            if zerocopy:
                self.zerocopy_payloads.append(data)
            sock.sendmsg([data], control, MSG_ZEROCOPY if zerocopy else 0, (addr, port))

    def op_udp_connect(self, id, addr, port):
        self.files[id].connect((addr, port))

    def op_udp_unsent(self, id):
        """Return the memory of packets that count against the socket's send buffer."""
        return struct.unpack("@i", fcntl.ioctl(self.files[id], termios.TIOCOUTQ, bytes(4)))[0]

    def op_udp_recv(self, id, count, timeout):
        """Return up to count datagrams; fewer only when the timeout expired."""
        sock = self.files[id]
        deadline = time.monotonic() + timeout
        received = []
        while len(received) < count:
            ready, _, _ = select.select([sock], [], [], max(0, deadline - time.monotonic()))
            if not ready:
                break
            payload, peer = sock.recvfrom(65535)
            received.append([payload.decode("latin-1"), peer[0], peer[1]])
        return received

    def op_udp_recv_gro(self, id, timeout):
        """Return one read from a UDP_GRO socket as [data, segment size], with size 0 for a single datagram."""
        sock = self.files[id]
        if not select.select([sock], [], [], timeout)[0]:
            return None
        data, ancillary, _, _ = sock.recvmsg(65535, 64)
        sizes = [
            struct.unpack("@i", value)[0] for level, kind, value in ancillary if (level, kind) == (SOL_UDP, UDP_GRO)
        ]
        return [data.decode("latin-1"), sizes[0] if sizes else 0]

    # Link-layer taps: they see frames before nft netdev ingress rules, and
    # frames sent through them bypass the sending namespace's IP stack.

    def op_mac(self, ns, device):
        with Namespace(ns), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            reply = fcntl.ioctl(sock, SIOCGIFHWADDR, struct.pack("256s", device.encode()))
        return reply[18:24].hex()

    def op_tap_open(self, ns, device):
        with Namespace(ns):
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 32 << 20)
        sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        sock.bind((device, 0))
        return self.add(sock)

    def op_tap_send(self, id, frames, delay=0):
        for index, frame in enumerate(frames):
            if index and delay:
                time.sleep(delay)
            self.files[id].send(frame.encode("latin-1"))

    def op_tap_send_gso(self, ns, device, frame, gso_size):
        """Send one TCP GSO frame. veth hands it over whole, like a batch that GRO merged."""
        frame = frame.encode("latin-1")
        ipv6 = frame[ETH_HLEN] >> 4 == 6
        tcp_start = ETH_HLEN + (40 if ipv6 else 20)
        gso_type = VIRTIO_NET_HDR_GSO_TCPV6 if ipv6 else VIRTIO_NET_HDR_GSO_TCPV4
        fields = (VIRTIO_NET_HDR_F_NEEDS_CSUM, gso_type, tcp_start + TCP_HLEN, gso_size, tcp_start, TCP_CHECK_OFFSET)
        with Namespace(ns), socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock:
            sock.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
            sock.bind((device, 0))
            sock.send(struct.pack("=BBHHHH", *fields) + frame)

    def op_tap_recv(self, id, timeout):
        """Wait for one inbound frame, then drain the queue: [[time, frame], ...]."""
        sock = self.files[id]
        deadline = time.monotonic() + timeout
        frames = []
        while True:
            wait = 0 if frames else max(0, deadline - time.monotonic())
            if not select.select([sock], [], [], wait)[0]:
                return frames
            frame, ancillary, _, address = sock.recvmsg(65535, 64)
            if address[2] == PACKET_OUTGOING:
                continue
            stamp = 0.0
            for level, kind, data in ancillary:
                if (level, kind) == (socket.SOL_SOCKET, SO_TIMESTAMPNS):
                    seconds, nanoseconds = struct.unpack("@qq", data[:16])
                    stamp = seconds + nanoseconds / 1e9
            frames.append([stamp, frame.decode("latin-1")])

    # Module counters, nft counters and marker files

    def op_stats(self):
        return {path.name: int(path.read_text()) for path in STATS_ROOT.iterdir()} if STATS_ROOT.exists() else {}

    def op_wait_stat(self, name, comparison, value, timeout):
        """Return [all stats, satisfied]."""
        path = STATS_ROOT / name
        compare = COMPARISONS[comparison]
        # Poll one file so that short-lived values are not missed; read the
        # others only when the wait ends.
        _, done = poll_until(lambda: (None, compare(int(path.read_text()), value)), timeout)
        return [self.op_stats(), done]

    def op_counters(self, ns, family, table):
        with Namespace(ns):
            ruleset = subprocess.run(
                ["nft", "-j", "list", "table", family, table], capture_output=True, text=True, check=True
            )
        packets = {}
        for item in json.loads(ruleset.stdout)["nftables"]:
            rule = item.get("rule", {})
            for expr in rule.get("expr", []):
                if "counter" in expr:
                    packets[rule.get("comment", "")] = expr["counter"]["packets"]
        return packets

    def op_wait_counter(self, ns, family, table, comment, minimum, timeout):
        """Return [packets, satisfied]."""

        def check():
            packets = self.op_counters(ns, family, table)[comment]
            return packets, packets >= minimum

        return poll_until(check, timeout)

    def op_wait_path(self, path, timeout):
        return poll_until(lambda: (None, os.path.exists(path)), timeout)[1]

    # Kernel log cursors. Reading /dev/kmsg is synchronous: everything printk'd
    # before the request is returned, so an absent message is really absent.

    def op_kmsg_open(self):
        file = os.fdopen(os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK), "rb", buffering=0)
        os.lseek(file.fileno(), 0, os.SEEK_END)
        return self.add(file)

    def op_kmsg_read(self, id):
        lines = []
        while True:
            try:
                record = os.read(self.files[id].fileno(), 16384)
            except BlockingIOError:
                return lines
            except OSError as exc:
                if exc.errno != errno.EPIPE:
                    raise
                lines.append("(kernel log records were overwritten before they were read)")
                continue
            text = record.decode(errors="replace").split(";", 1)[1]
            lines.append(text.split("\n", 1)[0])


def main():
    # Frames injected from one CPU share one softirq backlog. That FIFO order is
    # what makes RawPeer.barrier() prove that an earlier frame was handled.
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    agent = Agent()
    for line in sys.stdin:
        request = json.loads(line)
        try:
            reply = {"ok": getattr(agent, f"op_{request['op']}")(**request["args"])}
        except Exception as exc:  # Reported to, and raised in, the calling test.
            reply = {"error": f"{type(exc).__name__}: {exc}"}
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    main()
