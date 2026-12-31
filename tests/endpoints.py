"""Synchronous endpoints inside the test VM.

`UdpSocket` is an application socket next to the module, and `RawPeer` plays the
remote fake-TCP side packet by packet. An open socket is bound and a sent packet
has been handed to the kernel when the call returns, so tests need no readiness
files or sleeps.
"""

import socket
import time
import uuid
from typing import NamedTuple

import pytest

from guest import wire


class Endpoint(NamedTuple):
    namespace: str
    device: str
    addr: str
    port: int


def as_bytes(payload):
    return payload.encode() if isinstance(payload, str) else payload


def show(payloads):
    return [payload if len(payload) <= 60 else payload[:40] + b"...(%d)" % len(payload) for payload in payloads]


class UdpSocket:
    """Application socket at one endpoint, talking to a fixed remote endpoint.

    Options are passed to the agent: device, mark, tos, header_options, gro.
    """

    def __init__(self, vm, local, remote, **options):
        self.agent = vm.agent
        self.remote = remote
        self.id = self.agent.call("udp_open", ns=local.namespace, addr=local.addr, port=local.port, **options)

    def send(self, *payloads, to=None, gso=None, zerocopy=False):
        """Send datagrams, or superframes that UDP GSO splits into gso bytes each."""
        remote = to or self.remote
        texts = [as_bytes(payload).decode("latin-1") for payload in payloads]
        self.agent.call(
            "udp_send", id=self.id, addr=remote.addr, port=remote.port, payloads=texts, gso=gso, zerocopy=zerocopy
        )

    def connect(self):
        """Only receive from the remote endpoint, and let the stack cache what it knows about the path."""
        self.agent.call("udp_connect", id=self.id, addr=self.remote.addr, port=self.remote.port)

    def unsent(self):
        """Return how many bytes of the send buffer are in use, including the kernel's overhead."""
        return self.agent.call("udp_unsent", id=self.id)

    def expect(self, *payloads, timeout=10):
        """The next datagrams must be exactly these, in this order, from the remote endpoint."""
        received = self.agent.call("udp_recv", id=self.id, count=len(payloads), timeout=timeout)
        expected = [as_bytes(payload) for payload in payloads]
        messages = [message.encode("latin-1") for message, _, _ in received]
        if messages != expected:
            pytest.fail(f"UDP application expected {show(expected)}, got {show(messages)}")
        peers = {(addr, port) for _, addr, port in received}
        if peers - {(self.remote.addr, self.remote.port)}:
            pytest.fail(f"UDP application expected datagrams from {self.remote}, got {peers}")

    def expect_merged(self, size, *payloads, timeout=10):
        """A UDP_GRO socket (gro=True) must read exactly these datagrams at once, and their common size."""
        received = self.agent.call("udp_recv_gro", id=self.id, timeout=timeout)
        assert received == [b"".join(map(as_bytes, payloads)).decode("latin-1"), size]

    def expect_nothing(self):
        """Nothing is queued now. Call RawPeer.barrier() first if the peer sent something."""
        received = self.agent.call("udp_recv", id=self.id, count=1, timeout=0)
        if received:
            pytest.fail(f"UDP application received an unexpected datagram: {received!r}")

    def close(self):
        self.agent.call("close", id=self.id)


class RawPeer:
    """Scripted fake-TCP peer of one module endpoint, on the other side of a veth pair.

    It sends and captures through a link-layer tap. An nft ingress rule drops the
    same segments behind the tap, so that the peer's own kernel never answers them
    with a RST. The peer port must not be managed by the module.

    Matching is strict: the next segment on the tuple must be the expected one, no
    raw UDP may leak onto it, and a failure prints the whole exchange. Load the module with timers that are long
    compared to the test, or expect their retransmissions and keepalives.
    """

    def __init__(self, vm, local, module):
        self.vm = vm
        self.agent = vm.agent
        self.local = local
        self.module = module
        # Next sequence number to send and next one expected, after open()/accept().
        self.seq = 0
        self.ack = 0
        self.queue = []
        self.raw_udp = []
        self.transcript = []
        self.last_echo = 0
        self.pings = 0

        table = f"raw_peer_{uuid.uuid4().hex[:8]}"
        rules = (
            f"add table netdev {table}\n"
            f"add chain netdev {table} ingress "
            f"{{ type filter hook ingress device {local.device} priority 0; policy accept; }}\n"
            f"add rule netdev {table} ingress tcp dport {local.port} drop\n"
        )
        vm.run(["ip", "netns", "exec", local.namespace, "nft", rules])
        macs = [self.agent.call("mac", ns=end.namespace, device=end.device) for end in (module, local)]
        ethertype = wire.ETH_P_IPV6 if wire.is_ipv6(local.addr) else wire.ETH_P_IP
        self.eth_header = bytes.fromhex(macs[0] + macs[1]) + ethertype.to_bytes(2, "big")
        self.tap = self.agent.call("tap_open", ns=local.namespace, device=local.device)

    # Sending

    def build(self, flags, payload=b"", *, seq=None, ack=None, **options):
        """One frame to the module; options are those of wire.build_tcp()."""
        if seq is None:
            seq = self.seq
        if ack is None:
            ack = self.ack if "ack" in flags else 0
        text = f"{flags} seq={seq & wire.U32} ack={ack & wire.U32}"
        self.transcript.append(f"  peer -> module  {text} payload={show([as_bytes(payload)])[0]!r} {options or ''}")
        return self.eth_header + wire.build_tcp(
            self.local.addr,
            self.module.addr,
            self.local.port,
            self.module.port,
            flags,
            seq=seq,
            ack=ack,
            payload=payload,
            **options,
        )

    def transmit(self, frames, delay=0):
        texts = [frame.decode("latin-1") for frame in frames]
        self.agent.call("tap_send", id=self.tap, frames=texts, delay=delay)

    def send(self, flags, payload=b"", **fields):
        """Send one segment. seq and ack default to the peer's current state, which is not advanced."""
        self.transmit([self.build(flags, payload, **fields)])

    def send_data(self, payload, flags="ack"):
        """Send in-sequence application data and advance the peer's sequence number."""
        self.send(flags, payload)
        self.seq = (self.seq + len(payload)) & wire.U32

    def send_batch(self, *payloads):
        """Send in-sequence application data as one GSO skb, like GRO makes them of single segments.

        All payloads but the last must have the same size, and the last may be shorter.
        The kernel takes no injected GSO frame with less than 8 bytes per segment.
        """
        payloads = [as_bytes(payload) for payload in payloads]
        size = len(payloads[0])
        assert size >= 8
        assert all(len(payload) == size for payload in payloads[:-1]) and 0 < len(payloads[-1]) <= size
        frame = self.build("ack", b"".join(payloads), partial_tcp_checksum=True)
        self.agent.call(
            "tap_send_gso",
            ns=self.local.namespace,
            device=self.local.device,
            frame=frame.decode("latin-1"),
            gso_size=size,
        )
        self.seq = (self.seq + sum(map(len, payloads))) & wire.U32

    # Receiving

    def _receive(self, timeout):
        """Queue what the tap captured, waiting for at least one frame until the timeout."""
        for stamp, frame in self.agent.call("tap_recv", id=self.tap, timeout=timeout):
            packet = frame.encode("latin-1")[14:]
            echo = wire.parse_echo_reply(packet)
            if echo is not None:
                # Every peer on this device captures the replies to all pings.
                if echo[0] == self.tap:
                    self.last_echo = echo[1]
                continue
            segment = wire.parse_tcp(packet, stamp)
            if segment is None:
                self._receive_udp(wire.parse_ip(packet))
                continue
            tuple_ = (segment.src, segment.sport, segment.dst, segment.dport)
            if tuple_ == (self.module.addr, self.module.port, self.local.addr, self.local.port):
                self.transcript.append(f"  module -> peer  {segment}")
                self.queue.append(segment)

    def _receive_udp(self, packet):
        ports = self.module.port.to_bytes(2, "big") + self.local.port.to_bytes(2, "big")
        if (
            packet is not None
            and (packet.src, packet.dst, packet.protocol) == (self.module.addr, self.local.addr, socket.IPPROTO_UDP)
            and packet.body[:4] == ports
        ):
            self.transcript.append(f"  module -> peer  raw UDP {show([packet.body[8:]])[0]!r}")
            self.raw_udp.append(packet.body[8:])

    def _fail(self, message):
        pytest.fail(message + "\nExchange so far:\n" + "\n".join(self.transcript))

    def expect(self, flags, payload=b"", *, seq=None, ack=None, timeout=10):
        """The next segment must match and is returned. None as flags or payload accepts any."""
        deadline = time.monotonic() + timeout
        while not self.queue:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._fail(f"expected {flags or 'a segment'}, but the module sent nothing for {timeout}s")
            self._receive(remaining)
        if self.raw_udp:
            self._fail("a datagram left the module's namespace as raw UDP")
        segment = self.queue.pop(0)

        wanted = {"flags": flags and wire.format_flags(wire.parse_flags(flags)), "seq": seq, "ack": ack}
        actual = {"flags": wire.format_flags(segment.flags), "seq": segment.seq, "ack": segment.ack}
        wrong = [
            f"{name} {value}, not {actual[name]}"
            for name, value in wanted.items()
            if value is not None and actual[name] != (value & wire.U32 if name != "flags" else value)
        ]
        if payload is not None and segment.payload != as_bytes(payload):
            wrong.append(f"payload {show([as_bytes(payload)])[0]!r}, not {show([segment.payload])[0]!r}")
        if segment.checksum == "invalid":
            wrong.append("a valid TCP checksum")
        if wrong:
            self._fail(f"expected {'; '.join(wrong)}")
        return segment

    def barrier(self, timeout=10):
        """Return once the module has handled everything this peer sent so far.

        The agent stays on one CPU. Its frames, their replies and any reinjected
        UDP pass through that CPU's softirq backlog in FIFO order, so whatever an
        earlier frame caused has arrived when the kernel answers a later ping.
        This does not hold for output from timers, or across a netem qdisc.
        """
        self.pings += 1
        self.transmit(
            [self.eth_header + wire.build_echo_request(self.local.addr, self.module.addr, self.tap, self.pings)]
        )
        deadline = time.monotonic() + timeout
        while self.last_echo != self.pings:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._fail(f"no answer to the barrier ping within {timeout}s")
            self._receive(remaining)

    def expect_silence(self):
        """The module sent nothing beyond what expect() already consumed."""
        self.barrier()
        if self.raw_udp:
            self._fail("a datagram left the module's namespace as raw UDP")
        if self.queue:
            self._fail(f"expected no reply, got {', '.join(map(str, self.queue))}")

    def expect_raw_udp(self, payload):
        """The module left this datagram alone, and sent no segment."""
        self.barrier()
        if self.raw_udp != [as_bytes(payload)] or self.queue:
            self._fail(f"expected only the raw UDP datagram {payload!r}")
        self.raw_udp.clear()

    def drop_pure_acks(self):
        """Discard pure ACKs sent so far. The module may skip the ACK for a payload
        within 250 ms of sending one itself, so whether it comes depends on timing."""
        self.barrier()
        self.queue = [segment for segment in self.queue if segment.payload or segment.flags != wire.TCP_FLAGS["ack"]]

    # Handshakes

    def accept(self, isn, final_payload=b""):
        """Answer the module's SYN, expect its final ACK, and return the SYN."""
        syn = self.expect("syn", ack=0)
        self.seq = (isn + 1) & wire.U32
        self.ack = (syn.seq + 1) & wire.U32
        self.send("syn|ack", seq=isn)
        self.expect("ack", final_payload, seq=self.ack, ack=self.seq)
        self.ack = (self.ack + len(final_payload)) & wire.U32
        return syn

    def half_open(self, isn):
        """Send a SYN, expect the module's SYN|ACK, and return it."""
        self.send("syn", seq=isn)
        synack = self.expect("syn|ack", ack=isn + 1)
        self.seq = (isn + 1) & wire.U32
        self.ack = (synack.seq + 1) & wire.U32
        return synack

    def open(self, isn):
        """Establish a flow that the peer initiates, and return the module's SYN|ACK."""
        synack = self.half_open(isn)
        self.send("ack")
        self.expect_silence()
        return synack
