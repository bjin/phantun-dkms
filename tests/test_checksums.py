"""Generated fake-TCP / translated UDP checksums and inbound checksum verification."""

import socket
import struct

import pytest

from endpoints import Endpoint, UdpSocket
from guest import wire
from helpers import (
    NS6_ADDR_A,
    NS6_ADDR_B,
    NS_A,
    NS_ADDR_A,
    NS_ADDR_B,
    NS_B,
    PORTS_A,
    PORTS_B,
    RAW_PEER_PORT,
    VETH_A,
    VETH_B,
    assert_completed,
    assert_module_stats,
    cleanup_netns_topology,
    ensure_netns_topology,
    load_managed_module,
    parse_guest_json,
    run_in_netns,
    run_netns_scenario,
    set_link_mtu,
    spawn_netns_scenario,
    wait_for_stat,
)


def test_netns_generated_fake_tcp_checksum_state_is_valid_or_partial(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    payload = "checksum-v4"
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 2,
            "timeout_sec": 20,
        },
    )
    capture = None

    try:
        warmup = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["warmup"],
            },
            timeout=10,
        )
        assert_completed(warmup, "checksum warm-up sender")

        wait_for_stat(vm, "flows_established", ">=", 1)

        capture = spawn_netns_scenario(
            vm,
            NS_B,
            "capture_tcp_packet",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payload": payload,
                "timeout_sec": 20,
            },
        )
        sender = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": [payload],
            },
            timeout=10,
        )
        assert_completed(sender, "checksum payload sender")

        capture_result = capture.communicate(timeout=20)
        assert_completed(capture_result, "checksum capture")
        captured = parse_guest_json(capture_result.stdout, "checksum capture stdout")
        # Regression guard for the pseudo-header seed. Depending on the capture
        # point, the checksum may already be resolved or still CHECKSUM_PARTIAL.
        if captured.get("csum_state") not in ("valid", "partial_seed"):
            pytest.fail(f"generated fake-TCP checksum state is invalid: {captured!r}")

        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "checksum receiver")
    finally:
        if capture is not None:
            capture.terminate()
        server.terminate()
        cleanup_netns_topology(vm)


@pytest.mark.usefixtures("ipv6_runtime")
def test_ipv6_generated_fake_tcp_checksum_state_is_valid_or_partial(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm, with_ipv6=True)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    payload = "checksum-v6"
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS6_ADDR_B,
            "bind_port": dst_port,
            "count": 2,
            "timeout_sec": 20,
        },
    )
    capture = None

    try:
        warmup = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS6_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS6_ADDR_B,
                "target_port": dst_port,
                "payloads": ["warmup"],
            },
            timeout=10,
        )
        assert_completed(warmup, "IPv6 checksum warm-up sender")

        wait_for_stat(vm, "flows_established", ">=", 1)

        capture = spawn_netns_scenario(
            vm,
            NS_B,
            "capture_tcp_packet",
            {
                "bind_addr": NS6_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS6_ADDR_B,
                "target_port": dst_port,
                "payload": payload,
                "timeout_sec": 20,
            },
        )
        sender = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS6_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS6_ADDR_B,
                "target_port": dst_port,
                "payloads": [payload],
            },
            timeout=10,
        )
        assert_completed(sender, "IPv6 checksum payload sender")

        capture_result = capture.communicate(timeout=20)
        assert_completed(capture_result, "IPv6 checksum capture")
        captured = parse_guest_json(capture_result.stdout, "IPv6 checksum capture stdout")
        # Regression guard for the pseudo-header seed. Depending on the capture
        # point, the checksum may already be resolved or still CHECKSUM_PARTIAL.
        if captured.get("csum_state") not in ("valid", "partial_seed"):
            pytest.fail(f"IPv6 generated fake-TCP checksum state is invalid: {captured!r}")

        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "IPv6 checksum receiver")
    finally:
        if capture is not None:
            capture.terminate()
        server.terminate()
        cleanup_netns_topology(vm)


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
@pytest.mark.parametrize("gso", [False, True], ids=["datagrams", "gso"])
def test_netns_translated_udp_checksums_cover_payload_boundaries(phantun_module, vm, ipv6, gso):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm, with_ipv6=ipv6)
    # Raw sockets would read a superframe that crossed the link as one packet.
    run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A, "gso_max_segs", "1"])
    src_addr, dst_addr = (NS6_ADDR_A, NS6_ADDR_B) if ipv6 else (NS_ADDR_A, NS_ADDR_B)
    src_port, dst_port = PORTS_A[0], PORTS_B[0]
    # Odd GSO segments exercise checksum boundaries after segmentation; normal
    # sends cover tiny odd lengths and the largest translated payload per family.
    payloads = (
        [c * 1439 for c in "ABCD"]
        if gso
        else ["A", "BCD", "e" * 17, "f" * 127, "g" * 1439, "h" * (1440 if ipv6 else 1460)]
    )
    server = capture = None
    try:
        server = spawn_netns_scenario(
            vm,
            NS_B,
            "recv_many_reply",
            {
                "bind_addr": dst_addr,
                "bind_port": dst_port,
                "count": len(payloads) + 1,
                "replies": ["ready"],
                "timeout_sec": 20,
            },
        )
        warmup = run_netns_scenario(
            vm,
            NS_A,
            "ping_client",
            {
                "bind_addr": src_addr,
                "bind_port": src_port,
                "target_addr": dst_addr,
                "target_port": dst_port,
                "payload": "warmup",
            },
            timeout=10,
        )
        assert_completed(warmup, "UDP checksum warm-up")
        if parse_guest_json(warmup.stdout, "UDP checksum warm-up")["reply"] != "ready":
            pytest.fail("UDP checksum warm-up did not reach the receiver")

        capture = spawn_netns_scenario(
            vm,
            NS_B,
            "capture_udp_packets",
            {
                "bind_addr": src_addr,
                "bind_port": src_port,
                "target_addr": dst_addr,
                "target_port": dst_port,
                "count": len(payloads),
                "timeout_sec": 20,
            },
        )
        sender = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": src_addr,
                "bind_port": src_port,
                "target_addr": dst_addr,
                "target_port": dst_port,
                "payloads": ["".join(payloads)] if gso else payloads,
                "gso_size": 1439 if gso else None,
            },
            timeout=10,
        )
        assert_completed(sender, "UDP checksum boundary sender")
        capture_result = capture.communicate(timeout=25)
        assert_completed(capture_result, "translated UDP checksum capture")
        packets = parse_guest_json(capture_result.stdout, "UDP checksum capture")["packets"]
        if [packet["payload"] for packet in packets] != payloads:
            pytest.fail(f"translated UDP payload boundaries changed: {packets!r}")
        # veth passes the sender's CHECKSUM_PARTIAL on, and so does the module.
        if not all(packet["checksum"] in ("valid", "partial_seed") for packet in packets):
            pytest.fail(f"translated UDP checksum is invalid: {packets!r}")
        server_result = server.communicate(timeout=25)
        assert_completed(server_result, "UDP checksum boundary receiver")
        received = parse_guest_json(server_result.stdout, "UDP checksum receiver")["received"]
        if [entry["message"] for entry in received] != ["warmup", *payloads]:
            pytest.fail(f"application UDP payload boundaries changed: {received!r}")
    finally:
        if capture is not None:
            capture.terminate()
        if server is not None:
            server.terminate()
        cleanup_netns_topology(vm)


def zero_checksum_payload(src, dst):
    """Return a payload whose UDP checksum is computed as zero, which is sent as 0xFFFF."""
    header = struct.pack("!HHHH", RAW_PEER_PORT, PORTS_A[0], 10, 0)
    pseudo = wire.pseudo_header(wire.address_bytes(src), wire.address_bytes(dst), socket.IPPROTO_UDP, 10)
    return wire.checksum(pseudo + header).to_bytes(2, "big")


def test_verified_tcp_checksum_becomes_a_valid_udp_checksum(family_link, vm):
    """The module derives it from the TCP checksum, without looking at the payload."""
    app, peer = family_link()
    set_link_mtu(vm, 3000)
    src, dst = peer.local.addr, peer.module.addr
    largest = 1452 if wire.is_ipv6(src) else 1472
    payloads = [b"A", b"BCD", b"e" * 1439, b"f" * largest, bytes(64), b"\xff" * 65, zero_checksum_payload(src, dst)]
    # Twice each: as they are, and behind TCP options.
    sent = [(payload, options) for options in (b"", b"\x01" * 8) for payload in payloads]
    peer.open(4095)
    capture = spawn_netns_scenario(
        vm,
        NS_A,
        "capture_udp_packets",
        {
            "bind_addr": src,
            "bind_port": RAW_PEER_PORT,
            "target_addr": dst,
            "target_port": PORTS_A[0],
            "count": len(sent),
            "timeout_sec": 20,
        },
    )
    for payload, options in sent:
        peer.send("ack", payload, tcp_options=options)
        peer.seq += len(payload)
    result = capture.communicate(timeout=25)
    assert_completed(result, "translated UDP capture")
    packets = parse_guest_json(result.stdout, "translated UDP capture")["packets"]
    assert [packet["payload"].encode("latin-1") for packet in packets] == [payload for payload, _ in sent]
    assert [packet["checksum"] for packet in packets] == ["valid"] * len(sent)
    app.expect(*(payload for payload, _ in sent))


@pytest.mark.parametrize("flags, payload", [("syn", ""), ("ack", "junk")], ids=["syn", "unknown-ack"])
def test_bad_tcp_checksum_is_silently_dropped(family_link, vm, flags, payload):
    _, peer = family_link()
    peer.send(flags, payload, seq=4095, corrupt_tcp_checksum=True)
    peer.expect_silence()
    assert_module_stats(vm, bad_checksum_dropped=1, flows_created=0, rst_sent=0, tcp_protocol_rejected=0)


@pytest.mark.parametrize("vlans", [False, True], ids=["untagged", "vlans"])
@pytest.mark.parametrize("udpcsum", ["udpcsum", "noudpcsum"])
def test_checksums_inside_vxlan_are_completed(phantun_module, vm, udpcsum, vlans):
    """VXLAN leaves the checksum of the packet it carries to the network card.

    With VLANs below and inside the tunnel, the packet has less headroom than the
    TCP header and the link layer need, and the module has to make room first.
    """
    source, target = 2222, 4444
    # VXLAN chooses either of two source ports.
    load_managed_module(phantun_module, managed_local_ports=f"{source},{source + 1},{target}")
    ensure_netns_topology(vm)

    def add_vlan(link, name):
        return f"ip link add link {link} name {name} up type vlan id 5"

    ends = []
    for namespace, veth, host, peer in ((NS_A, VETH_A, 1, 2), (NS_B, VETH_B, 2, 1)):
        underlay, overlay = ("below2", "inside2") if vlans else (veth, "vx0")
        commands = [
            # Older kernels reserve no headroom for the first tag, which veth stores outside the packet.
            *([add_vlan(veth, "below1"), add_vlan("below1", "below2")] if vlans else []),
            f"ip addr add 10.98.0.{host}/24 dev {underlay}",
            f"ip link add vx0 up type vxlan id 7 local 10.98.0.{host} remote 10.98.0.{peer}"
            f" srcport {source} {source + 1} dstport {target} {udpcsum}",
            *([add_vlan("vx0", "inside1"), add_vlan("inside1", "inside2")] if vlans else []),
            f"ip addr add 10.99.0.{host}/24 dev {overlay}",
        ]
        run_in_netns(vm, namespace, " && ".join(commands))
        ends.append(Endpoint(namespace, overlay, f"10.99.0.{host}", 9000))
    app_a, app_b = UdpSocket(vm, *ends), UdpSocket(vm, *reversed(ends))
    app_a.send("request")
    app_b.expect("request")
    app_b.send("reply")
    app_a.expect("reply")
    wait_for_stat(vm, "flows_established", ">=", 1)
