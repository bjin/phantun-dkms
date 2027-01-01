"""Payload size limits, path MTU, and UDP GSO segmentation on established flows."""

import random

import pytest

from helpers import (
    NS6_ADDR_A,
    NS6_ADDR_B,
    NS_A,
    NS_ADDR_A,
    NS_ADDR_B,
    NS_B,
    PORTS_A,
    PORTS_B,
    VETH_A,
    assert_completed,
    assert_module_stats,
    cleanup_netns_topology,
    ensure_netns_topology,
    load_managed_module,
    parse_guest_json,
    read_module_stat,
    run_in_netns,
    run_netns_scenario,
    set_link_mtu,
    spawn_netns_scenario,
    wait_for_stat,
)

PEER_ISN = 4095


def test_established_flow_delivers_udp_gso_superframe(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    chunks = [c * 1000 for c in "ABCD"]
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 5,
            "timeout_sec": 20,
        },
    )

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
        assert_completed(warmup, "GSO warm-up sender")

        wait_for_stat(vm, "flows_established", ">=", 1)

        gso = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["".join(chunks)],
                "gso_size": 1000,
            },
            timeout=10,
        )
        assert_completed(gso, "UDP GSO sender")

        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "UDP GSO receiver")
        server_data = parse_guest_json(server_result.stdout, "UDP GSO receiver stdout")
        received = [entry["message"] for entry in server_data.get("received", [])]
        if received != ["warmup", *chunks]:
            pytest.fail(f"unexpected UDP GSO payloads: {received!r}")
        if read_module_stat(vm, "oversized_payloads_dropped") != 0:
            pytest.fail("UDP GSO superframe was treated as an oversized payload")
    finally:
        server.terminate()
        cleanup_netns_topology(vm)


@pytest.mark.usefixtures("ipv6_runtime")
def test_ipv6_established_flow_delivers_udp_gso_superframe(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm, with_ipv6=True)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    chunks = [c * 1000 for c in "ABCD"]
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS6_ADDR_B,
            "bind_port": dst_port,
            "count": 5,
            "timeout_sec": 20,
        },
    )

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
        assert_completed(warmup, "IPv6 GSO warm-up sender")

        wait_for_stat(vm, "flows_established", ">=", 1)

        gso = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS6_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS6_ADDR_B,
                "target_port": dst_port,
                "payloads": ["".join(chunks)],
                "gso_size": 1000,
            },
            timeout=10,
        )
        assert_completed(gso, "IPv6 UDP GSO sender")

        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "IPv6 UDP GSO receiver")
        server_data = parse_guest_json(server_result.stdout, "IPv6 UDP GSO receiver stdout")
        received = [entry["message"] for entry in server_data.get("received", [])]
        if received != ["warmup", *chunks]:
            pytest.fail(f"unexpected IPv6 UDP GSO payloads: {received!r}")
        if read_module_stat(vm, "oversized_payloads_dropped") != 0:
            pytest.fail("IPv6 UDP GSO superframe was treated as an oversized payload")
    finally:
        server.terminate()
        cleanup_netns_topology(vm)


def test_every_outbound_payload_size_is_sent_unchanged(family_link, vm):
    """The free space around a payload, which the longer TCP header has to fit in, varies with its size."""
    app, peer = family_link()
    cap = 1440 if ":" in peer.module.addr else 1460
    peer.open(PEER_ISN)
    # Consecutive payloads are the same noise shifted by one byte, so misplaced or
    # stale bytes cannot pass for the right ones.
    noise = random.Random(0).randbytes(2 * cap)
    sent = 0
    for first in range(1, cap + 1, 40):
        payloads = [noise[size : 2 * size] for size in range(first, min(first + 40, cap + 1))]
        app.send(*payloads)
        for payload in payloads:
            peer.expect("ack", payload, seq=peer.ack + sent)
            sent += len(payload)
    peer.expect_silence()
    assert_module_stats(vm, udp_packets_dropped=0, flows_created=1, rst_sent=0)


def test_outbound_payload_cap_does_not_depend_on_mtu(family_link, vm):
    app, peer = family_link()
    cap = 1440 if ":" in peer.module.addr else 1460
    # With the default MTU, the route would refuse the same packets.
    set_link_mtu(vm, 3000)
    app.send("first")
    peer.accept(PEER_ISN, final_payload="first")
    app.send("X" * cap)
    peer.expect("ack", "X" * cap)
    assert_module_stats(vm, oversized_payloads_dropped=0, udp_packets_dropped=0)

    app.send("X" * (cap + 1))
    peer.expect_silence()
    assert_module_stats(vm, oversized_payloads_dropped=1, udp_packets_dropped=1, flows_current=1)
    app.send("last")
    peer.expect("ack", "last")
    assert_module_stats(vm, flows_created=1, rst_sent=0)


def test_path_mtu_payload_drop_keeps_established_flow_alive(family_link, vm):
    app, peer = family_link()
    # The largest payload whose fake-TCP packet fits the MTU. One byte more still
    # fits as UDP, so the application's own stack never has to fragment it: Linux
    # 6.14.9 to 6.14.11 refuse to do that for IPv6 and fail the send with EMSGSIZE.
    cap = 1240 if ":" in peer.module.addr else 1260
    app.send("open")
    peer.accept(PEER_ISN, final_payload="open")
    run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A, "mtu", "1300"])
    if ":" not in peer.module.addr:
        run_in_netns(vm, NS_A, ["ip", "route", "replace", f"{NS_ADDR_B}/32", "dev", VETH_A, "mtu", "lock", "1300"])
    app.send("X" * (cap + 1))
    peer.expect_silence()
    assert_module_stats(vm, oversized_payloads_dropped=1, flows_current=1)
    app.send("Y" * cap)
    # DESIGN 7.4: the sequence space of the refused payload is not reused.
    peer.expect("ack", "Y" * cap, seq=peer.ack + cap + 1)
    assert_module_stats(vm, flows_created=1, flows_established=1, rst_sent=0)


def test_outbound_gso_limits(family_link, vm):
    """A superframe that cannot be sent as one is judged datagram by datagram."""
    app, peer = family_link()
    ipv6 = ":" in peer.module.addr
    cap = 1440 if ipv6 else 1460
    app.send("open")
    peer.accept(PEER_ISN, final_payload="open")
    sent = 0

    def expect_datagrams(data, size):
        nonlocal sent
        for start in range(0, len(data), size):
            peer.expect("ack", data[start : start + size], seq=peer.ack + sent)
            sent += len(data[start : start + size])

    # The longest superframe that still fits an IP packet with a TCP header, and
    # the longest one that the application can send.
    for length in (65535 - (60 if ipv6 else 40), 65535 - (48 if ipv6 else 28)):
        data = "".join(chr(ord("A") + index % 26) for index in range(length))
        app.send(data, gso=cap)
        expect_datagrams(data, cap)
    assert_module_stats(vm, udp_packets_dropped=0)

    # Above the payload cap, only the last datagram is short enough.
    app.send("X" * (cap + 1) * 2 + "short", gso=cap + 1)
    expect_datagrams("short", cap)
    assert_module_stats(vm, oversized_payloads_dropped=2, udp_packets_dropped=2)

    # The same above the path MTU, where refused datagrams use up sequence space.
    run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A, "mtu", "1300"])
    app.send("Y" * (cap - 199) * 2 + "short", gso=cap - 199)
    sent += (cap - 199) * 2
    expect_datagrams("short", cap)
    peer.expect_silence()
    assert_module_stats(vm, oversized_payloads_dropped=4, udp_packets_dropped=4, flows_created=1, rst_sent=0)


@pytest.mark.parametrize("state", ["established", "final_ack"])
def test_inbound_payload_cap(family_link, vm, state):
    app, peer = family_link()
    # The largest datagram that fits a 1500-byte packet with a UDP header.
    cap = 1452 if ":" in peer.module.addr else 1472
    set_link_mtu(vm, 3000)

    def connect(isn):
        if state == "established":
            peer.open(isn)
        else:
            peer.half_open(isn)

    connect(PEER_ISN)
    peer.send_data("X" * cap)
    app.expect("X" * cap)
    assert_module_stats(vm, oversized_payloads_dropped=0, flows_established=1)
    peer.send("rst")
    peer.drop_pure_acks()

    connect(PEER_ISN * 2)
    peer.send_data("X" * (cap + 1))
    peer.expect("rst|ack")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, oversized_payloads_dropped=1, tcp_protocol_rejected=1, flows_current=0)

    # GRO does not hide the size. The first segment ends the flow, so the second is refused as unknown.
    connect(PEER_ISN * 3)
    peer.send_batch("X" * (cap + 1), "short")
    peer.expect("rst|ack")
    peer.expect("rst|ack")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, oversized_payloads_dropped=2, tcp_unknown_tuple_rejected=1, flows_current=0)
