"""Basic UDP <-> fake-TCP translation between namespaces."""

import random
import socket

import pytest

from endpoints import RawPeer, UdpSocket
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
    VETH_A,
    VETH_B,
    assert_completed,
    assert_module_stats,
    cleanup_netns_topology,
    ensure_netns_topology,
    load_managed_module,
    make_netns_output_probe,
    make_nft_probe,
    match_tuple,
    parse_guest_json,
    probe_comment,
    read_module_stats,
    require_guest_command,
    require_nft_or_skip,
    run_in_netns,
    run_netns_scenario,
    run_ping_pong,
    spawn_netns_scenario,
)


def test_netns_ping_pong_uses_tcp_output_only(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    probe_a = make_netns_output_probe(vm, NS_A, [(NS_ADDR_A, src_port, NS_ADDR_B, dst_port)])
    probe_b = make_netns_output_probe(vm, NS_B, [(NS_ADDR_B, dst_port, NS_ADDR_A, src_port)])
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "ping_server",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "reply": "pong",
        },
    )

    try:
        client_result = run_netns_scenario(
            vm,
            NS_A,
            "ping_client",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payload": "ping",
            },
        )
        server_result = server.communicate(timeout=10)

        assert_completed(client_result, "ping client")
        assert_completed(server_result, "ping server")

        server_data = parse_guest_json(server_result.stdout, "ping server stdout")
        client_data = parse_guest_json(client_result.stdout, "ping client stdout")

        if server_data.get("received") != "ping":
            pytest.fail(f"expected server to receive 'ping', got {server_data.get('received')!r}")
        if server_data.get("peer") != [NS_ADDR_A, src_port]:
            pytest.fail(f"unexpected server peer: {server_data.get('peer')!r}")
        if client_data.get("reply") != "pong":
            pytest.fail(f"expected client to receive 'pong', got {client_data.get('reply')!r}")
        if client_data.get("peer") != [NS_ADDR_B, dst_port]:
            pytest.fail(f"unexpected client peer: {client_data.get('peer')!r}")

        udp_a = probe_a.packets(vm, probe_comment("udp", NS_ADDR_A, src_port, NS_ADDR_B, dst_port))
        tcp_a = probe_a.packets(vm, probe_comment("tcp", NS_ADDR_A, src_port, NS_ADDR_B, dst_port))
        udp_b = probe_b.packets(vm, probe_comment("udp", NS_ADDR_B, dst_port, NS_ADDR_A, src_port))
        tcp_b = probe_b.packets(vm, probe_comment("tcp", NS_ADDR_B, dst_port, NS_ADDR_A, src_port))

        if udp_a != 0 or udp_b != 0:
            pytest.fail(f"raw UDP escaped LOCAL_OUT in netns: ns_a={udp_a}, ns_b={udp_b}")
        if tcp_a == 0 or tcp_b == 0:
            pytest.fail(f"expected translated TCP on both netns output paths, got ns_a={tcp_a}, ns_b={tcp_b}")
    finally:
        probe_a.cleanup(vm)
        probe_b.cleanup(vm)
        cleanup_netns_topology(vm)


@pytest.mark.usefixtures("ipv6_runtime")
def test_ipv6_udp_ping_pong_uses_tcp_output_only(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm, with_ipv6=True)
    require_nft_or_skip(vm)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    probe_a = make_netns_output_probe(vm, NS_A, [(NS6_ADDR_A, src_port, NS6_ADDR_B, dst_port)])
    probe_b = make_netns_output_probe(vm, NS_B, [(NS6_ADDR_B, dst_port, NS6_ADDR_A, src_port)])
    try:
        run_ping_pong(vm, NS6_ADDR_A, NS6_ADDR_B, src_port, dst_port)
        udp_a = probe_a.packets(vm, probe_comment("udp", NS6_ADDR_A, src_port, NS6_ADDR_B, dst_port))
        tcp_a = probe_a.packets(vm, probe_comment("tcp", NS6_ADDR_A, src_port, NS6_ADDR_B, dst_port))
        udp_b = probe_b.packets(vm, probe_comment("udp", NS6_ADDR_B, dst_port, NS6_ADDR_A, src_port))
        tcp_b = probe_b.packets(vm, probe_comment("tcp", NS6_ADDR_B, dst_port, NS6_ADDR_A, src_port))
        assert udp_a == 0 and udp_b == 0
        assert tcp_a > 0 and tcp_b > 0
    finally:
        probe_a.cleanup(vm)
        probe_b.cleanup(vm)
        cleanup_netns_topology(vm)


def test_netns_echo_ten_packets(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    payloads = [f"packet-{idx}" for idx in range(10)]
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "echo_server",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": len(payloads),
        },
    )

    try:
        client_result = run_netns_scenario(
            vm,
            NS_A,
            "echo_client",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": payloads,
            },
        )
        server_result = server.communicate(timeout=15)

        assert_completed(client_result, "echo client")
        assert_completed(server_result, "echo server")

        server_data = parse_guest_json(server_result.stdout, "echo server stdout")
        client_data = parse_guest_json(client_result.stdout, "echo client stdout")

        expected = sorted(payloads)
        server_seen = sorted(server_data.get("received", []))
        echoed = sorted(client_data.get("echoed", []))

        if server_seen != expected:
            pytest.fail(f"server payload mismatch: expected {expected}, got {server_seen}")
        if echoed != expected:
            pytest.fail(f"client echo mismatch: expected {expected}, got {echoed}")
    finally:
        cleanup_netns_topology(vm)


def test_netns_all_four_channels(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    channels = [
        {
            "src_port": PORTS_A[0],
            "dst_port": PORTS_B[0],
            "dst_addr": NS_ADDR_B,
            "message": "chan-2222-3333",
        },
        {
            "src_port": PORTS_A[0],
            "dst_port": PORTS_B[1],
            "dst_addr": NS_ADDR_B,
            "message": "chan-2222-5555",
        },
        {
            "src_port": PORTS_A[1],
            "dst_port": PORTS_B[0],
            "dst_addr": NS_ADDR_B,
            "message": "chan-4444-3333",
        },
        {
            "src_port": PORTS_A[1],
            "dst_port": PORTS_B[1],
            "dst_addr": NS_ADDR_B,
            "message": "chan-4444-5555",
        },
    ]
    servers = [
        spawn_netns_scenario(
            vm,
            NS_B,
            "multi_server",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": PORTS_B[0],
                "count": 2,
                "ack_prefix": "ack:",
            },
        ),
        spawn_netns_scenario(
            vm,
            NS_B,
            "multi_server",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": PORTS_B[1],
                "count": 2,
                "ack_prefix": "ack:",
            },
        ),
    ]

    try:
        client_result = run_netns_scenario(
            vm,
            NS_A,
            "multi_client",
            {
                "bind_addr": NS_ADDR_A,
                "bind_ports": list(PORTS_A),
                "channels": channels,
            },
            timeout=15,
        )
        server_results = [server.communicate(timeout=15) for server in servers]

        assert_completed(client_result, "multi-channel client")
        client_data = parse_guest_json(client_result.stdout, "multi-channel client stdout")

        expected_channels = {
            (entry["src_port"], entry["dst_port"]): entry["message"] for entry in client_data.get("channels", [])
        }
        if len(expected_channels) != 4:
            pytest.fail(f"expected 4 channel definitions, got {expected_channels!r}")

        received = {}
        for index, result in enumerate(server_results):
            assert_completed(result, f"multi-channel server {index}")
            server_data = parse_guest_json(result.stdout, f"multi-channel server {index} stdout")
            for entry in server_data.get("received", []):
                peer = entry.get("peer", [None, None])
                received[(peer[1], server_data.get("port"))] = entry.get("message")
                if peer[0] != NS_ADDR_A:
                    pytest.fail(f"unexpected sender address for server port {server_data.get('port')}: {peer!r}")

        if received != expected_channels:
            pytest.fail(f"server channel mismatch: expected {expected_channels}, got {received}")

        replies = {}
        for reply in client_data.get("replies", []):
            peer = reply.get("peer", [None, None])
            key = (reply.get("local_port"), peer[1])
            replies[key] = reply.get("message")
            if peer[0] != NS_ADDR_B:
                pytest.fail(f"unexpected reply address for local port {reply.get('local_port')}: {peer!r}")

        expected_replies = {key: f"ack:{message}" for key, message in expected_channels.items()}
        if replies != expected_replies:
            pytest.fail(f"reply mismatch: expected {expected_replies}, got {replies}")
    finally:
        cleanup_netns_topology(vm)


def test_zero_length_udp_is_dropped_without_flow(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    receiver = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_until_timeout",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 1,
            "timeout_sec": 1,
        },
    )
    baseline_stats = read_module_stats(vm)

    try:
        sender = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": [""],
            },
        )
        receiver_result = receiver.communicate(timeout=5)

        assert_completed(sender, "zero-length UDP sender")
        assert_completed(receiver_result, "zero-length UDP receiver")
        received = parse_guest_json(receiver_result.stdout, "zero-length UDP receiver stdout")
        if not received.get("timed_out") or received.get("received") != []:
            pytest.fail(f"zero-length UDP should not be delivered: {received!r}")

        stats_after = read_module_stats(vm)
        if stats_after["flows_created"] != baseline_stats["flows_created"]:
            pytest.fail(f"zero-length UDP must not create a flow: before={baseline_stats!r} after={stats_after!r}")
        if stats_after["flows_current"] != baseline_stats["flows_current"]:
            pytest.fail(f"zero-length UDP must not leave a flow: before={baseline_stats!r} after={stats_after!r}")
        if stats_after["udp_packets_dropped"] != baseline_stats["udp_packets_dropped"] + 1:
            pytest.fail(
                f"zero-length UDP should increment drop stats once: before={baseline_stats!r} after={stats_after!r}"
            )
    finally:
        cleanup_netns_topology(vm)


def test_sequence_numbers_count_payload_bytes_across_wrap(family_link):
    app, peer = family_link()
    # The largest aligned ISN is 256 bytes away from wrapping.
    peer.open(0xFFFFFFFF - 255)
    for size in (1, 200, 200, 1400):
        peer.send_data("i" * size)
        app.expect("i" * size)
        peer.expect("ack", seq=peer.ack, ack=peer.seq)
    for size in (1, 200, 1400):
        app.send("o" * size)
        peer.expect("ack", "o" * size, seq=peer.ack, ack=peer.seq)
        peer.ack = (peer.ack + size) & wire.U32


def test_gaps_reordering_and_duplicates_do_not_block_delivery(family_link, vm):
    """DESIGN 2.3: ACK bookkeeping must not become an admission gate for UDP data."""
    app, peer = family_link()
    peer.open(4095)
    rng = random.Random(1)
    # Each datagram leaves a gap behind it that nothing ever fills.
    datagrams = [(peer.seq + 100 * index, f"datagram-{index}") for index in range(200)]
    arrivals = datagrams + rng.sample(datagrams, 50)
    rng.shuffle(arrivals)
    peer.transmit([peer.build("ack", payload, seq=seq) for seq, payload in arrivals])
    app.expect(*(payload for _, payload in arrivals))
    app.expect_nothing()

    # The advertised ACK follows the highest sequence number seen and never goes back.
    highest = peer.seq
    for seq, payload in arrivals:
        highest = max(highest, seq + len(payload))
        peer.expect("ack", ack=highest)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_current=1, udp_packets_dropped=0, rst_sent=0)


def test_received_batch_is_delivered_and_acknowledged_as_one(family_link, vm):
    app, peer = family_link()
    peer.open(4095)
    udp = match_tuple("udp", peer.local.addr, peer.local.port, peer.module.addr, peer.module.port)
    hooks = make_nft_probe(vm, NS_A, "input", [("udp", udp, "accept")])
    batch = [bytes([65 + index]) * 1201 for index in range(9)] + [b"last"]
    peer.send_batch(*batch)
    app.expect(*batch)
    peer.expect("ack", ack=peer.seq)
    peer.expect_silence()
    assert hooks.packets(vm, "udp") == 1

    app.send("reply")
    peer.expect("ack", "reply", ack=peer.seq)
    assert_module_stats(vm, udp_packets_dropped=0, rst_sent=0, flows_created=1)


def test_late_batch_is_delivered_without_rewinding_the_ack(raw_link):
    app, peer = raw_link()
    peer.open(4095)
    start = peer.seq
    late, current = ("late 001", "late 002"), ("current1", "current2")
    peer.seq = start + 16
    peer.send_batch(*current)
    app.expect(*current)
    end = peer.seq
    peer.expect("ack", ack=end)

    peer.seq = start
    peer.send_batch(*late)
    app.expect(*late)
    for _ in late:
        peer.expect("ack", ack=end)
    peer.expect_silence()


def test_udp_gro_sockets_read_batches_of_at_most_64_datagrams(family_link, vm):
    """Applications size their buffers for the kernel's limit, which TCP GRO does not have."""
    app, peer = family_link()
    app.close()
    app = UdpSocket(vm, peer.module, peer.local, gro=True)
    peer.open(4095)
    batch = [f"datagram-{index:03}" for index in range(64)] + ["short"]
    peer.send_batch(*batch[:63], "short")
    app.expect_merged(len(batch[0]), *batch[:63], "short")
    peer.send_batch(*batch)
    for payload in batch:
        app.expect_merged(0, payload)
    assert_module_stats(vm, udp_packets_dropped=0, rst_sent=0)


def test_batch_that_completes_the_handshake_delivers_everything(raw_link, vm):
    app, peer = raw_link()
    peer.half_open(4095)
    batch = ["payload-1", "payload-2", "3"]
    peer.send_batch(*batch)
    app.expect(*batch)
    assert_module_stats(vm, flows_established=1, udp_packets_dropped=0, rst_sent=0)


def test_payloads_behind_header_options_are_delivered(family_link):
    """The IP layer parses IPv6 Hop-by-Hop options before the module removes them."""
    app, peer = family_link()
    peer.open(4095)
    for options in ({"padded_header": True}, {"tcp_options": b"\x01" * 12}):
        payload = f"behind {options}"
        peer.send("ack", payload, **options)
        peer.seq += len(payload)
        app.expect(payload)


def test_link_layer_taps_keep_the_received_segment(family_link, vm):
    """A capture shares the packet's data with the module, which translates it in place."""
    app, peer = family_link()
    peer.open(4095)
    tap = vm.agent.call("tap_open", ns=NS_A, device=VETH_A)
    frame = peer.build("ack", "captured")
    peer.transmit([frame])
    app.expect("captured")
    captured = [text.encode("latin-1") for _, text in vm.agent.call("tap_recv", id=tap, timeout=5)]
    assert frame in captured


def test_reassembled_segment_is_delivered(raw_link):
    app, peer = raw_link()
    peer.open(4095)
    # The second fragment is too long to be merged into the first one's buffer.
    payload = "fragmented" * 140
    segment = peer.build("ack", payload)[len(peer.eth_header) + 20 :]
    more_fragments, split = 0x2000, 256
    fragments = [(segment[:split], more_fragments), (segment[split:], split // 8)]
    peer.transmit(
        peer.eth_header
        + wire.build_ip(peer.local.addr, peer.module.addr, socket.IPPROTO_TCP, body, ip_id=7, frag_off=frag_off)
        for body, frag_off in fragments
    )
    app.expect(payload)


def test_batches_and_single_packets_stay_in_order(family_link, vm):
    app, peer = family_link()
    peer.open(4095)
    # Hold everything back, so that the module receives it in one softirq.
    plug = ["tc", "qdisc", "add", "dev", VETH_B, "root", "handle", "1:", "plug"]
    if run_in_netns(vm, NS_B, plug, check=False).returncode:
        pytest.skip("the plug qdisc is not available in the guest")
    peer.send_data("single 1")
    peer.send_batch("batch 1a", "batch 1b", "batch 1c")
    peer.send_data("single 2")
    peer.send_batch("batch 2a", "batch 2b")
    peer.send_data("single 3")
    app.expect_nothing()
    run_in_netns(vm, NS_B, ["tc", "qdisc", "change", *plug[3:], "release_indefinite"])
    app.expect(
        *("single 1", "batch 1a", "batch 1b", "batch 1c"),
        *("single 2", "batch 2a", "batch 2b"),
        "single 3",
    )


@pytest.mark.parametrize("cap", [1, 1440], ids=["short", "long"])
def test_outbound_packet_layouts(family_link, vm, cap):
    """The module replaces the headers in the application's packet, whatever is in front of the payload."""
    app, peer = family_link()
    peer.open(4095)
    payload = bytes(range(65, 91)) * 60
    payload = payload[:cap]
    app.send(payload)
    peer.expect("ack", payload, seq=peer.ack)
    app.send(payload, zerocopy=True)
    peer.expect("ack", payload, seq=peer.ack + cap)
    app.send(payload * 3, gso=cap)
    for index in range(2, 5):
        peer.expect("ack", payload, seq=peer.ack + index * cap)
    app.close()

    app = UdpSocket(vm, peer.module, peer.local, header_options=True)
    app.send(payload)
    peer.expect("ack", payload, seq=peer.ack + 5 * cap)
    peer.expect_silence()
    assert_module_stats(vm, udp_packets_dropped=0, rst_sent=0)


def test_queued_packet_layouts(family_link, vm):
    """A datagram that waited for the handshake is translated like any other."""
    _, peer = family_link()
    app = UdpSocket(vm, peer.module._replace(port=PORTS_A[1]), peer.local, header_options=True)
    peer = RawPeer(vm, peer.local, peer.module._replace(port=PORTS_A[1]))
    payload = b"0123456789" * 140
    app.send(payload, zerocopy=True)
    peer.accept(4095, final_payload=payload)
    app.send(payload)
    peer.expect("ack", payload, seq=peer.ack)
    assert_module_stats(vm, udp_packets_queued=1, udp_packets_dropped=0, rst_sent=0)
