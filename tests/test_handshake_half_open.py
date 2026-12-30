"""Half-open handshakes: SYN/SYN|ACK loss retries, retry exhaustion, half-open limits, SYN_SENT queueing."""

import pytest

from endpoints import RawPeer
from guest import wire
from helpers import (
    NS_ADDR_A,
    NS_ADDR_B,
    PORTS_A,
    PORTS_B,
    assert_module_stats,
    cleanup_netns_topology,
    ensure_netns_topology,
    load_managed_module,
    read_module_stats,
    run_ping_pong,
    wait_for_flows_current,
)

PEER_ISN = 4095
# Timers are counted in jiffies, at least 100 per second.
JIFFY_SEC = 0.01


def assert_retransmitted(first, second, timeout_ms):
    assert second.time - first.time >= timeout_ms / 1000 - 2 * JIFFY_SEC


def extra_peers(vm, peer, count):
    """Peers on other ports of the same address, facing the same module endpoint."""
    return [RawPeer(vm, peer.local._replace(port=peer.local.port + 1 + i), peer.module) for i in range(count)]


def test_syn_loss_is_retried(raw_link, vm):
    app, peer = raw_link(handshake_timeout_ms=200, handshake_retries=100)
    app.send("queued")
    lost = peer.expect("syn")
    retry = peer.expect("syn", seq=lost.seq)
    assert_retransmitted(lost, retry, 200)

    peer.send("syn|ack", seq=PEER_ISN, ack=retry.seq + 1)
    # More retries may be on their way until the module has seen the SYN|ACK.
    while (segment := peer.expect(None, payload=None)).flags == wire.TCP_FLAGS["syn"]:
        pass
    assert (segment.flags, segment.payload) == (wire.TCP_FLAGS["ack"], b"queued")
    assert_module_stats(vm, flows_created=1, flows_established=1, udp_packets_dropped=0)


@pytest.mark.parametrize("ipv6", [False, True], ids=["ipv4", "ipv6"])
def test_synack_loss_is_retried(raw_link, vm, request, ipv6):
    if ipv6:
        request.getfixturevalue("ipv6_runtime")
    app, peer = raw_link(ipv6, handshake_timeout_ms=200, handshake_retries=100)
    lost = peer.half_open(PEER_ISN)
    retry = peer.expect("syn|ack", seq=lost.seq, ack=PEER_ISN + 1)
    assert_retransmitted(lost, retry, 200)

    peer.send_data("completes-after-loss")
    app.expect("completes-after-loss")
    assert_module_stats(vm, flows_created=1, flows_established=1)


@pytest.mark.parametrize("state", ["syn_sent", "syn_rcvd"])
def test_half_open_retry_exhaustion_releases_flow_slot(raw_link, vm, state):
    retries = 2
    app, peer = raw_link(half_open_limit=1, handshake_timeout_ms=200, handshake_retries=retries)
    if state == "syn_sent":
        app.send("abandoned")
        first = peer.expect("syn")
    else:
        first = peer.half_open(PEER_ISN)
    flags = wire.format_flags(first.flags)
    previous = first
    for _ in range(retries):
        retry = peer.expect(flags, seq=first.seq, ack=first.ack)
        assert_retransmitted(previous, retry, 200)
        previous = retry
    reset = peer.expect(None)
    assert reset.flags & wire.TCP_FLAGS["rst"]
    assert_retransmitted(previous, reset, 200)
    peer.expect_silence()
    wait_for_flows_current(vm, 0)
    assert_module_stats(vm, flows_created=1, flows_established=0, handshake_retries_exhausted=1, rst_sent=1)

    # The only slot is free again.
    peer.half_open(PEER_ISN * 2)
    assert_module_stats(vm, half_open_rejected=0)


def test_duplicate_syn_does_not_use_up_the_retry_budget(raw_link, vm):
    retries = 2
    _, peer = raw_link(handshake_timeout_ms=400, handshake_retries=retries)
    first = peer.half_open(PEER_ISN)
    peer.send("syn", seq=PEER_ISN)
    # One answer to the duplicate, and still every timer retry.
    for _ in range(1 + retries):
        peer.expect("syn|ack", seq=first.seq, ack=PEER_ISN + 1)
    reset = peer.expect(None)
    assert reset.flags & wire.TCP_FLAGS["rst"]
    assert reset.time - first.time >= (retries + 1) * 0.4 - 2 * JIFFY_SEC
    assert_module_stats(vm, flows_created=1, handshake_retries_exhausted=1)


@pytest.mark.parametrize("limit, remote_limit", [(1, 1), (2, 1), (4, 3)])
def test_responder_half_open_limit_rejects_excess_bare_syns(raw_link, vm, limit, remote_limit):
    _, first = raw_link(half_open_limit=limit, handshake_timeout_ms=1000, handshake_retries=1)
    peers = [first, *extra_peers(vm, first, 4)]
    # All in one request, long before the first flow can expire.
    first.transmit([peer.build("syn", seq=PEER_ISN) for peer in peers[:4]])
    for index, peer in enumerate(peers[:4]):
        if index < remote_limit:
            peer.expect("syn|ack", ack=PEER_ISN + 1)
        else:
            peer.expect_silence()
    assert_module_stats(vm, flows_created=remote_limit, half_open_rejected=4 - remote_limit)

    # Exhausted retries release the slots.
    wait_for_flows_current(vm, 0)
    peers[4].half_open(PEER_ISN)
    assert_module_stats(vm, flows_created=remote_limit + 1, half_open_rejected=4 - remote_limit)


@pytest.mark.parametrize("limit", [1, 2])
def test_initiator_half_open_limit_rejects_excess_udp(raw_link, vm, limit):
    app, first = raw_link(half_open_limit=limit, handshake_timeout_ms=2000, handshake_retries=1)
    peers = [first, *extra_peers(vm, first, 4)]
    for index, peer in enumerate(peers[:4]):
        app.send("open", to=peer.local)
        if index < limit:
            peer.expect("syn")
        else:
            peer.expect_silence()
    rejected = 4 - limit
    assert_module_stats(vm, flows_created=limit, half_open_rejected=rejected, udp_packets_dropped=rejected)

    # Exhausted retries release the slots.
    wait_for_flows_current(vm, 0)
    app.send("reopen", to=peers[4].local)
    peers[4].expect("syn")
    assert_module_stats(vm, flows_created=limit + 1, half_open_rejected=rejected)


@pytest.mark.parametrize("limit", [1, 2])
def test_half_open_completion_releases_both_origin_slots(phantun_module, vm, limit):
    load_managed_module(phantun_module, half_open_limit=limit)
    ensure_netns_topology(vm)
    try:
        baseline = read_module_stats(vm)
        # Two distinct tuples must finish even when there is only one remote
        # slot. This checks both the initiator and responder completion release.
        for src_port, dst_port in zip(PORTS_A, PORTS_B):
            run_ping_pong(vm, NS_ADDR_A, NS_ADDR_B, src_port, dst_port)
        stats = read_module_stats(vm)
        assert stats["flows_established"] - baseline["flows_established"] == 4
        assert stats["half_open_rejected"] == baseline["half_open_rejected"]
    finally:
        cleanup_netns_topology(vm)


def test_duplicate_outbound_udp_while_half_open_queues_only_one_skb(raw_link, vm):
    app, peer = raw_link()
    app.send("client-0", "client-1")
    assert_module_stats(vm, flows_created=1, udp_packets_queued=1, udp_queue_full_dropped=1, udp_packets_dropped=1)
    peer.accept(PEER_ISN, final_payload="client-0")
    peer.expect_silence()


def test_cold_start_udp_gso_superframe_queues_only_first_segment(raw_link, vm):
    app, peer = raw_link()
    chunks = [c * 1000 for c in "ABCD"]
    app.send("".join(chunks), gso=1000)
    # The superframe is split inside sendmsg(): one datagram fills the half-open
    # queue and the rest are queue-full drops.
    assert_module_stats(vm, flows_created=1, udp_packets_queued=1, udp_queue_full_dropped=3)
    peer.accept(PEER_ISN, final_payload=chunks[0])
    app.send("after-handshake")
    peer.expect("ack", "after-handshake", seq=peer.ack)
    peer.expect_silence()


@pytest.mark.parametrize("state", ["syn_sent", "syn_rcvd"])
@pytest.mark.parametrize("flags", ["ack", "ack|psh"])
def test_stale_half_open_traffic_preserves_queued_udp(raw_link, vm, flags, state):
    app, peer = raw_link()
    if state == "syn_rcvd":
        peer.half_open(PEER_ISN)
    app.send("queued")
    if state == "syn_sent":
        syn = peer.expect("syn")

    for payload in ("", "old-data", "old-data"):
        peer.send(flags, payload, seq=123456, ack=0)
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, flows_created=1, flows_current=1, flows_established=0, rst_sent=0, tcp_protocol_rejected=0)

    if state == "syn_sent":
        peer.send("syn|ack", seq=PEER_ISN, ack=syn.seq + 1)
    else:
        peer.send("ack")
    peer.expect("ack", "queued")
    peer.expect_silence()
    assert_module_stats(vm, flows_established=1, udp_packets_queued=1, udp_packets_dropped=0)


@pytest.mark.parametrize("state", ["syn_sent", "syn_rcvd"])
def test_stale_data_does_not_extend_half_open_timeout(raw_link, vm, state):
    timeout_ms, retries, stale_interval = 200, 5, 0.05
    app, peer = raw_link(handshake_timeout_ms=timeout_ms, handshake_retries=retries)
    if state == "syn_sent":
        app.send("queued")
    else:
        peer.send("syn", seq=PEER_ISN)

    # Stale data keeps arriving for twice the lifetime of the half-open flow. If it
    # refreshed the retries or the deadline, the flow would outlive the stream.
    lifetime = (retries + 1) * timeout_ms / 1000
    stale = peer.build("ack|psh", "old-data", seq=123456, ack=0)
    peer.transmit([stale] * int(2 * lifetime / stale_interval), delay=stale_interval)
    peer.barrier()

    opener = peer.queue[0]
    openers = [segment for segment in peer.queue if segment.flags == opener.flags]
    resets = [segment for segment in peer.queue if segment.flags & wire.TCP_FLAGS["rst"]]
    assert wire.format_flags(opener.flags) == ("syn" if state == "syn_sent" else "syn|ack")
    assert len(openers) == retries + 1
    assert openers + resets == peer.queue
    assert resets[0].time - opener.time >= lifetime - 2 * JIFFY_SEC

    # The first RST reports the exhausted retries. The others answer stale data
    # that arrived after the flow was gone.
    stats = read_module_stats(vm)
    assert stats["tcp_unknown_tuple_rejected"] > 0
    assert len(resets) == stats["rst_sent"] == 1 + stats["tcp_unknown_tuple_rejected"]
    assert_module_stats(vm, flows_created=1, flows_established=0, flows_current=0, handshake_retries_exhausted=1)
