"""handshake_request/handshake_response control payloads: injection, hiding, loss, and sequence slots."""

import base64

import pytest

from helpers import (
    NS_A,
    NS_ADDR_A,
    NS_ADDR_B,
    NS_B,
    PORTS_A,
    PORTS_B,
    REQ,
    RESP,
    assert_module_stats,
    kernel_has_base64_support,
    make_netns_tcp_payload_probe,
)

PEER_ISN = 4095
# The peer's first payload byte. A configured hint is expected here, and only here.
SLOT = PEER_ISN + 1


def test_handshake_request_is_injected_and_hidden_from_udp_app(module_link, vm):
    app_a, app_b = module_link(handshake_request=REQ)
    for payload in ("client-0", "client-1"):
        app_a.send(payload)
        app_b.expect(payload)
    app_b.send("reply")
    app_a.expect("reply")
    app_b.expect_nothing()
    assert_module_stats(
        vm, request_payloads_injected=1, response_payloads_injected=0, shaping_payloads_dropped=1, rst_sent=0
    )


@pytest.mark.parametrize("encoding", ["plain", "base64"])
def test_handshake_request_and_response_are_both_hidden_from_udp_apps(module_link, vm, encoding):
    request, response = REQ, RESP
    if encoding == "base64":
        if not kernel_has_base64_support(vm):
            pytest.skip("kernel lacks in-kernel base64 decode support")
        request, response = ("base64:" + base64.b64encode(hint.encode()).decode() for hint in (REQ, RESP))
    app_a, app_b = module_link(handshake_request=request, handshake_response=response)
    a = {"src_addr": NS_ADDR_A, "src_port": PORTS_A[0], "dst_addr": NS_ADDR_B, "dst_port": PORTS_B[0]}
    b = {"src_addr": NS_ADDR_B, "src_port": PORTS_B[0], "dst_addr": NS_ADDR_A, "dst_port": PORTS_A[0]}
    request_probe = make_netns_tcp_payload_probe(vm, NS_A, [{**a, "payload": REQ, "comment": "request"}])
    response_probe = make_netns_tcp_payload_probe(vm, NS_B, [{**b, "payload": RESP, "comment": "response"}])

    for index in range(2):
        app_a.send(f"client-{index}")
        app_b.expect(f"client-{index}")
        app_b.send(f"reply-{index}")
        app_a.expect(f"reply-{index}")
    app_a.expect_nothing()
    app_b.expect_nothing()
    assert request_probe.packets(vm, "request") == 1
    assert response_probe.packets(vm, "response") == 1
    assert_module_stats(vm, shaping_payloads_dropped=2, rst_sent=0)


def test_handshake_response_without_request_is_not_expected(raw_link, vm):
    app, peer = raw_link(handshake_response=RESP)
    app.send("opening")
    peer.accept(PEER_ISN, final_payload="opening")
    # The responder's first payload is application data, not a hint to hide.
    peer.send_data("first-reply")
    app.expect("first-reply")
    assert_module_stats(vm, request_payloads_injected=0, shaping_payloads_dropped=0)


def test_handshake_response_without_request_is_not_sent(raw_link, vm):
    app, peer = raw_link(handshake_response=RESP)
    synack = peer.open(PEER_ISN)
    # The first application datagram takes the sequence space that the response
    # would have used, and the peer's first payload is ordinary data.
    app.send("reply")
    peer.expect("ack", "reply", seq=synack.seq + 1)
    peer.send_data("client")
    app.expect("client")
    assert_module_stats(vm, response_payloads_injected=0, shaping_payloads_dropped=0)


def open_with_slot(raw_link, control, lost):
    """Establish a flow that expects the peer's request or response at SLOT.

    A lost hint is replaced by application data behind it. Returns (app, peer, hint).
    """
    if control == "request":
        hint = REQ
        app, peer = raw_link(handshake_request=REQ)
        peer.half_open(PEER_ISN)
    else:
        hint = RESP
        app, peer = raw_link(handshake_request=REQ, handshake_response=RESP)
        app.send("opening")
        peer.accept(PEER_ISN, final_payload=REQ)
        peer.expect("ack", "opening", seq=peer.ack)
        peer.ack += len("opening")
    if lost:
        peer.seq = SLOT + len(hint)
        peer.send_data("behind-the-hint")
        app.expect("behind-the-hint")
        peer.drop_pure_acks()
    else:
        peer.send_data(hint)
        peer.expect("ack", ack=SLOT + len(hint))
    return app, peer, hint


@pytest.mark.parametrize("delayed", [False, True], ids=["first-hint", "delayed-first-hint"])
@pytest.mark.parametrize("control", ["request", "response"])
def test_consumed_shaping_slot_delivers_wrapped_application_and_duplicates(raw_link, vm, control, delayed):
    app, peer, hint = open_with_slot(raw_link, control, lost=delayed)
    if delayed:
        peer.send("ack", hint, seq=SLOT)
        peer.expect("ack", ack=peer.seq)
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, shaping_payloads_dropped=1)

    # Simulate missing more than half a sequence space after the hint was consumed.
    # No observed small hops can retire a persistent slot for the module.
    peer.send("ack", "after-unseen-gap", seq=SLOT + 0x90000000)
    app.expect("after-unseen-gap")
    for _ in range(2):
        peer.send("ack", "wrapped-application", seq=SLOT)
        app.expect("wrapped-application")
    assert_module_stats(vm, shaping_payloads_dropped=1, flows_created=1, rst_sent=0)


def test_handshake_request_loss_does_not_drop_later_payloads(raw_link, vm):
    app, peer, _ = open_with_slot(raw_link, "request", lost=True)
    for payload in ("client-1", "client-2"):
        peer.send_data(payload)
        app.expect(payload)
    assert_module_stats(vm, flows_established=1, shaping_payloads_dropped=0, rst_sent=0)


@pytest.mark.parametrize("lose_request", [False, True], ids=["response-lost", "both-hints-lost"])
def test_lost_shaping_hints_allow_reply_without_more_client_data(raw_link, vm, lose_request):
    app, peer = raw_link(handshake_request=REQ, handshake_response=RESP)
    synack = peer.half_open(PEER_ISN)
    if lose_request:
        peer.seq += len(REQ)
    else:
        peer.send_data(REQ)
    peer.send_data("client")
    app.expect("client")

    # The peer ignores the response, never acknowledges it, and sends nothing more.
    response = peer.expect("ack", RESP, seq=synack.seq + 1)
    peer.drop_pure_acks()
    app.send("reply")
    peer.expect("ack", "reply", seq=response.seq + len(RESP), ack=peer.seq)
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, shaping_payloads_dropped=0 if lose_request else 1, flows_established=1, rst_sent=0)


def test_completion_releases_handshake_queue_with_lost_response_and_delayed_request(raw_link, vm):
    app, peer = raw_link(handshake_request=REQ, handshake_response=RESP)
    synack = peer.half_open(PEER_ISN)
    app.send("queued-reply")
    peer.expect_silence()
    assert_module_stats(vm, udp_packets_queued=1, flows_established=0)

    # Application data behind the missing request completes the handshake.
    peer.seq += len(REQ)
    peer.send_data("opening-data")
    app.expect("opening-data")
    peer.expect("ack", RESP, seq=synack.seq + 1)
    peer.expect("ack", "queued-reply", seq=synack.seq + 1 + len(RESP))
    peer.drop_pure_acks()

    peer.send("ack", REQ, seq=SLOT)
    peer.expect("ack", ack=peer.seq)
    peer.send_data("after-delayed-hint")
    app.expect("after-delayed-hint")
    app.expect_nothing()
    assert_module_stats(vm, shaping_payloads_dropped=1, flows_established=1, rst_sent=0)


def test_delayed_handshake_response_control_drop_acks_after_recent_tx(raw_link, vm):
    app, peer, _ = open_with_slot(raw_link, "response", lost=True)
    assert_module_stats(vm, shaping_payloads_dropped=0)
    suppressed = vm.agent.call("stats")["idle_acks_suppressed"]
    # The module may skip the ACK for data right after sending some itself, but
    # never the one for a hidden hint.
    app.send("recent-output")
    peer.send("ack", RESP, seq=SLOT)
    output = peer.expect("ack", "recent-output")
    control_ack = peer.expect("ack", ack=peer.seq)
    if control_ack.time - output.time > 0.2:
        pytest.skip("the guest was too slow to hit the 250 ms suppression window")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, shaping_payloads_dropped=1, idle_acks_suppressed=suppressed)


def test_delayed_handshake_request_does_not_regress_ack(raw_link, vm):
    app, peer, _ = open_with_slot(raw_link, "request", lost=True)
    peer.send("ack", REQ, seq=SLOT)
    peer.expect("ack", ack=peer.seq)
    app.send("reply")
    peer.expect("ack", "reply", ack=peer.seq)
    peer.send_data("later")
    app.expect("later")
    app.expect_nothing()
    assert_module_stats(vm, shaping_payloads_dropped=1)


def test_unconsumed_shaping_slot_disarms_after_half_space_progress(raw_link, vm):
    app, peer, _ = open_with_slot(raw_link, "request", lost=True)
    # Advance the module's ack in two hops of less than half the sequence space, so
    # that it ends exactly 2^31 past the slot, where the slot is retired.
    for payload, offset in (("jump1", 0x40000000), ("jump2", 0x80000000)):
        peer.send("ack", payload, seq=SLOT + offset - len(payload))
        app.expect(payload)
    peer.send("ack", "wrapped", seq=SLOT)
    app.expect("wrapped")
    assert_module_stats(vm, shaping_payloads_dropped=0, flows_created=1, rst_sent=0)


def test_duplicate_final_ack_during_responder_completion_is_single_winner(raw_link, vm):
    app, peer = raw_link(handshake_request=REQ, handshake_response=RESP)
    synack = peer.half_open(PEER_ISN)
    peer.transmit([peer.build("ack", REQ)] + [peer.build("ack")] * 5)
    peer.expect("ack", RESP, seq=synack.seq + 1)
    peer.drop_pure_acks()
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_established=1, response_payloads_injected=1, rst_sent=0)

    peer.seq += len(REQ)
    peer.send_data("application")
    app.expect("application")
    app.expect_nothing()


def test_only_the_hint_is_hidden_from_a_received_batch(raw_link, vm):
    app, peer = raw_link(handshake_request=REQ)
    peer.open(PEER_ISN)
    # A lost hint: its slot stays pending, but lies outside of this batch.
    peer.seq = SLOT + len("the hint")
    peer.send_batch("payload-1", "payload-2")
    app.expect("payload-1", "payload-2")
    assert_module_stats(vm, shaping_payloads_dropped=0)

    peer.seq = SLOT
    peer.send_batch("the hint", "repeated")
    app.expect("repeated")
    peer.barrier()
    app.expect_nothing()
    assert_module_stats(vm, shaping_payloads_dropped=1, udp_packets_dropped=0, rst_sent=0)
