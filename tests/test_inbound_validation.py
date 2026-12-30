"""Inbound fake-TCP classification: flag/ACK/sequence validation and unknown-tuple RSTs."""

import pytest

from helpers import assert_module_stats

# Peer ISNs must be aligned to 4095.
PEER_ISN = 4095


def assert_new_flow_works(app, peer):
    """Whatever was rejected before must not keep the tuple from opening normally."""
    app.send("fresh-flow")
    peer.accept(PEER_ISN * 2, final_payload="fresh-flow")


def test_syn_fin_is_rejected_without_creating_flow(raw_link, vm):
    _, peer = raw_link()
    peer.send("syn|fin", seq=PEER_ISN)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0, rst_sent=1)


def test_fragmented_syn_is_rejected_without_creating_flow(raw_link, vm):
    _, peer = raw_link()
    more_fragments = 0x2000
    peer.send("syn", seq=PEER_ISN, frag_off=more_fragments)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0)


@pytest.mark.parametrize("flags", ["syn|ack|fin", "syn|ack|psh", "syn|ack|urg", "ack|fin", "ack|urg"])
def test_malformed_handshake_flags_do_not_complete_syn_sent(raw_link, vm, flags):
    app, peer = raw_link()
    app.send("queued")
    syn = peer.expect("syn")
    peer.send(flags, seq=PEER_ISN, ack=syn.seq + 1)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_established=0, flows_current=0)


@pytest.mark.parametrize("flags", ["ack", "ack|psh"])
@pytest.mark.parametrize("payload", ["", "junk"])
def test_wrong_final_ack_retains_half_open_until_valid_completion(raw_link, vm, flags, payload):
    app, peer = raw_link()
    synack = peer.half_open(PEER_ISN)
    peer.send(flags, payload, ack=synack.seq + 2)
    peer.expect_silence()
    assert_module_stats(vm, flows_current=1, flows_established=0, tcp_protocol_rejected=0)

    peer.send_data("fresh")
    app.expect("fresh")
    peer.expect("ack", seq=synack.seq + 1, ack=peer.seq)
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, flows_created=1, flows_established=1)


@pytest.mark.parametrize("flags", ["syn|ack", "ack|urg", "ack|fin"])
def test_unsupported_final_ack_flags_are_rejected_with_rstack(raw_link, vm, flags):
    _, peer = raw_link()
    peer.half_open(PEER_ISN)
    peer.send(flags)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_established=0, flows_current=0)


def test_rst_removes_half_open_responder_silently(raw_link, vm):
    _, peer = raw_link()
    peer.half_open(PEER_ISN)
    peer.send("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_current=0, rst_sent=0)


@pytest.mark.parametrize("flags", ["psh", "ack|fin", "ack|urg"])
def test_established_payload_with_invalid_flags_tears_down_flow(raw_link, vm, flags):
    app, peer = raw_link()
    peer.open(PEER_ISN)
    peer.send(flags, "blocked")
    peer.expect("rst|ack")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, flows_established=1, flows_current=0)


def test_established_ack_psh_payload_is_accepted(raw_link, vm):
    app, peer = raw_link()
    peer.open(PEER_ISN)
    peer.send_data("accepted", flags="ack|psh")
    app.expect("accepted")
    peer.expect("ack", ack=peer.seq)
    peer.expect_silence()
    assert_module_stats(vm, flows_current=1, rst_sent=0)


def test_established_pure_ack_does_not_advance_payload_ack(raw_link):
    app, peer = raw_link()
    peer.open(PEER_ISN)
    # An ACK-only keepalive consumes no sequence space. A future seq must not
    # move the advertised payload ACK past real later data.
    peer.send("ack", seq=peer.seq + 65536)
    peer.expect_silence()

    peer.send_data("after-ack")
    app.expect("after-ack")
    peer.expect("ack", ack=peer.seq)
    app.send("reply")
    peer.expect("ack", "reply", ack=peer.seq)


def test_unknown_synack_is_rejected_without_creating_flow(raw_link, vm):
    app, peer = raw_link()
    peer.send("syn|ack", seq=12345, ack=1)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0)
    assert_new_flow_works(app, peer)


def test_unknown_ack_payload_is_rejected_with_rstack(raw_link, vm):
    app, peer = raw_link()
    peer.send("ack", "junk", seq=12345, ack=67890)
    peer.expect("rst|ack")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, flows_created=0, tcp_protocol_rejected=1, tcp_unknown_tuple_rejected=1)
    assert_new_flow_works(app, peer)


def test_unknown_tuple_rst_sequence_follows_ack_flag(raw_link, vm):
    _, peer = raw_link()
    # RFC 793 reset generation: a segment without ACK is answered with seq=0, even
    # if its ACK field is not zero.
    peer.send("fin", seq=0x10203040, ack=0xDEADBEEF)
    peer.expect("rst|ack", seq=0, ack=0x10203041)
    # A segment with ACK is answered with its ACK number as the sequence number.
    peer.send("syn|ack", seq=0x55667788, ack=0x22334455)
    peer.expect("rst|ack", seq=0x22334455, ack=0x55667789)
    peer.expect_silence()
    assert_module_stats(vm, tcp_unknown_tuple_rejected=2, rst_sent=2)
