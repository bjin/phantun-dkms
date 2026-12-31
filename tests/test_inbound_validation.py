"""Inbound fake-TCP classification: flag/ACK/sequence validation and unknown-tuple RSTs."""

import pytest

from helpers import assert_module_stats

# Peer ISNs must be aligned to 4095.
PEER_ISN = 4095


def assert_new_flow_works(app, peer):
    """Whatever was rejected before must not keep the tuple from opening normally."""
    app.send("fresh-flow")
    peer.accept(PEER_ISN * 2, final_payload="fresh-flow")


@pytest.mark.parametrize(
    "flags, payload",
    [
        ("syn|fin", ""),
        ("syn|psh", ""),
        ("syn|urg", ""),
        ("syn", "early-data"),
    ],
)
def test_syn_that_is_not_bare_is_rejected_without_creating_flow(family_link, vm, flags, payload):
    app, peer = family_link()
    peer.send(flags, payload, seq=PEER_ISN)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0, tcp_protocol_rejected=1, rst_sent=1)
    assert_new_flow_works(app, peer)


@pytest.mark.parametrize("seq", [1, PEER_ISN + 1, 0xFFFFFFFF])
def test_misaligned_syn_is_rejected_without_creating_flow(family_link, vm, seq):
    app, peer = family_link()
    peer.send("syn", seq=seq)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0, tcp_misaligned_syn_rejected=1, tcp_protocol_rejected=1, rst_sent=1)
    assert_new_flow_works(app, peer)


@pytest.mark.parametrize("state", ["syn_rcvd", "established"])
def test_misaligned_syn_destroys_responder_flow(family_link, vm, state):
    _, peer = family_link()
    if state == "syn_rcvd":
        peer.half_open(PEER_ISN)
    else:
        peer.open(PEER_ISN)
    peer.send("syn", seq=PEER_ISN * 2 + 1)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_current=0, flows_created=1, tcp_misaligned_syn_rejected=1, replacements_accepted=0)


def test_misaligned_syn_keeps_the_initiator_flow(family_link, vm):
    """DESIGN 7.1: while waiting for a SYN|ACK, rejecting a misaligned SYN does not end the flow."""
    app, peer = family_link()
    app.send("queued")
    syn = peer.expect("syn")
    # Such a low ISN would win the tie-break if alignment were ignored.
    peer.send("syn", seq=1)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(
        vm,
        flows_current=1,
        tcp_misaligned_syn_rejected=1,
        tcp_protocol_rejected=1,
        collisions_won=0,
        collisions_lost=0,
    )

    peer.send("syn|ack", seq=PEER_ISN, ack=syn.seq + 1)
    peer.expect("ack", "queued", seq=syn.seq + 1, ack=PEER_ISN + 1)
    assert_module_stats(vm, flows_created=1, flows_established=1, rst_sent=1)


def test_fragmented_syn_is_rejected_without_creating_flow(raw_link, vm):
    _, peer = raw_link()
    more_fragments = 0x2000
    peer.send("syn", seq=PEER_ISN, frag_off=more_fragments)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0)


def test_opening_syns_are_aligned_and_unpredictable(family_link):
    app, peer = family_link()
    isns = []
    for _ in range(6):
        app.send("open")
        syn = peer.expect("syn", ack=0)
        assert syn.seq % 4095 == 0
        isns.append(syn.seq)
        peer.send("rst")
        peer.expect_silence()
    # Equal steps would let an observer predict the next one.
    steps = {(b - a) & 0xFFFFFFFF for a, b in zip(isns, isns[1:])}
    assert len(set(isns)) == 6 and len(steps) > 1, isns


@pytest.mark.parametrize("offset, won", [(0, 0), (4095, 1)], ids=["exact-tie", "higher-isn"])
def test_collision_that_does_not_win_keeps_the_initiator(family_link, vm, offset, won):
    app, peer = family_link()
    app.send("queued")
    syn = peer.expect("syn")
    if offset and syn.seq + offset > 0xFFFFFFFF:
        pytest.skip("random initiator ISN is the largest one; no higher collision ISN exists")
    peer.send("syn", seq=syn.seq + offset)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_current=1, collisions_won=won, collisions_lost=0)

    peer.send("syn|ack", seq=PEER_ISN, ack=syn.seq + 1)
    peer.expect("ack", "queued", seq=syn.seq + 1, ack=PEER_ISN + 1)
    assert_module_stats(vm, flows_established=1, rst_sent=0)


@pytest.mark.parametrize(
    "flags, payload, ack_offset",
    [
        ("syn|ack|fin", "", 1),
        ("syn|ack|psh", "", 1),
        ("syn|ack|urg", "", 1),
        ("ack|fin", "", 1),
        ("ack|urg", "", 1),
        ("syn|ack", "early-data", 1),
        ("syn|ack", "", 0),
        ("syn|ack", "", 2),
        ("syn", "early-data", 0),
    ],
)
def test_malformed_handshake_control_removes_syn_sent(family_link, vm, flags, payload, ack_offset):
    app, peer = family_link()
    app.send("queued")
    syn = peer.expect("syn")
    peer.send(flags, payload, seq=PEER_ISN, ack=syn.seq + ack_offset if "ack" in flags else 0)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_established=0, flows_current=0)


@pytest.mark.parametrize("flags", ["ack", "ack|psh"])
@pytest.mark.parametrize("payload", ["", "junk"])
def test_wrong_final_ack_retains_half_open_until_valid_completion(family_link, vm, flags, payload):
    app, peer = family_link()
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
def test_unsupported_final_ack_flags_are_rejected_with_rstack(family_link, vm, flags):
    _, peer = family_link()
    peer.half_open(PEER_ISN)
    peer.send(flags)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_established=0, flows_current=0)


@pytest.mark.parametrize("flags", ["rst", "rst|ack", "syn|ack|rst"])
@pytest.mark.parametrize("state", ["syn_sent", "syn_rcvd", "established"])
def test_rst_removes_flow_silently(family_link, vm, state, flags):
    app, peer = family_link()
    if state == "syn_sent":
        app.send("abandoned")
        peer.expect("syn")
    elif state == "syn_rcvd":
        peer.half_open(PEER_ISN)
    else:
        peer.open(PEER_ISN)
    peer.send(flags)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=1, flows_current=0, rst_sent=0, tcp_protocol_rejected=0)
    assert_new_flow_works(app, peer)
    assert_module_stats(vm, flows_created=2, flows_current=1)


@pytest.mark.parametrize("flags", ["rst", "rst|ack", "syn|rst"])
def test_unknown_rst_is_ignored(family_link, vm, flags):
    _, peer = family_link()
    peer.send(flags, seq=PEER_ISN)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0, rst_sent=0, tcp_protocol_rejected=0)


@pytest.mark.parametrize("flags", ["psh", "ack|fin", "ack|urg"])
def test_established_payload_with_invalid_flags_tears_down_flow(family_link, vm, flags):
    app, peer = family_link()
    peer.open(PEER_ISN)
    peer.send(flags, "blocked")
    peer.expect("rst|ack")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, flows_established=1, flows_current=0)


def test_established_ack_psh_payload_is_accepted(family_link, vm):
    app, peer = family_link()
    peer.open(PEER_ISN)
    peer.send_data("accepted", flags="ack|psh")
    app.expect("accepted")
    peer.expect("ack", ack=peer.seq)
    peer.expect_silence()
    assert_module_stats(vm, flows_current=1, rst_sent=0)


def test_established_pure_ack_does_not_advance_payload_ack(family_link):
    app, peer = family_link()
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


def test_unknown_synack_is_rejected_without_creating_flow(family_link, vm):
    app, peer = family_link()
    peer.send("syn|ack", seq=12345, ack=1)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0)
    assert_new_flow_works(app, peer)


def test_unknown_ack_payload_is_rejected_with_rstack(family_link, vm):
    app, peer = family_link()
    peer.send("ack", "junk", seq=12345, ack=67890)
    peer.expect("rst|ack")
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, flows_created=0, tcp_protocol_rejected=1, tcp_unknown_tuple_rejected=1)
    assert_new_flow_works(app, peer)


@pytest.mark.parametrize("flags", ["", "psh|urg"], ids=["no-flags", "psh-urg"])
def test_unknown_segment_without_syn_or_ack_is_rejected(family_link, vm, flags):
    _, peer = family_link()
    peer.send(flags, "junk", seq=PEER_ISN)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_created=0, tcp_unknown_tuple_rejected=1, rst_sent=1)


def test_unknown_tuple_rst_sequence_follows_ack_flag(family_link, vm):
    _, peer = family_link()
    # RFC 793 reset generation: a segment without ACK is answered with seq=0, even
    # if its ACK field is not zero.
    peer.send("fin", seq=0x10203040, ack=0xDEADBEEF)
    peer.expect("rst|ack", seq=0, ack=0x10203041)
    # A segment with ACK is answered with its ACK number as the sequence number.
    peer.send("syn|ack", seq=0x55667788, ack=0x22334455)
    peer.expect("rst|ack", seq=0x22334455, ack=0x55667789)
    peer.expect_silence()
    assert_module_stats(vm, tcp_unknown_tuple_rejected=2, rst_sent=2)
