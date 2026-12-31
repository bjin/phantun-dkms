"""Simultaneous-open collisions, generation replacement, replacement protection, quarantine, and retired records."""

import uuid

import pytest

from helpers import (
    MANAGED_LOCAL_PORTS,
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
    make_netns_ingress_flag_drop_probe,
    make_netns_output_flag_probe,
    netns_link_mac,
    parse_guest_json,
    read_module_stats,
    received_messages,
    require_guest_command,
    require_nft_or_skip,
    run_in_netns,
    run_netns_scenario,
    spawn_netns_scenario,
    wait_for_flows_current,
    wait_for_stat_greater,
)

# Peer ISNs must be aligned to 4095. These two are far enough apart that no test
# mixes up their sequence ranges.
OLD_ISN = 4095
NEW_ISN = 4095 * 500_000


def sequence_distance(a, b):
    diff = (a - b) & 0xFFFFFFFF
    return min(diff, 0x100000000 - diff)


@pytest.mark.parametrize("saturate_remote", [False, True])
def test_syn_isn_tie_break(phantun_module, vm, saturate_remote):
    phantun_module.load(
        managed_netns="all",
        managed_local_ports=MANAGED_LOCAL_PORTS,
        half_open_limit=2 if saturate_remote else 4096,
        handshake_retries=100,
    )
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")
    if not require_guest_command(vm, "tc"):
        cleanup_netns_topology(vm)
        pytest.skip("tc is not available in the guest")

    initial_stats = read_module_stats(vm)
    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    admission_drops = []
    captures = []
    clients = []
    receive_start_file = f"/tmp/phantun-collision-receive-{uuid.uuid4().hex}"

    probe_a = make_netns_ingress_flag_drop_probe(
        vm,
        NS_A,
        VETH_A,
        [
            {
                "src_addr": NS_ADDR_B,
                "dst_addr": NS_ADDR_A,
                "src_port": dst_port,
                "dst_port": src_port,
                "flags_expr": "syn",
                "comment": "drop syn",
            }
        ],
    )
    probe_b = make_netns_ingress_flag_drop_probe(
        vm,
        NS_B,
        VETH_B,
        [
            {
                "src_addr": NS_ADDR_A,
                "dst_addr": NS_ADDR_B,
                "src_port": src_port,
                "dst_port": dst_port,
                "flags_expr": "syn",
                "comment": "drop syn",
            }
        ],
    )

    # Keep a delayed wire path, but use observed collision progress as the barrier.
    vm.run(["ip", "netns", "exec", NS_A, "tc", "qdisc", "add", "dev", VETH_A, "root", "netem", "delay", "150ms"])
    vm.run(["ip", "netns", "exec", NS_B, "tc", "qdisc", "add", "dev", VETH_B, "root", "netem", "delay", "150ms"])

    try:
        if saturate_remote:
            # Fill each namespace's sole remote-origin slot before either
            # local UDP open. Both ISN outcomes must retain local admission.
            for namespace, addr, port, peer_ns, peer_addr, peer_dev in [
                (NS_A, NS_ADDR_A, src_port, NS_B, NS_ADDR_B, VETH_B),
                (NS_B, NS_ADDR_B, dst_port, NS_A, NS_ADDR_A, VETH_A),
            ]:
                admission_drops.append(
                    make_netns_ingress_flag_drop_probe(
                        vm,
                        peer_ns,
                        peer_dev,
                        [
                            {
                                "src_addr": addr,
                                "dst_addr": peer_addr,
                                "src_port": port,
                                "dst_port": flood_port,
                                "flags_expr": "syn | ack",
                                "comment": f"hold_remote_{flood_port}",
                            }
                            for flood_port in (41001, 41002)
                        ],
                    )
                )
                run_netns_scenario(
                    vm,
                    peer_ns,
                    "send_tcp_packets",
                    {
                        "packets": [
                            {
                                "bind_addr": peer_addr,
                                "bind_port": flood_port,
                                "target_addr": addr,
                                "target_port": port,
                                "flags": "syn",
                                "seq": 4095,
                            }
                            for flood_port in (41001, 41002)
                        ]
                    },
                )
            saturated = wait_for_stat_greater(vm, "half_open_rejected", initial_stats["half_open_rejected"] + 1)
            assert saturated["flows_created"] - initial_stats["flows_created"] == 2
            assert saturated["flows_current"] - initial_stats["flows_current"] == 2
            assert saturated["half_open_rejected"] - initial_stats["half_open_rejected"] == 2
            initial_stats = saturated

        for namespace, addr, port, peer_addr, peer_port in [
            (NS_A, NS_ADDR_A, src_port, NS_ADDR_B, dst_port),
            (NS_B, NS_ADDR_B, dst_port, NS_ADDR_A, src_port),
        ]:
            captures.append(
                spawn_netns_scenario(
                    vm,
                    namespace,
                    "capture_tcp_packet",
                    {
                        "bind_addr": addr,
                        "bind_port": port,
                        "target_addr": peer_addr,
                        "target_port": peer_port,
                        "flags": "syn",
                        "include_outgoing": True,
                        "timeout_sec": 30,
                    },
                )
            )

        client_a = spawn_netns_scenario(
            vm,
            NS_A,
            "simultaneous_exchange",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payload": "pingA",
                "receive_start_file": receive_start_file,
                "barrier_timeout_sec": 30,
            },
        )
        clients.append(client_a)
        client_b = spawn_netns_scenario(
            vm,
            NS_B,
            "simultaneous_exchange",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": dst_port,
                "target_addr": NS_ADDR_A,
                "target_port": src_port,
                "payload": "pingB",
                "receive_start_file": receive_start_file,
                "barrier_timeout_sec": 30,
            },
        )
        clients.append(client_b)
        opening_isns = []
        for capture in captures:
            captured = capture.communicate(timeout=30)
            assert_completed(captured, "simultaneous-open SYN capture")
            opening_isns.append(parse_guest_json(captured.stdout, "opening SYN")["seq"])
        assert opening_isns[0] != opening_isns[1], "identical ISNs exercise the exact-tie timeout, not role selection"

        # Releasing the loser's ingress first can complete the handshake while
        # the winner's SYN-only gate still drops the losing opener: SYNACK is
        # not blocked, and the loser stops sending SYN after yielding. A fixed
        # sleep/netem delay cannot make both collision decisions observable.
        winner_gate, loser_gate = (probe_a, probe_b) if opening_isns[0] < opening_isns[1] else (probe_b, probe_a)
        winner_gate.cleanup(vm)
        winner_stats = wait_for_stat_greater(vm, "collisions_won", initial_stats["collisions_won"])
        assert winner_stats["collisions_lost"] == initial_stats["collisions_lost"]
        assert winner_stats["flows_established"] == initial_stats["flows_established"]
        loser_gate.cleanup(vm)
        vm.run(["touch", receive_start_file])

        res_a = client_a.communicate(timeout=15)
        res_b = client_b.communicate(timeout=15)
        assert_completed(res_a, "client A")
        assert_completed(res_b, "client B")

        data_a = parse_guest_json(res_a.stdout, "client A")
        data_b = parse_guest_json(res_b.stdout, "client B")
        if data_a.get("received") != "pingB":
            pytest.fail(f"client A unexpected reply: {data_a.get('received')!r}")
        if data_b.get("received") != "pingA":
            pytest.fail(f"client B unexpected reply: {data_b.get('received')!r}")

        final_stats = read_module_stats(vm)
        created_diff = final_stats["flows_created"] - initial_stats["flows_created"]
        lost_diff = final_stats["collisions_lost"] - initial_stats["collisions_lost"]

        if created_diff != 3:
            pytest.fail(
                f"expected three flow creations for simultaneous-open handoff, got {created_diff} (stats {final_stats!r})"
            )
        if lost_diff != 1:
            pytest.fail(f"expected exactly one collision loss, got {lost_diff} (stats {final_stats!r})")
        if saturate_remote:
            assert final_stats["half_open_rejected"] == initial_stats["half_open_rejected"]
            assert final_stats["collisions_won"] > initial_stats["collisions_won"]
            assert final_stats["flows_current"] - initial_stats["flows_current"] == 2

            # Completion releases exactly one local charge at each endpoint,
            # including the endpoint that is now a local-origin responder.
            # Keep the next open half-open and ensure a further open is refused.
            for namespace, addr, port, peer_ns, peer_addr, peer_dev in [
                (NS_A, NS_ADDR_A, src_port, NS_B, NS_ADDR_B, VETH_B),
                (NS_B, NS_ADDR_B, dst_port, NS_A, NS_ADDR_A, VETH_A),
            ]:
                admission_drops.append(
                    make_netns_ingress_flag_drop_probe(
                        vm,
                        peer_ns,
                        peer_dev,
                        [
                            {
                                "src_addr": addr,
                                "dst_addr": peer_addr,
                                "src_port": port,
                                "dst_port": remote_port,
                                "flags_expr": "syn",
                                "comment": f"hold_new_local_{remote_port}",
                            }
                            for remote_port in (6666, 6667)
                        ],
                    )
                )
                for remote_port in (6666, 6667):
                    run_netns_scenario(
                        vm,
                        namespace,
                        "send_many",
                        {
                            "bind_addr": addr,
                            "bind_port": port,
                            "target_addr": peer_addr,
                            "target_port": remote_port,
                            "payloads": ["next-local"],
                        },
                    )
            released = read_module_stats(vm)
            assert released["flows_created"] - final_stats["flows_created"] == 2
            assert released["flows_current"] - final_stats["flows_current"] == 2
            assert released["half_open_rejected"] - final_stats["half_open_rejected"] == 2
    finally:
        for process in captures + clients:
            process.terminate()
        vm.run(["rm", "-f", receive_start_file], check=False)
        probe_a.cleanup(vm)
        probe_b.cleanup(vm)
        vm.run(["ip", "netns", "exec", NS_A, "tc", "qdisc", "del", "dev", VETH_A, "root", "netem"], check=False)
        vm.run(["ip", "netns", "exec", NS_B, "tc", "qdisc", "del", "dev", VETH_B, "root", "netem"], check=False)
        for probe in admission_drops:
            probe.cleanup(vm)
        cleanup_netns_topology(vm)


def test_late_collision_gets_full_responder_budget(phantun_module, vm):
    phantun_module.load(
        managed_netns="all",
        managed_local_ports=MANAGED_LOCAL_PORTS,
        handshake_timeout_ms=1000,
        handshake_retries=2,
    )
    ensure_netns_topology(vm)
    peer = None
    client = None
    rst_drop = None
    try:
        require_nft_or_skip(vm)
        if not require_guest_command(vm, "tc"):
            pytest.skip("tc is not available in the guest")
        src_port = PORTS_A[0]
        peer_port = 45000  # Unmanaged raw peer, not another module endpoint.
        rst_drop = make_netns_output_flag_probe(
            vm,
            NS_B,
            [
                {
                    "src_addr": NS_ADDR_B,
                    "dst_addr": NS_ADDR_A,
                    "src_port": peer_port,
                    "dst_port": src_port,
                    "flags_expr": flags,
                    "action": "drop",
                    "comment": f"raw_peer_{label}",
                }
                for flags, label in (("rst", "rst"), ("rst | ack", "rstack"))
            ],
        )
        # Resolve neighbors before netem; delaying ARP would spend the old
        # retry lifetime before the raw peer even observes its first SYN.
        run_in_netns(vm, NS_A, ["ping", "-c", "1", "-W", "2", NS_ADDR_B])
        # T=1s, N=2: the initiator expires at 3s. The lower SYN arrives
        # around 2.2s, after both initiator retries; the final ACK at 4.4s
        # requires both a fresh timer and a fresh responder retry budget.
        # Both delays live in the guest data plane, not host SSH sleeps.
        run_in_netns(vm, NS_B, ["tc", "qdisc", "add", "dev", VETH_B, "root", "netem", "delay", "2200ms"])
        initial = read_module_stats(vm)
        peer = spawn_netns_scenario(
            vm,
            NS_B,
            "late_collision_peer",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": peer_port,
                "target_addr": NS_ADDR_A,
                "target_port": src_port,
                "reply": "late-peer-data",
                "timeout_sec": 30,
            },
        )
        client = spawn_netns_scenario(
            vm,
            NS_A,
            "send_many_recv",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": peer_port,
                "payloads": ["queued-before-late-handoff"],
                "recv_count": 1,
                "timeout_sec": 20,
            },
        )
        peer_result = peer.communicate(timeout=35)
        assert_completed(peer_result, "late collision raw peer")
        observed = parse_guest_json(peer_result.stdout, "late collision raw peer")
        if observed["local_isn"] == 0:
            pytest.skip("random initiator ISN is zero; no lower collision ISN exists")
        assert observed["payload"] == "queued-before-late-handoff"
        assert observed["syn_packets"] >= 2
        assert observed["synack_packets"] >= 2
        assert observed["synack_after_sec"] > 2
        assert observed["queued_after_sec"] > 4
        client_result = client.communicate(timeout=25)
        assert_completed(client_result, "late collision UDP client")
        delivered = parse_guest_json(client_result.stdout, "late collision UDP client")
        assert [reply["message"] for reply in delivered["replies"]] == ["late-peer-data"]
        final = read_module_stats(vm)
        assert final["collisions_lost"] - initial["collisions_lost"] == 1
        assert final["flows_created"] - initial["flows_created"] == 2
        assert final["flows_established"] - initial["flows_established"] == 1
        assert final["handshake_retries_exhausted"] == initial["handshake_retries_exhausted"]
        assert final["half_open_rejected"] == initial["half_open_rejected"]
    finally:
        if peer is not None:
            peer.terminate()
        if client is not None:
            client.terminate()
        if rst_drop is not None:
            rst_drop.cleanup(vm)
        cleanup_netns_topology(vm)


def test_established_bare_syn_replacement(module_link, vm):
    app_a, app_b = module_link()
    app_a.send("old-generation")
    app_b.expect("old-generation")
    assert_module_stats(vm, flows_created=2, flows_established=2)

    # Losing its address makes NS_A forget the flow without a RST, so that NS_B
    # still has the old generation when the next SYN arrives.
    run_in_netns(vm, NS_A, ["ip", "addr", "del", f"{NS_ADDR_A}/24", "dev", VETH_A])
    run_in_netns(vm, NS_A, ["ip", "addr", "add", f"{NS_ADDR_A}/24", "dev", VETH_A])
    assert_module_stats(vm, flows_current=1, rst_sent=0)

    app_a.send("new-generation")
    app_b.expect("new-generation")
    app_b.send("reply")
    app_a.expect("reply")
    assert_module_stats(vm, replacements_accepted=1, flows_created=4, flows_established=4, flows_current=2, rst_sent=0)


def test_replacement_protect_suppresses_initiator_bare_syn_then_expires(raw_link, vm):
    protect_ms = 5000
    app, peer = raw_link(replacement_protect_ms=protect_ms)
    app.send("opening")
    syn = peer.expect("syn")
    peer.send("syn|ack", seq=OLD_ISN, ack=syn.seq + 1)
    final_ack = peer.expect("ack", "opening")
    peer.seq, peer.ack = OLD_ISN + 1, final_ack.seq + len("opening")

    peer.send("syn", seq=NEW_ISN)
    peer.expect_silence()
    assert_module_stats(vm, replacement_protect_dropped=1, replacements_accepted=0)
    peer.send_data("still-established")
    app.expect("still-established")
    peer.drop_pure_acks()

    # Repeat the SYN past the deadline. If a suppressed SYN extended the window,
    # none of these would ever be accepted.
    peer.transmit([peer.build("syn", seq=NEW_ISN)] * 27, delay=0.2)
    accepted = peer.expect("syn|ack", ack=NEW_ISN + 1)
    protected_for = accepted.time - final_ack.time
    # The deadline is counted in jiffies, at least 100 per second.
    assert protected_for >= protect_ms / 1000 - 0.02
    assert_module_stats(vm, replacements_accepted=1, rst_sent=0)


def test_duplicate_synack_is_acknowledged_without_rewinding_sequence(family_link, vm):
    app, peer = family_link()
    app.send("first")
    syn = peer.accept(OLD_ISN, final_payload="first")
    # The duplicates are older than data in both directions, so only the stored
    # ISNs identify them as this generation's.
    peer.send_data("reply")
    app.expect("reply")
    peer.drop_pure_acks()
    for _ in range(5):
        peer.send("syn|ack", seq=OLD_ISN, ack=syn.seq + 1)
        peer.expect("ack", seq=peer.ack, ack=peer.seq)
    peer.expect_silence()
    app.send("second")
    peer.expect("ack", "second", seq=peer.ack, ack=peer.seq)
    assert_module_stats(vm, flows_created=1, flows_current=1, rst_sent=0)


def test_duplicate_syn_is_answered_without_replacing_the_flow(family_link, vm):
    app, peer = family_link()
    synack = peer.open(OLD_ISN)
    peer.send_data("request")
    app.expect("request")
    app.send("reply")
    peer.drop_pure_acks()
    peer.expect("ack", "reply")
    peer.send("syn", seq=OLD_ISN)
    peer.expect("syn|ack", seq=synack.seq, ack=OLD_ISN + 1)
    peer.expect_silence()
    peer.send_data("same-generation")
    app.expect("same-generation")
    assert_module_stats(vm, flows_created=1, flows_current=1, replacements_accepted=0, rst_sent=0)


def test_established_syn_fin_is_not_accepted_as_replacement(raw_link, vm):
    _, peer = raw_link()
    peer.open(OLD_ISN)
    peer.send("syn|fin", seq=NEW_ISN)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_current=0, flows_created=1, replacements_accepted=0)


def test_reopen_after_invalid_syn_honors_sequence_guard(family_link, vm):
    # With the largest guard, half of all aligned ISNs are too close to the
    # previous generation. If the guard were ignored, ten openings would all
    # happen to pass once in a thousand runs.
    guard = (1 << 30) - 1
    rounds = 11
    app, peer = family_link(reopen_guard_bytes=guard)
    previous_seq = None
    for index in range(rounds):
        payload = f"generation-{index}"
        app.send(payload)
        syn = peer.accept(OLD_ISN, final_payload=payload)
        if previous_seq is not None and sequence_distance(syn.seq, previous_seq) < guard:
            pytest.fail(f"SYN {syn.seq} of generation {index} is within {guard} of the previous {previous_seq}")
        previous_seq = peer.ack

        # A SYN|ACK that does not belong to this generation destroys the flow.
        peer.send("syn|ack", seq=12345, ack=1)
        peer.expect("rst|ack")
        peer.expect_silence()
        assert_module_stats(vm, flows_current=0, flows_created=index + 1)
    assert_module_stats(vm, flows_established=rounds, replacements_accepted=0)


def test_replacement_quarantine_drops_delayed_old_generation_packet(family_link, vm):
    app, peer = family_link(replacement_quarantine_ms=60000)
    peer.open(OLD_ISN)
    peer.send_data("old")
    app.expect("old")
    peer.expect("ack", ack=peer.seq)
    delayed = peer.build("ack", "old", seq=OLD_ISN + 1)

    peer.half_open(NEW_ISN)
    peer.transmit([delayed])
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, replacements_accepted=1, replacement_quarantine_dropped=1)

    peer.send_data("new")
    app.expect("new")
    peer.expect("ack", ack=peer.seq)
    peer.transmit([delayed])
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, replacement_quarantine_dropped=2, flows_established=2, flows_current=1, rst_sent=0)


def test_replacement_quarantine_separates_generations_in_batches(raw_link, vm):
    app, peer = raw_link(replacement_quarantine_ms=60000)
    peer.open(4095)
    peer.send_data("old generation")
    app.expect("old generation")
    old_seq, old_ack = peer.seq, peer.ack
    peer.drop_pure_acks()

    peer.open(4095 * 100_000)
    new_seq, new_ack = peer.seq, peer.ack
    peer.seq, peer.ack = old_seq - len("old generation"), old_ack
    peer.send_batch("delayed 1", "late2")
    peer.seq, peer.ack = new_seq, new_ack
    peer.send_batch("current 1", "current 2")
    app.expect("current 1", "current 2")
    assert_module_stats(vm, replacements_accepted=1, replacement_quarantine_dropped=2, rst_sent=0)


def test_replacement_quarantine_drops_half_space_old_generation_packet(raw_link, vm):
    app, peer = raw_link(replacement_quarantine_ms=60000)
    peer.open(OLD_ISN)
    # Two hops take the old generation more than half the sequence space past its
    # start, where a single signed comparison would call it older than that.
    for payload in ("jump1", "jump2"):
        peer.seq += 0x70000000
        peer.send_data(payload)
        app.expect(payload)
        peer.expect("ack", ack=peer.seq)
    delayed = peer.build("ack", "jump2", seq=peer.seq - len("jump2"))

    peer.half_open(NEW_ISN)
    peer.transmit([delayed])
    peer.expect_silence()
    app.expect_nothing()
    assert_module_stats(vm, replacements_accepted=1, replacement_quarantine_dropped=1, rst_sent=0)


def test_retired_record_cache_evicts_under_tuple_churn(phantun_module, vm):
    alias_base = "10.210.0.1"
    alias_route = "10.210.0.0/20"
    churn_count = 2049
    payload = "post-retired-churn"
    server = None

    phantun_module.load(
        managed_netns="all",
        managed_local_ports=MANAGED_LOCAL_PORTS,
        hard_idle_timeout_sec=600,
        keepalive_interval_sec=60,
    )
    ensure_netns_topology(vm)

    try:
        run_netns_scenario(
            vm,
            NS_A,
            "configure_ipv4_aliases",
            {
                "device": VETH_A,
                "base_addr": alias_base,
                "count": churn_count,
                "action": "del",
            },
            check=False,
        )
        run_netns_scenario(
            vm,
            NS_A,
            "configure_ipv4_aliases",
            {
                "device": VETH_A,
                "base_addr": alias_base,
                "count": churn_count,
                "action": "add",
            },
        )
        run_in_netns(vm, NS_B, ["ip", "route", "replace", alias_route, "dev", VETH_B])

        mac_a = netns_link_mac(vm, NS_A, VETH_A)
        baseline_stats = read_module_stats(vm)
        churn = run_netns_scenario(
            vm,
            NS_B,
            "churn_retired_records",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": 61000,
                "target_base_addr": alias_base,
                "target_ports": [PORTS_A[0]],
                "count": churn_count,
                "device": VETH_B,
                "dst_mac": mac_a,
            },
        )
        assert_completed(churn, "retired-record churn")

        wait_for_stat_greater(
            vm,
            "retired_evicted",
            baseline_stats["retired_evicted"],
            timeout=10,
        )
        wait_for_flows_current(vm, baseline_stats["flows_current"], timeout=10)
        mac_b = netns_link_mac(vm, NS_B, VETH_B)
        run_in_netns(
            vm,
            NS_A,
            ["ip", "neigh", "replace", NS_ADDR_B, "lladdr", mac_b, "dev", VETH_A, "nud", "permanent"],
        )
        run_in_netns(
            vm,
            NS_B,
            ["ip", "neigh", "replace", NS_ADDR_A, "lladdr", mac_a, "dev", VETH_B, "nud", "permanent"],
        )
        run_in_netns(vm, NS_B, ["ip", "route", "del", alias_route, "dev", VETH_B], check=False)
        run_netns_scenario(
            vm,
            NS_A,
            "configure_ipv4_aliases",
            {
                "device": VETH_A,
                "base_addr": alias_base,
                "count": churn_count,
                "action": "del",
            },
            check=False,
        )

        server = spawn_netns_scenario(
            vm,
            NS_B,
            "echo_server",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": PORTS_B[1],
                "count": 1,
                "timeout_sec": 30,
            },
        )
        client = run_netns_scenario(
            vm,
            NS_A,
            "echo_client",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": PORTS_A[1],
                "target_addr": NS_ADDR_B,
                "target_port": PORTS_B[1],
                "timeout_sec": 30,
                "payloads": [payload],
            },
            check=False,
        )
        if client.returncode != 0:
            pytest.fail(f"post-churn echo client failed: stderr={client.stderr!r} stats={read_module_stats(vm)!r}")
        client_data = parse_guest_json(client.stdout, "post-churn echo stdout")
        if client_data.get("echoed") != [payload]:
            pytest.fail(f"post-churn echo failed: {client_data!r}")

        server_result = server.communicate(timeout=10)
        assert_completed(server_result, "post-churn echo server")
        server_data = parse_guest_json(server_result.stdout, "post-churn server stdout")
        if received_messages(server_data) != [payload]:
            pytest.fail(f"unexpected post-churn server messages: {server_data!r}")
    finally:
        if server is not None and server.proc.poll() is None:
            server.terminate()
        run_in_netns(vm, NS_B, ["ip", "route", "del", alias_route, "dev", VETH_B], check=False)
        run_netns_scenario(
            vm,
            NS_A,
            "configure_ipv4_aliases",
            {
                "device": VETH_A,
                "base_addr": alias_base,
                "count": churn_count,
                "action": "del",
            },
            check=False,
        )
        cleanup_netns_topology(vm)


@pytest.mark.parametrize("useful_isn, delayed_isn", [(8190, 4095), (4095, 8190)])
def test_reordered_half_open_syn_allows_useful_retry(raw_link, vm, useful_isn, delayed_isn):
    app, peer = raw_link(replacement_quarantine_ms=60000)
    peer.half_open(useful_isn)
    # A delayed different opener cannot infer that the useful one is old. Strict
    # rejection removes this half-open, allowing a useful retry.
    peer.send("syn", seq=delayed_isn)
    peer.expect("rst|ack")
    peer.expect_silence()
    assert_module_stats(vm, flows_current=0)

    synack = peer.half_open(useful_isn)
    # Duplicates of the current opener still answer for the same responder.
    peer.send("syn", seq=useful_isn)
    peer.expect("syn|ack", seq=synack.seq, ack=useful_isn + 1)
    peer.send_data("recovered", flags="ack|psh")
    app.expect("recovered")
    peer.expect("ack", ack=peer.seq)
    peer.expect_silence()
    assert_module_stats(vm, flows_created=2, flows_established=1, replacement_quarantine_dropped=0)
