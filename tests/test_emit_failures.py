"""Terminal local OUTPUT failures and transient fake-TCP output queue pressure."""

import json
import time
import uuid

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
    VETH_A,
    VETH_B,
    assert_completed,
    assert_module_stats,
    cleanup_netns_topology,
    ensure_netns_topology,
    load_managed_module,
    make_netns_ingress_flag_drop_probe,
    make_netns_ingress_payload_drop_probe,
    make_netns_output_flag_probe,
    make_netns_tcp_payload_probe,
    parse_guest_json,
    read_module_stats,
    received_messages,
    reply_messages,
    require_guest_command,
    run_in_netns,
    run_netns_scenario,
    spawn_netns_scenario,
    wait_for_flows_current,
    wait_for_stat,
    wait_for_stat_greater,
    write_guest_text,
)


def test_initial_syn_emit_failure_releases_flow_slot_and_queue(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    baseline_stats = read_module_stats(vm)
    probe = make_netns_output_flag_probe(
        vm,
        NS_A,
        [
            {
                "src_addr": NS_ADDR_A,
                "src_port": src_port,
                "dst_addr": NS_ADDR_B,
                "dst_port": dst_port,
                "flags_expr": "syn",
                "action": "drop",
                "comment": "drop_initial_syn_local_emit",
            }
        ],
    )
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 1,
            "timeout_sec": 10,
        },
    )

    try:
        first = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["must-not-leak"],
            },
        )
        assert_completed(first, "initial SYN local emit failure sender")
        if probe.packets(vm, "drop_initial_syn_local_emit") <= 0:
            pytest.fail("expected nft OUTPUT rule to drop the locally emitted SYN")

        stats_after_failure = wait_for_flows_current(vm, baseline_stats["flows_current"])
        if stats_after_failure["udp_packets_dropped"] <= baseline_stats["udp_packets_dropped"]:
            pytest.fail(f"expected failed initial SYN emit to count a UDP drop: {stats_after_failure!r}")
        if stats_after_failure["udp_translation_failed_dropped"] <= baseline_stats["udp_translation_failed_dropped"]:
            pytest.fail(
                "expected failed initial SYN emit to count a UDP translation failure, " f"got {stats_after_failure!r}"
            )

        probe.cleanup(vm)
        second = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["fresh-flow"],
            },
        )
        assert_completed(second, "fresh flow sender after failed SYN")
        server_result = server.communicate(timeout=15)
        assert_completed(server_result, "fresh flow receiver after failed SYN")
        server_data = parse_guest_json(server_result.stdout, "fresh flow receiver stdout")
        if received_messages(server_data) != ["fresh-flow"]:
            pytest.fail(f"failed initial SYN retained or delivered queued skb: {server_data!r}")
    finally:
        probe.cleanup(vm)
        cleanup_netns_topology(vm)


def test_responder_synack_emit_failure_does_not_keep_half_open_flow(phantun_module, vm):
    # A long handshake timeout leaves a quiet window between the initiator's
    # SYN retransmissions in which the responder's state can be observed.
    load_managed_module(phantun_module, handshake_timeout_ms=3000, handshake_retries=3)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    payload = "queued-before-synack"
    synack_drop = make_netns_output_flag_probe(
        vm,
        NS_B,
        [
            {
                "src_addr": NS_ADDR_B,
                "src_port": dst_port,
                "dst_addr": NS_ADDR_A,
                "dst_port": src_port,
                "flags_expr": "syn | ack",
                "action": "drop",
                "comment": "drop_synack_local_emit",
            }
        ],
    )
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 1,
            "timeout_sec": 20,
        },
    )

    try:
        baseline_stats = read_module_stats(vm)
        client = run_netns_scenario(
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
        )
        assert_completed(client, "SYN|ACK emit failure sender")
        synack_drop.wait_for(vm, "drop_synack_local_emit")

        # Only the initiator's SYN_SENT flow may remain. A responder that could
        # not answer must not keep half-open state for the tuple until its own
        # retransmit budget runs out.
        wait_for_flows_current(
            vm,
            baseline_stats["flows_current"] + 1,
            timeout=2,
            reason="responder kept half-open state after a fatal SYN|ACK emit failure",
        )

        synack_drop.cleanup(vm)
        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "SYN|ACK emit failure receiver")
        server_data = parse_guest_json(server_result.stdout, "SYN|ACK emit failure receiver stdout")
        if received_messages(server_data) != [payload]:
            pytest.fail(f"initiator SYN retransmission did not recover the queued payload: {server_data!r}")

        final_stats = read_module_stats(vm)
        if final_stats["flows_established"] - baseline_stats["flows_established"] != 2:
            pytest.fail(f"expected the recovered handshake to establish both ends: {final_stats!r}")
    finally:
        synack_drop.cleanup(vm)
        if server.proc.poll() is None:
            server.terminate()
        cleanup_netns_topology(vm)


def test_handshake_request_emit_failure_never_sends_application_data(phantun_module, vm):
    load_managed_module(phantun_module, handshake_request=REQ)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    stale_payload = "queued-before-request"
    fresh_payload = "sent-after-reopen"
    request_drop = make_netns_tcp_payload_probe(
        vm,
        NS_A,
        [
            {
                "src_addr": NS_ADDR_A,
                "src_port": src_port,
                "dst_addr": NS_ADDR_B,
                "dst_port": dst_port,
                "payload": REQ,
                "action": "drop",
                "comment": "drop_request_local_emit",
            }
        ],
    )
    stale_probe = make_netns_tcp_payload_probe(
        vm,
        NS_A,
        [
            {
                "src_addr": NS_ADDR_A,
                "src_port": src_port,
                "dst_addr": NS_ADDR_B,
                "dst_port": dst_port,
                "payload": stale_payload,
                "comment": "stale_payload_emitted",
            }
        ],
    )
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 1,
            "timeout_sec": 20,
        },
    )

    try:
        baseline_stats = read_module_stats(vm)
        first = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": [stale_payload],
            },
        )
        assert_completed(first, "request emit failure sender")
        request_drop.wait_for(vm, "drop_request_local_emit")

        # The queued payload would be flushed right behind the request in the
        # same receive path, so a leak is already visible on the wire here.
        if stale_probe.packets(vm, "stale_payload_emitted") != 0:
            pytest.fail("initiator sent application data on a generation whose handshake_request failed")

        # The initiator abandons the generation; the responder's SYN|ACK
        # retransmission then meets an unknown tuple and is reset, so both ends
        # drain.
        wait_for_flows_current(
            vm,
            baseline_stats["flows_current"],
            reason="a failed handshake_request did not tear down the generation on both ends",
        )

        request_drop.cleanup(vm)
        second = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": [fresh_payload],
            },
        )
        assert_completed(second, "sender after request emit failure")
        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "receiver after request emit failure")
        server_data = parse_guest_json(server_result.stdout, "request emit failure receiver stdout")
        if received_messages(server_data) != [fresh_payload]:
            pytest.fail(f"expected only the payload sent after reopening, got {server_data!r}")
        if stale_probe.packets(vm, "stale_payload_emitted") != 0:
            pytest.fail("payload queued on the failed generation was sent after reopening")
    finally:
        request_drop.cleanup(vm)
        stale_probe.cleanup(vm)
        if server.proc.poll() is None:
            server.terminate()
        cleanup_netns_topology(vm)


def test_handshake_response_emit_failure_tears_down_responder_generation(phantun_module, vm):
    load_managed_module(phantun_module, handshake_request=REQ, handshake_response=RESP)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    stale_payload = "opened-before-response"
    fresh_payload = "sent-after-reopen"
    response_drop = make_netns_tcp_payload_probe(
        vm,
        NS_B,
        [
            {
                "src_addr": NS_ADDR_B,
                "src_port": dst_port,
                "dst_addr": NS_ADDR_A,
                "dst_port": src_port,
                "payload": RESP,
                "action": "drop",
                "comment": "drop_response_local_emit",
            }
        ],
    )
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 1,
            "timeout_sec": 20,
        },
    )

    try:
        baseline_stats = read_module_stats(vm)
        first = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": [stale_payload],
            },
        )
        assert_completed(first, "response emit failure sender")
        response_drop.wait_for(vm, "drop_response_local_emit")

        # The responder drops the generation it could not announce. Data the
        # initiator already sent on it hits an unknown tuple and is reset, so
        # both ends drain and none of it reaches the responder's UDP socket.
        wait_for_flows_current(
            vm,
            baseline_stats["flows_current"],
            reason="a failed handshake_response did not tear down the generation on both ends",
        )

        response_drop.cleanup(vm)
        second = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": [fresh_payload],
            },
        )
        assert_completed(second, "sender after response emit failure")
        server_result = server.communicate(timeout=20)
        assert_completed(server_result, "receiver after response emit failure")
        server_data = parse_guest_json(server_result.stdout, "response emit failure receiver stdout")
        if received_messages(server_data) != [fresh_payload]:
            pytest.fail(f"responder delivered data from a generation whose handshake_response failed: {server_data!r}")
    finally:
        response_drop.cleanup(vm)
        if server.proc.poll() is None:
            server.terminate()
        cleanup_netns_topology(vm)


@pytest.mark.parametrize("control", ["request", "response"])
def test_transient_shaping_output_pressure_keeps_application_progress(phantun_module, vm, control):
    load_managed_module(phantun_module, handshake_request=REQ, handshake_response=RESP)
    ensure_netns_topology(vm)
    for command in ("tc", "nft"):
        if not require_guest_command(vm, command):
            cleanup_netns_topology(vm)
            pytest.skip(f"{command} is not available in the guest")

    src_port, dst_port = PORTS_A[0], PORTS_B[0]
    namespace, device = (NS_A, VETH_A) if control == "request" else (NS_B, VETH_B)
    source, destination = (src_port, dst_port) if control == "request" else (dst_port, src_port)
    payload = REQ if control == "request" else RESP
    server = None
    request_drop = None
    try:
        # A zero-capacity child queue returns NET_XMIT_DROP for the selected
        # hint. Unlike netem random loss, this exercises local output pressure.
        run_in_netns(vm, namespace, ["tc", "qdisc", "add", "dev", device, "root", "handle", "1:", "prio"])
        run_in_netns(
            vm,
            namespace,
            ["tc", "qdisc", "add", "dev", device, "parent", "1:3", "handle", "30:", "netem", "limit", "0"],
        )
        run_in_netns(
            vm,
            namespace,
            [
                "tc",
                "filter",
                "add",
                "dev",
                device,
                "parent",
                "1:",
                "protocol",
                "ip",
                "prio",
                "1",
                "u32",
                "match",
                "ip",
                "protocol",
                "6",
                "0xff",
                "match",
                "u16",
                str(source),
                "0xffff",
                "at",
                "20",
                "match",
                "u16",
                str(destination),
                "0xffff",
                "at",
                "22",
                "match",
                "u32",
                "0x" + payload[:4].encode().hex(),
                "0xffffffff",
                "at",
                "40",
                "flowid",
                "1:3",
            ],
        )
        if control == "response":
            # Establish with real application data, not the missing request.
            # The failed response cannot wait for more client data to release UDP.
            request_drop = make_netns_ingress_payload_drop_probe(
                vm,
                NS_B,
                VETH_B,
                [
                    {
                        "src_addr": NS_ADDR_A,
                        "src_port": src_port,
                        "dst_addr": NS_ADDR_B,
                        "dst_port": dst_port,
                        "payload": REQ,
                        "comment": "lost_request_before_pressure",
                    }
                ],
            )
        server = spawn_netns_scenario(
            vm,
            NS_B,
            "recv_many_reply",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": dst_port,
                "count": 1,
                "replies": ["reply-after-pressure"],
                "timeout_sec": 20,
            },
        )
        baseline = read_module_stats(vm)
        client_result = run_netns_scenario(
            vm,
            NS_A,
            "send_many_recv",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["one-client-datagram"],
                "recv_count": 1,
                "timeout_sec": 20,
            },
            timeout=25,
        )
        assert_completed(client_result, "client under shaping output pressure")
        server_result = server.communicate(timeout=25)
        assert_completed(server_result, "server under shaping output pressure")
        assert received_messages(parse_guest_json(server_result.stdout, "pressure server")) == ["one-client-datagram"]
        assert reply_messages(parse_guest_json(client_result.stdout, "pressure client")) == ["reply-after-pressure"]
        result = run_in_netns(vm, namespace, ["tc", "-j", "-s", "qdisc", "show", "dev", device])
        queues = json.loads(result.stdout)
        assert any(q["kind"] == "netem" and q.get("drops", 0) > 0 for q in queues), queues
        stats = read_module_stats(vm)
        counter = f"{control}_payloads_injected"
        assert stats[counter] == baseline[counter], "pressure was not reported as local output failure"
        assert stats["flows_created"] == baseline["flows_created"] + 2
        assert stats["flows_established"] == baseline["flows_established"] + 2
        assert stats["rst_sent"] == baseline["rst_sent"]
        if request_drop is not None:
            assert request_drop.packets(vm, "lost_request_before_pressure") > 0
    finally:
        if server is not None and server.proc.poll() is None:
            server.terminate()
        if request_drop is not None:
            request_drop.cleanup(vm)
        run_in_netns(vm, namespace, ["tc", "qdisc", "del", "dev", device, "root"], check=False)
        cleanup_netns_topology(vm)


def test_established_payload_terminal_output_error_tears_down_flow_and_allows_reopen(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    baseline_stats = read_module_stats(vm)
    continue_file = f"/tmp/phantun-established-drop-{uuid.uuid4().hex}"
    drop_probe = None
    client = None
    first_server = None
    fresh_server = None

    try:
        first_server = spawn_netns_scenario(
            vm,
            NS_B,
            "recv_many",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": dst_port,
                "count": 1,
                "timeout_sec": 10,
            },
        )
        client = spawn_netns_scenario(
            vm,
            NS_A,
            "send_many_with_barrier",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["establish-ok", "fatal-established-drop"],
                "initial_count": 1,
                "continue_file": continue_file,
                "barrier_timeout_sec": 10,
            },
        )

        first_result = first_server.communicate(timeout=15)
        assert_completed(first_result, "established-send failure first receiver")
        first_data = parse_guest_json(first_result.stdout, "established-send failure first stdout")
        if received_messages(first_data) != ["establish-ok"]:
            pytest.fail(f"expected established first payload before drop, got {first_data!r}")

        wait_for_stat_greater(vm, "flows_current", baseline_stats["flows_current"])
        drop_probe = make_netns_output_flag_probe(
            vm,
            NS_A,
            [
                {
                    "src_addr": NS_ADDR_A,
                    "src_port": src_port,
                    "dst_addr": NS_ADDR_B,
                    "dst_port": dst_port,
                    "flags_expr": "ack",
                    "action": "drop",
                    "comment": "drop_established_payload_emit",
                }
            ],
        )

        write_guest_text(vm, continue_file, "continue\n")
        client_result = client.communicate(timeout=15)
        assert_completed(client_result, "established-send failure sender")
        drop_probe.wait_for(vm, "drop_established_payload_emit")

        failure_stats = wait_for_flows_current(vm, baseline_stats["flows_current"])
        translation_failures = (
            failure_stats["udp_translation_failed_dropped"] - baseline_stats["udp_translation_failed_dropped"]
        )
        if translation_failures != 1:
            pytest.fail(f"expected exactly one established UDP translation failure, got {failure_stats!r}")
        if failure_stats["rst_sent"] <= baseline_stats["rst_sent"]:
            pytest.fail(f"expected established-send failure to emit a best-effort RST, got {failure_stats!r}")

        drop_probe.cleanup(vm)
        drop_probe = None

        fresh_server = spawn_netns_scenario(
            vm,
            NS_B,
            "recv_many",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": dst_port,
                "count": 1,
                "timeout_sec": 10,
            },
        )
        fresh_client = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["fresh-flow"],
            },
        )
        assert_completed(fresh_client, "fresh flow sender after established-send failure")
        fresh_result = fresh_server.communicate(timeout=15)
        assert_completed(fresh_result, "fresh flow receiver after established-send failure")
        fresh_data = parse_guest_json(fresh_result.stdout, "fresh flow receiver stdout")
        if received_messages(fresh_data) != ["fresh-flow"]:
            pytest.fail(f"established-send failure retained a stale flow: {fresh_data!r}")
    finally:
        if drop_probe is not None:
            drop_probe.cleanup(vm)
        for proc in (client, first_server, fresh_server):
            if proc is not None and proc.proc.poll() is None:
                proc.terminate()
        cleanup_netns_topology(vm)


def test_queued_established_payload_emit_failure_frees_skb_and_does_not_send_rst(phantun_module, vm):
    load_managed_module(phantun_module, handshake_timeout_ms=3000, handshake_retries=1)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    initial_stats = read_module_stats(vm)
    drop_synack = None
    drop_queued = None
    payload_probe = None
    server = None
    fresh_server = None

    try:
        drop_synack = make_netns_ingress_flag_drop_probe(
            vm,
            NS_A,
            VETH_A,
            [
                {
                    "src_addr": NS_ADDR_B,
                    "src_port": dst_port,
                    "dst_addr": NS_ADDR_A,
                    "dst_port": src_port,
                    "flags_expr": "syn | ack",
                    "comment": "drop_synack_before_queue_flush",
                }
            ],
        )
        server_stop_file = f"/tmp/phantun-queued-failure-stop-{uuid.uuid4().hex}"
        server = spawn_netns_scenario(
            vm,
            NS_B,
            "recv_until_timeout",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": dst_port,
                "count": 1,
                "timeout_sec": 30,
                "stop_file": server_stop_file,
            },
        )
        client = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["queued-fatal-drop"],
            },
        )
        assert_completed(client, "queued established-send failure sender")

        assert_module_stats(vm, udp_packets_queued=1)

        drop_synack.wait_for(vm, "drop_synack_before_queue_flush")
        queued_stats = read_module_stats(vm)
        drop_queued = make_netns_output_flag_probe(
            vm,
            NS_A,
            [
                {
                    "src_addr": NS_ADDR_A,
                    "src_port": src_port,
                    "dst_addr": NS_ADDR_B,
                    "dst_port": dst_port,
                    "flags_expr": "ack",
                    "action": "drop",
                    "comment": "drop_queued_payload_emit",
                },
                {
                    "src_addr": NS_ADDR_A,
                    "src_port": src_port,
                    "dst_addr": NS_ADDR_B,
                    "dst_port": dst_port,
                    "flags_expr": "rst | ack",
                    "action": "drop",
                    "comment": "drop_unrelated_unknown_tuple_rstack",
                },
            ],
        )

        drop_synack.cleanup(vm)
        drop_synack = None
        drop_queued.wait_for(vm, "drop_queued_payload_emit")

        failure_stats = read_module_stats(vm)
        translation_failures = (
            failure_stats["udp_translation_failed_dropped"] - queued_stats["udp_translation_failed_dropped"]
        )
        if translation_failures != 1:
            pytest.fail(f"expected exactly one queued UDP translation failure, got {failure_stats!r}")
        if failure_stats["rst_sent"] != queued_stats["rst_sent"]:
            pytest.fail(f"queued established-send failure must not emit RST, got {failure_stats!r}")

        wait_for_stat(vm, "flows_current", "<=", queued_stats["flows_current"] - 1)

        write_guest_text(vm, server_stop_file, "stop\n")
        server_result = server.communicate(timeout=12)
        assert_completed(server_result, "queued established-send failure receiver")
        server_data = parse_guest_json(server_result.stdout, "queued failure receiver stdout")
        if not server_data.get("stopped") or received_messages(server_data):
            pytest.fail(f"queued payload was unexpectedly delivered before server stop: {server_data!r}")

        payload_probe = make_netns_tcp_payload_probe(
            vm,
            NS_A,
            [
                {
                    "src_addr": NS_ADDR_A,
                    "src_port": src_port,
                    "dst_addr": NS_ADDR_B,
                    "dst_port": dst_port,
                    "payload": "queued-fatal-drop",
                    "comment": "queued_payload_replayed",
                    "action": "accept",
                }
            ],
        )
        drop_queued.cleanup(vm)
        drop_queued = None

        deadline = time.time() + 1.0
        while time.time() < deadline:
            if payload_probe.packets(vm, "queued_payload_replayed") != 0:
                pytest.fail("queued payload was retained and replayed after the drop rule was removed")
            time.sleep(0.1)

        wait_for_flows_current(vm, initial_stats["flows_current"], timeout=12)
        fresh_server = spawn_netns_scenario(
            vm,
            NS_B,
            "recv_many",
            {
                "bind_addr": NS_ADDR_B,
                "bind_port": dst_port,
                "count": 1,
                "timeout_sec": 10,
            },
        )
        fresh_client = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["fresh-after-queued-failure"],
            },
        )
        assert_completed(fresh_client, "fresh sender after queued established-send failure")
        fresh_result = fresh_server.communicate(timeout=15)
        assert_completed(fresh_result, "fresh receiver after queued established-send failure")
        fresh_data = parse_guest_json(fresh_result.stdout, "fresh queued-failure receiver stdout")
        if received_messages(fresh_data) != ["fresh-after-queued-failure"]:
            pytest.fail(f"queued established-send failure retained a stale flow: {fresh_data!r}")
    finally:
        for probe in (drop_synack, drop_queued, payload_probe):
            if probe is not None:
                probe.cleanup(vm)
        for proc in (server, fresh_server):
            if proc is not None and proc.proc.poll() is None:
                proc.terminate()
        cleanup_netns_topology(vm)


def test_reinjection_pressure_drops_datagrams_but_keeps_flow(raw_link, vm):
    burst, backlog = 15, 20
    app, peer = raw_link()
    peer.open(4095)
    default_backlog = vm.run("sysctl -n net.core.netdev_max_backlog").stdout.strip()
    # netem releases the burst from one softirq, so all of it is queued before the
    # module sees any. Its ACKs and reinjected datagrams then compete for the rest
    # of the same per-CPU backlog.
    run_in_netns(vm, NS_B, ["tc", "qdisc", "add", "dev", VETH_B, "root", "netem", "delay", "50ms"])
    vm.run(f"sysctl -qw net.core.netdev_max_backlog={backlog}")
    sent = delivered = failed = 0
    try:
        for _ in range(10):
            payloads = [f"datagram-{sent + index:03}" for index in range(burst)]
            frames = []
            for payload in payloads:
                frames.append(peer.build("ack", payload))
                peer.seq += len(payload)
            peer.transmit(frames)
            sent += burst
            # Every datagram is either delivered or counted. A barrier would not do:
            # the answer to its ping could be dropped by the same full backlog.
            deadline = time.monotonic() + 10
            while delivered + failed < sent:
                assert time.monotonic() < deadline, f"{delivered} delivered + {failed} failed of {sent} sent"
                delivered += len(vm.agent.call("udp_recv", id=app.id, count=burst, timeout=0.2))
                failed = read_module_stats(vm)["udp_reinject_failed_dropped"]
            if failed:
                break
    finally:
        vm.run(f"sysctl -qw net.core.netdev_max_backlog={default_backlog}")
        run_in_netns(vm, NS_B, ["tc", "qdisc", "del", "dev", VETH_B, "root"])
    assert 0 < failed < sent
    assert_module_stats(vm, udp_packets_dropped=failed, flows_created=1, flows_current=1, rst_sent=0)
    assert delivered == sent - failed

    peer.send_data("after-pressure")
    app.expect("after-pressure")
