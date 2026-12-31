"""Coexistence with netfilter/conntrack policy, reinjection cookies, and forwarding."""

import uuid

import pytest

from endpoints import RawPeer, UdpSocket
from helpers import (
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
    make_netns_output_flag_probe,
    make_netns_prerouting_flag_drop_probe,
    make_nft_probe,
    match_tuple,
    parse_guest_json,
    read_module_stats,
    require_guest_command,
    require_nft_or_skip,
    run_in_netns,
    run_netns_scenario,
    spawn_netns_scenario,
    wait_for_stat,
)

ROUTER_NS = "pht-r"
VETH_A_R = "veth-pht-ar"
VETH_R_A = "veth-pht-ra"
VETH_R_B = "veth-pht-rb"
VETH_B_R = "veth-pht-br"
FWD_ADDR_A = "10.210.0.1"
FWD_ADDR_R_A = "10.210.0.254"
FWD_ADDR_R_B = "10.220.0.254"
FWD_ADDR_B = "10.220.0.2"


# Build small INPUT policies that mimic stateful host firewalls. The reply path
# should survive on conntrack state alone when there is no explicit UDP allow.
def make_netns_input_probe(vm, namespace, dst_port, allow_udp_dport):
    rules = [
        ("loopback", "iifname lo", "accept"),
        ("established", "ct state established,related", "accept"),
        ("invalid_drop", "ct state invalid", "drop"),
    ]
    if allow_udp_dport:
        rules.append(("udp_accept", f"udp dport {dst_port}", "accept"))
    rules.append(("final_drop", "", "drop"))
    return make_nft_probe(vm, namespace, "input", rules, policy="drop")


def make_netns_output_invalid_drop_probe(vm, namespace):
    return make_nft_probe(vm, namespace, "output", [("invalid_drop_out", "ct state invalid", "drop")])


def make_netns_prerouting_udp_mark_set_probe(vm, namespace, src_addr, src_port, dst_addr, dst_port, mark):
    match = match_tuple("udp", src_addr, src_port, dst_addr, dst_port)
    rules = [("spoof_old_reinject_mark", match, f"meta mark set {mark:#x} accept")]
    return make_nft_probe(vm, namespace, "prerouting", rules)


def cleanup_forwarding_topology(vm):
    cleanup_netns_topology(vm, namespaces=(NS_A, NS_B, ROUTER_NS))


def ensure_forwarding_topology(vm):
    cleanup_forwarding_topology(vm)

    vm.run(["ip", "netns", "add", NS_A])
    vm.run(["ip", "netns", "add", ROUTER_NS])
    vm.run(["ip", "netns", "add", NS_B])

    vm.run(["ip", "link", "add", VETH_A_R, "type", "veth", "peer", "name", VETH_R_A])
    vm.run(["ip", "link", "add", VETH_R_B, "type", "veth", "peer", "name", VETH_B_R])

    vm.run(["ip", "link", "set", VETH_A_R, "netns", NS_A])
    vm.run(["ip", "link", "set", VETH_R_A, "netns", ROUTER_NS])
    vm.run(["ip", "link", "set", VETH_R_B, "netns", ROUTER_NS])
    vm.run(["ip", "link", "set", VETH_B_R, "netns", NS_B])

    for namespace in (NS_A, ROUTER_NS, NS_B):
        run_in_netns(vm, namespace, ["ip", "link", "set", "lo", "up"])

    run_in_netns(vm, NS_A, ["ip", "addr", "add", f"{FWD_ADDR_A}/24", "dev", VETH_A_R])
    run_in_netns(vm, ROUTER_NS, ["ip", "addr", "add", f"{FWD_ADDR_R_A}/24", "dev", VETH_R_A])
    run_in_netns(vm, ROUTER_NS, ["ip", "addr", "add", f"{FWD_ADDR_R_B}/24", "dev", VETH_R_B])
    run_in_netns(vm, NS_B, ["ip", "addr", "add", f"{FWD_ADDR_B}/24", "dev", VETH_B_R])

    run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A_R, "up"])
    run_in_netns(vm, ROUTER_NS, ["ip", "link", "set", VETH_R_A, "up"])
    run_in_netns(vm, ROUTER_NS, ["ip", "link", "set", VETH_R_B, "up"])
    run_in_netns(vm, NS_B, ["ip", "link", "set", VETH_B_R, "up"])

    run_in_netns(
        vm,
        NS_A,
        ["ip", "route", "add", f"{FWD_ADDR_B}/32", "via", FWD_ADDR_R_A, "dev", VETH_A_R],
    )
    run_in_netns(
        vm,
        NS_B,
        ["ip", "route", "add", f"{FWD_ADDR_A}/32", "via", FWD_ADDR_R_B, "dev", VETH_B_R],
    )

    run_in_netns(vm, ROUTER_NS, ["sysctl", "-w", "net.ipv4.ip_forward=1"])
    run_in_netns(vm, ROUTER_NS, ["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"])
    run_in_netns(vm, ROUTER_NS, ["sysctl", "-w", f"net.ipv4.conf.{VETH_R_A}.rp_filter=0"])
    run_in_netns(vm, ROUTER_NS, ["sysctl", "-w", f"net.ipv4.conf.{VETH_R_B}.rp_filter=0"])


def test_netns_generated_fake_tcp_bypasses_output_invalid_drop(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    probe_a = make_netns_output_invalid_drop_probe(vm, NS_A)
    probe_b = make_netns_output_invalid_drop_probe(vm, NS_B)
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "recv_many_reply",
        {
            "bind_addr": NS_ADDR_B,
            "bind_port": dst_port,
            "count": 1,
            "replies": ["strict-reply"],
            "timeout_sec": 15,
        },
    )

    try:
        client = run_netns_scenario(
            vm,
            NS_A,
            "send_many_recv",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["strict-request"],
                "recv_count": 1,
            },
            timeout=15,
        )
        server_result = server.communicate(timeout=15)

        assert_completed(client, "output invalid-drop client")
        assert_completed(server_result, "output invalid-drop server")
        client_data = parse_guest_json(client.stdout, "output invalid-drop client stdout")
        server_data = parse_guest_json(server_result.stdout, "output invalid-drop server stdout")
        server_received = [entry["message"] for entry in server_data.get("received", [])]
        client_replies = [entry["message"] for entry in client_data.get("replies", [])]
        if server_received != ["strict-request"]:
            pytest.fail(f"server did not receive strict-firewall request: {server_data!r}")
        if client_replies != ["strict-reply"]:
            pytest.fail(f"client did not receive strict-firewall reply: {client_data!r}")
        if probe_a.packets(vm, "invalid_drop_out") != 0:
            pytest.fail("NS_A output ct invalid-drop rule matched generated fake TCP")
        if probe_b.packets(vm, "invalid_drop_out") != 0:
            pytest.fail("NS_B output ct invalid-drop rule matched generated fake TCP")
    finally:
        server.terminate()
        probe_a.cleanup(vm)
        probe_b.cleanup(vm)
        cleanup_netns_topology(vm)


def test_netns_reinjected_udp_passes_conntrack_input_policy(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    input_probe = make_netns_input_probe(vm, NS_B, dst_port, allow_udp_dport=True)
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
            timeout=10,
        )
        server_result = server.communicate(timeout=10)

        assert_completed(client_result, "stateful firewall client")
        assert_completed(server_result, "stateful firewall server")

        server_data = parse_guest_json(server_result.stdout, "stateful firewall server stdout")
        client_data = parse_guest_json(client_result.stdout, "stateful firewall client stdout")

        if server_data.get("received") != "ping":
            pytest.fail(f"expected server to receive 'ping', got {server_data.get('received')!r}")
        if client_data.get("reply") != "pong":
            pytest.fail(f"expected client to receive 'pong', got {client_data.get('reply')!r}")
        if input_probe.packets(vm, "invalid_drop") != 0:
            pytest.fail("reinjected UDP must not hit ct state invalid input policy")
        if input_probe.packets(vm, "udp_accept") == 0:
            pytest.fail("reinjected UDP did not traverse the input accept rule")
    finally:
        input_probe.cleanup(vm)
        cleanup_netns_topology(vm)


# This matches the real WireGuard host setup: replies must be admitted by
# ESTABLISHED/RELATED state, not by a dedicated allow rule for the ephemeral
# local listen port.
def test_netns_reinjected_udp_is_established_without_explicit_port_allow(phantun_module, vm):
    load_managed_module(phantun_module)
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    input_probe = make_netns_input_probe(vm, NS_A, src_port, allow_udp_dport=False)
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
            check=False,
            timeout=10,
        )
        server_result = server.communicate(timeout=10)

        if client_result.returncode == 0:
            assert_completed(server_result, "established-only firewall server")
            client_data = parse_guest_json(client_result.stdout, "established-only firewall client stdout")
            server_data = parse_guest_json(server_result.stdout, "established-only firewall server stdout")
            if client_data.get("reply") != "pong":
                pytest.fail(f"expected client to receive 'pong', got {client_data.get('reply')!r}")
            if server_data.get("received") != "ping":
                pytest.fail(f"expected server to receive 'ping', got {server_data.get('received')!r}")
        else:
            if server_result.returncode != 0:
                pytest.fail(f"established-only firewall server failed: {server_result.stderr!r}")

        if input_probe.packets(vm, "established") == 0:
            pytest.fail(
                "translated UDP reply must enter INPUT as established/related even when the original UDP send "
                "was stolen in LOCAL_OUT"
            )
        if input_probe.packets(vm, "invalid_drop") != 0:
            pytest.fail("translated UDP reply incorrectly hit ct state invalid")
        if input_probe.packets(vm, "final_drop") != 0:
            pytest.fail("translated UDP reply fell through to the default input drop rule")
    finally:
        input_probe.cleanup(vm)
        cleanup_netns_topology(vm)


def test_decapsulated_udp_resumes_the_receive_path(family_link, vm):
    """PRE_ROUTING hooks run again for the datagram, but the device does not receive it a second time.

    What earlier hooks attached to the packet does not classify the datagram.
    """
    require_nft_or_skip(vm)
    app, peer = family_link()
    remote, local = peer.local, peer.module
    udp, tcp = (match_tuple(proto, remote.addr, remote.port, local.addr, local.port) for proto in ("udp", "tcp"))
    peer.open(4095)

    make_nft_probe(vm, NS_A, "prerouting", [("tag", tcp, "meta mark set 0x42 meta priority set 1:2 notrack")])
    device = make_nft_probe(vm, NS_A, "ingress", [("udp", udp, "accept")], device=local.device)
    early = make_nft_probe(vm, NS_A, "prerouting", [("udp", udp, "accept")], priority=-450)
    mac = vm.agent.call("mac", ns=remote.namespace, device=remote.device)
    source_mac = ":".join(mac[index : index + 2] for index in range(0, 12, 2))
    later = make_nft_probe(
        vm,
        NS_A,
        "input",
        [
            ("untagged", f"{udp} meta mark 0 meta priority 0 ct state new,established", "continue"),
            ("link_header", f"{udp} ether saddr {source_mac}", "continue"),
        ],
    )
    peer.send_data("in place")
    app.expect("in place")
    assert device.packets(vm, "udp") == 0
    assert early.packets(vm, "udp") == 1
    assert later.packets(vm, "untagged") == 1
    assert later.packets(vm, "link_header") == 1


@pytest.fixture
def bridged_link(raw_link, vm):
    """raw_link with the module's address on a bridge, whose br_netfilter runs PRE_ROUTING hooks.

    Such packets have to be received a second time, from the bridge.
    """
    if vm.run("modprobe br_netfilter", check=False).returncode:
        pytest.skip("br_netfilter is not available in the guest")
    _, veth_peer = raw_link()
    local = veth_peer.module._replace(device="br0", port=PORTS_A[1])
    commands = [
        "ip link add br0 type bridge",
        f"ip addr flush dev {VETH_A}",
        f"ip route flush dev {VETH_A}",
        f"ip link set {VETH_A} master br0",
        f"ip addr add {local.addr}/24 dev br0",
        "ip link set br0 up",
        "sysctl -qw net.bridge.bridge-nf-call-iptables=1",
    ]
    run_in_netns(vm, NS_A, " && ".join(commands))
    app, peer = UdpSocket(vm, local, veth_peer.local), RawPeer(vm, veth_peer.local, local)
    peer.open(4095)
    return app, peer


def test_fake_tcp_through_bridge_netfilter(bridged_link, vm):
    require_nft_or_skip(vm)
    app, peer = bridged_link
    udp = match_tuple("udp", peer.local.addr, peer.local.port, peer.module.addr, peer.module.port)
    device = make_nft_probe(vm, NS_A, "ingress", [("udp", udp, "accept")], device=peer.module.device)
    peer.send_data("bridged")
    app.expect("bridged")
    batch = ["payload-1", "payload-2", "3"]
    peer.send_batch(*batch)
    app.expect(*batch)
    assert device.packets(vm, "udp") == 1 + len(batch)
    assert_module_stats(vm, udp_packets_dropped=0, rst_sent=0)


def test_reinjection_pressure_drops_datagrams_but_keeps_flow(bridged_link, vm):
    count, backlog = 60, 20
    app, peer = bridged_link
    # The module splits the batch in one softirq. Nothing drains the CPU's backlog
    # meanwhile, so the datagrams that it reinjects, and their ACKs, overflow it.
    default_backlog = vm.run("sysctl -n net.core.netdev_max_backlog").stdout.strip()
    vm.run(f"sysctl -qw net.core.netdev_max_backlog={backlog}")
    try:
        peer.send_batch(*(f"datagram-{index:03}" for index in range(count)))
        delivered = len(vm.agent.call("udp_recv", id=app.id, count=count, timeout=1))
    finally:
        vm.run(f"sysctl -qw net.core.netdev_max_backlog={default_backlog}")
    failed = read_module_stats(vm)["udp_reinject_failed_dropped"]
    assert 0 < failed < count
    assert delivered == count - failed
    assert_module_stats(vm, udp_packets_dropped=failed, flows_created=1, flows_current=1, rst_sent=0)

    peer.send_data("after-pressure")
    app.expect("after-pressure")


def test_tcp_mark_collision_does_not_bypass_translation(raw_link, vm):
    require_nft_or_skip(vm)
    app, peer = raw_link()
    peer.open(4095)
    udp, tcp = (
        match_tuple(proto, peer.local.addr, peer.local.port, peer.module.addr, peer.module.port)
        for proto in ("udp", "tcp")
    )
    # Read the per-namespace cookie from a translated datagram before the module
    # clears it, without depending on private struct layout.
    table = f"phantun_cookie_{uuid.uuid4().hex[:8]}"
    run_in_netns(
        vm,
        NS_A,
        [
            "nft",
            f"add table inet {table}\n"
            f"add set inet {table} cookies {{ type mark; flags dynamic; size 4; }}\n"
            f"add chain inet {table} early {{ type filter hook prerouting priority -450; policy accept; }}\n"
            f"add rule inet {table} early {udp} meta mark != 0 add @cookies {{ meta mark }}",
        ],
    )
    peer.send_data("cookie")
    app.expect("cookie")
    listing = run_in_netns(vm, NS_A, ["nft", "-j", "list", "set", "inet", table, "cookies"])
    cookie_data = parse_guest_json(listing.stdout, "reinjection cookie set")
    cookies = [value for entry in cookie_data["nftables"] if "set" in entry for value in entry["set"].get("elem", [])]
    if len(cookies) != 1:
        pytest.fail(f"expected one observed reinjection cookie: {cookie_data!r}")
    cookie = int(cookies[0], 0) if isinstance(cookies[0], str) else cookies[0]
    assert cookie

    collision = make_nft_probe(vm, NS_A, "prerouting", [("collision", tcp, f"meta mark set {cookie:#x}")])
    peer.send_data("marked-data")
    app.expect("marked-data")
    assert collision.packets(vm, "collision") == 1


def test_netns_old_reinject_mark_constant_does_not_bypass_raw_udp_drop(phantun_module, vm):
    src_port = PORTS_A[0]
    dst_port = PORTS_B[0]
    old_public_mark = 0x50485455

    phantun_module.load(managed_netns="all", managed_local_ports=str(dst_port))
    ensure_netns_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")

    mark_spoofer = make_netns_prerouting_udp_mark_set_probe(
        vm,
        NS_B,
        NS_ADDR_A,
        src_port,
        NS_ADDR_B,
        dst_port,
        old_public_mark,
    )
    server = spawn_netns_scenario(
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

    try:
        client = run_netns_scenario(
            vm,
            NS_A,
            "send_many",
            {
                "bind_addr": NS_ADDR_A,
                "bind_port": src_port,
                "target_addr": NS_ADDR_B,
                "target_port": dst_port,
                "payloads": ["spoofed-reinject-mark"],
            },
        )
        assert_completed(client, "old reinject mark raw UDP sender")
        server_result = server.communicate(timeout=5)
        assert_completed(server_result, "old reinject mark raw UDP receiver")

        if mark_spoofer.packets(vm, "spoof_old_reinject_mark") == 0:
            pytest.fail("test rule did not set the old public reinjection mark")
        server_data = parse_guest_json(server_result.stdout, "old reinject mark receiver stdout")
        if server_data.get("received"):
            pytest.fail(f"old public reinjection mark bypassed raw UDP drop: {server_data!r}")
    finally:
        mark_spoofer.cleanup(vm)
        cleanup_netns_topology(vm)


def test_forwarded_fake_tcp_is_not_owned_in_prerouting(phantun_module, vm):
    phantun_module.load(managed_netns="all", managed_local_ports=str(PORTS_B[0]))
    ensure_forwarding_topology(vm)

    if not require_guest_command(vm, "nft"):
        cleanup_forwarding_topology(vm)
        pytest.skip("nft is not available in the guest")

    src_port = 6000
    dst_port = PORTS_B[0]
    router_pre = make_netns_prerouting_flag_drop_probe(
        vm,
        ROUTER_NS,
        [
            {
                "src_addr": FWD_ADDR_A,
                "src_port": src_port,
                "dst_addr": FWD_ADDR_B,
                "dst_port": dst_port,
                "flags_expr": "syn",
                "comment": "forwarded_syn_seen",
                "action": "accept",
            }
        ],
    )
    router_synack = make_netns_output_flag_probe(
        vm,
        ROUTER_NS,
        [
            {
                "src_addr": FWD_ADDR_B,
                "dst_addr": FWD_ADDR_A,
                "src_port": dst_port,
                "dst_port": src_port,
                "flags_expr": "syn | ack",
                "comment": "router_synack",
            }
        ],
    )
    dst_capture = spawn_netns_scenario(
        vm,
        NS_B,
        "capture_tcp_packet",
        {
            "bind_addr": FWD_ADDR_A,
            "bind_port": src_port,
            "target_addr": FWD_ADDR_B,
            "target_port": dst_port,
            "payload": "",
            "timeout_sec": 10,
        },
    )

    try:
        run_netns_scenario(
            vm,
            NS_A,
            "send_tcp_packet",
            {
                "bind_addr": FWD_ADDR_A,
                "bind_port": src_port,
                "target_addr": FWD_ADDR_B,
                "target_port": dst_port,
                "flags": "syn",
                "seq": 4095,
            },
        )
        # Once the SYN has arrived in NS_B, the router has already decided about it.
        capture_result = dst_capture.communicate(timeout=10)

        if router_pre.packets(vm, "forwarded_syn_seen") == 0:
            pytest.fail("forwarded SYN never reached router PRE_ROUTING in the test topology")
        if router_synack.packets(vm, "router_synack") != 0:
            pytest.fail("router namespace must not own or answer forwarded fake-TCP SYN traffic")
        assert_completed(capture_result, "destination forwarded SYN capture")
    finally:
        router_pre.cleanup(vm)
        router_synack.cleanup(vm)
        cleanup_forwarding_topology(vm)


def test_forwarded_raw_udp_to_managed_port_is_not_dropped(phantun_module, vm):
    phantun_module.load(managed_netns="all", managed_local_ports=str(PORTS_B[0]))
    ensure_forwarding_topology(vm)
    match = match_tuple("udp", FWD_ADDR_A, 6000, FWD_ADDR_B, PORTS_B[0])
    arrived = make_nft_probe(vm, NS_B, "ingress", [("arrived", match, "accept")], device=VETH_B_R)
    sender = run_netns_scenario(
        vm,
        NS_A,
        "send_many",
        {
            "bind_addr": FWD_ADDR_A,
            "bind_port": 6000,
            "target_addr": FWD_ADDR_B,
            "target_port": PORTS_B[0],
            "payloads": ["forwarded"],
        },
    )
    assert_completed(sender, "forwarded raw UDP sender")
    # The router passes the datagram on. Only its destination owns the port.
    arrived.wait_for(vm, "arrived")
    wait_for_stat(vm, "udp_raw_inbound_dropped", ">=", 1)
    assert_module_stats(vm, udp_raw_inbound_dropped=1, flows_created=0)
