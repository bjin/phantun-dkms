import json
import shlex
import subprocess
import textwrap
import time
import uuid
from pathlib import Path

import pytest

NS_A = "pht-a"
NS_B = "pht-b"
VETH_A = "veth-pht-a"
VETH_B = "veth-pht-b"
VETH_A_ALT = "veth-pht-a2"
VETH_B_ALT = "veth-pht-b2"
NS_ADDR_A = "10.200.0.1"
NS_ADDR_B = "10.200.0.2"
NS6_ADDR_A = "fd00:200::1"
NS6_ADDR_B = "fd00:200::2"
PORTS_A = (2222, 4444)
PORTS_B = (3333, 5555)

# Default selector and shaping payloads for tests that do not exercise the
# selector or payload parsing themselves.
MANAGED_LOCAL_PORTS = "2222,3333,4444,5555"
REQ = "HSREQ42"
RESP = "HSRESP42"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GUEST_SCENARIOS = str(PROJECT_ROOT / "tests/guest/scenarios.py")
MODULE_STAT_NAMES = (
    "flows_created",
    "flows_established",
    "flows_current",
    "half_open_rejected",
    "handshake_retries_exhausted",
    "established_liveness_timeouts",
    "replacements_accepted",
    "replacement_quarantine_dropped",
    "replacement_protect_dropped",
    "retired_evicted",
    "collisions_won",
    "collisions_lost",
    "request_payloads_injected",
    "response_payloads_injected",
    "shaping_payloads_dropped",
    "rst_sent",
    "idle_acks_suppressed",
    "route_cache_hits",
    "route_cache_misses",
    "udp_packets_queued",
    "udp_packets_dropped",
    "udp_queue_full_dropped",
    "udp_raw_inbound_dropped",
    "udp_translation_failed_dropped",
    "udp_reinject_failed_dropped",
    "tcp_protocol_rejected",
    "tcp_misaligned_syn_rejected",
    "tcp_unknown_tuple_rejected",
    "bad_checksum_dropped",
    "oversized_payloads_dropped",
)


class GuestProcess:
    def __init__(self, proc):
        self.proc = proc

    def communicate(self, timeout=None):
        stdout, stderr = self.proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(
            args=self.proc.args,
            returncode=self.proc.returncode,
            stdout=stdout,
            stderr=stderr,
        )

    def terminate(self):
        self.proc.terminate()


class NetnsNftProbe:
    def __init__(self, namespace, family, table_name, chain_name):
        self.namespace = namespace
        self.family = family
        self.table_name = table_name
        self.chain_name = chain_name

    def packets(self, vm, comment):
        res = run_in_netns(
            vm,
            self.namespace,
            [
                "nft",
                "-j",
                "list",
                "chain",
                self.family,
                self.table_name,
                self.chain_name,
            ],
        )
        data = json.loads(res.stdout)

        for item in data.get("nftables", []):
            rule = item.get("rule")
            if not rule or rule.get("comment") != comment:
                continue

            for expr in rule.get("expr", []):
                counter = expr.get("counter")
                if counter is not None:
                    return counter.get("packets", 0)

        raise KeyError(f"Missing nft rule comment in {self.namespace}: {comment}")

    def cleanup(self, vm):
        run_in_netns(
            vm,
            self.namespace,
            ["nft", "delete", "table", self.family, self.table_name],
            check=False,
        )


def assert_completed(result, label):
    if result.returncode != 0:
        pytest.fail(f"{label} failed: {result.stderr!r}")


def run_guest_python(vm, script, check=True):
    body = textwrap.dedent(script).strip()
    command = f"python3 - <<'PY'\n{body}\nPY"
    return vm.run(command, check=check)


def run_in_netns(vm, namespace, cmd, check=True, **kwargs):
    if isinstance(cmd, list):
        return vm.run(["ip", "netns", "exec", namespace, *cmd], check=check, **kwargs)

    return vm.run(
        f"ip netns exec {shlex.quote(namespace)} bash -c {shlex.quote(cmd)}",
        check=check,
        **kwargs,
    )


def guest_command(cmd):
    if isinstance(cmd, list):
        return " ".join(shlex.quote(part) for part in cmd)

    return cmd


def spawn_guest_command(vm, cmd, **kwargs):
    ssh_cmd = vm.base_ssh_cmd + [f"{vm.guest_env}bash -c {shlex.quote(guest_command(cmd))}"]
    proc = subprocess.Popen(
        ssh_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **kwargs,
    )
    return GuestProcess(proc)


def run_guest_scenario(vm, scenario, config, check=True, **kwargs):
    return vm.run(["python3", GUEST_SCENARIOS, scenario, json.dumps(config)], check=check, **kwargs)


def spawn_guest_scenario(vm, scenario, config, **kwargs):
    return spawn_guest_command(vm, ["python3", GUEST_SCENARIOS, scenario, json.dumps(config)], **kwargs)


def run_netns_scenario(vm, namespace, scenario, config, check=True, **kwargs):
    return run_in_netns(
        vm,
        namespace,
        ["python3", GUEST_SCENARIOS, scenario, json.dumps(config)],
        check=check,
        **kwargs,
    )


def spawn_netns_scenario(vm, namespace, scenario, config, **kwargs):
    return spawn_guest_command(
        vm,
        [
            "ip",
            "netns",
            "exec",
            namespace,
            "python3",
            GUEST_SCENARIOS,
            scenario,
            json.dumps(config),
        ],
        **kwargs,
    )


def wait_for_guest_condition(vm, cmd, timeout, description, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if vm.run(cmd, check=False).returncode == 0:
            return
        time.sleep(interval)
    pytest.fail(f"{description} was not observed within {timeout}s")


def wait_for_guest_ready_file(vm, path, timeout=5):
    wait_for_guest_condition(vm, ["test", "-e", path], timeout, f"guest readiness file {path!r}")


def write_guest_text(vm, path, content):
    vm.run(["python3", "-c", f"from pathlib import Path; Path({path!r}).write_text({content!r})"])


def spawn_ready_capture(vm, namespace, config):
    ready_file = f"/tmp/phantun-capture-{uuid.uuid4().hex}"
    capture = spawn_netns_scenario(
        vm,
        namespace,
        "capture_tcp_packet",
        {**config, "ready_file": ready_file},
    )
    timeout = config.get("timeout_sec", 10)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        # A live retransmit can finish capture and remove its readiness file
        # before the host polls. Successful completion also proves startup.
        returncode = capture.proc.poll()
        if returncode is not None:
            assert_completed(capture.communicate(), "packet capture startup")
            return capture
        if vm.run(["test", "-e", ready_file], check=False).returncode == 0:
            return capture
        time.sleep(0.1)
    capture.terminate()
    pytest.fail(f"packet capture did not become ready within {timeout}s")


def spawn_ready_recv_until_timeout(vm, namespace, config):
    ready_file = f"/tmp/phantun-recv-{time.time_ns()}"
    receiver = spawn_netns_scenario(
        vm,
        namespace,
        "recv_until_timeout",
        {**config, "ready_file": ready_file},
    )
    wait_for_guest_ready_file(vm, ready_file, timeout=config.get("timeout_sec", 10))
    return receiver


def parse_guest_json(stdout, context):
    body = stdout.strip()
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{context}: invalid guest JSON: {exc}: {body}") from exc


def received_messages(payload):
    # echo_server reports plain strings; receivers that also record the sender
    # report {"message": ..., "peer": ...} entries.
    return [entry["message"] if isinstance(entry, dict) else entry for entry in payload.get("received", [])]


def reply_messages(payload):
    return [entry["message"] for entry in payload.get("replies", [])]


def assert_receiver_messages(result, expected, context, timed_out):
    assert_completed(result, context)
    data = parse_guest_json(result.stdout, f"{context} stdout")
    messages = received_messages(data)
    if messages != expected or data.get("timed_out") is not timed_out:
        pytest.fail(f"{context}: expected messages={expected!r} timed_out={timed_out}, got {data!r}")


def require_guest_command(vm, command):
    res = vm.run(f"command -v {shlex.quote(command)}", check=False)
    return res.returncode == 0


def require_nft_or_skip(vm):
    if not require_guest_command(vm, "nft"):
        cleanup_netns_topology(vm)
        pytest.skip("nft is not available in the guest")


def kernel_has_base64_support(vm):
    # NixOS splits its build tree; the headers are in build/source.
    build = f"/lib/modules/{vm.kernel_ver}/build"
    return (
        vm.run(
            f"test -f {build}/include/linux/base64.h || test -f {build}/source/include/linux/base64.h", check=False
        ).returncode
        == 0
    )


def read_module_stat(vm, name):
    res = run_guest_python(
        vm,
        f"""
from pathlib import Path
print(Path('/sys/module/phantun/stats/{name}').read_text().strip())
""",
    )
    return int(res.stdout.strip())


def read_module_stats(vm):
    # Packet-loss and recovery tests poll stats in tight loops. Read all stat files
    # in one guest process/SSH round-trip so slow nested-QEMU runners do not miss
    # short-lived state transitions between per-stat polls.
    res = run_guest_python(
        vm,
        """
import json
from pathlib import Path

stats_root = Path('/sys/module/phantun/stats')
stats = {
    name: int((stats_root / name).read_text().strip())
    for name in %r
}
print(json.dumps(stats))
""" % (MODULE_STAT_NAMES,),
    )
    return parse_guest_json(res.stdout, "module stats stdout")


def wait_for_flows_current(vm, expected, timeout=10, reason=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        stats = read_module_stats(vm)
        if stats["flows_current"] == expected:
            return stats
        time.sleep(0.1)

    prefix = f"{reason}: " if reason else ""
    pytest.fail(f"{prefix}flows_current did not reach {expected}: current={stats!r}")


def wait_for_stat_greater(vm, name, baseline, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        stats = read_module_stats(vm)
        if stats[name] > baseline:
            return stats
        time.sleep(0.1)

    pytest.fail(f"{name} did not exceed {baseline}: current={stats!r}")


def load_managed_module(phantun_module, **kwargs):
    phantun_module.load(managed_netns="all", managed_local_ports=MANAGED_LOCAL_PORTS, **kwargs)


def load_fast_liveness_module(phantun_module, **kwargs):
    # 1s interval * 2 misses: inbound silence loses liveness after about 2s,
    # so recovery tests can force teardown/replacement quickly.
    load_managed_module(
        phantun_module,
        keepalive_interval_sec=1,
        keepalive_misses=2,
        handshake_retries=20,
        **kwargs,
    )


def require_runtime_ipv6_support(phantun_module):
    # The probe result is cached on the session-scoped module fixture, so the
    # extra ip_families=ipv6 load runs once per VM.
    cached = getattr(phantun_module, "_runtime_ipv6_supported", None)
    if cached is False:
        pytest.skip("runtime IPv6 translation support is unavailable for this module build")
    if cached is True:
        return

    try:
        phantun_module.load(managed_netns="all", managed_local_ports=str(PORTS_A[0]), ip_families="ipv6")
    except subprocess.CalledProcessError as exc:
        phantun_module._runtime_ipv6_supported = False
        phantun_module.unload()
        phantun_module.vm.run(["rm", "-f", "/etc/modprobe.d/phantun.conf"], check=False)
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        pytest.skip(
            "runtime IPv6 translation support is unavailable for this module build" + (f": {detail}" if detail else "")
        )
    else:
        phantun_module._runtime_ipv6_supported = True
        phantun_module.unload()
        phantun_module.vm.run(["rm", "-f", "/etc/modprobe.d/phantun.conf"], check=False)


def cleanup_netns_topology(vm, namespaces=(NS_A, NS_B)):
    for namespace in namespaces:
        vm.run(["ip", "netns", "del", namespace], check=False)


def ensure_netns_topology(vm, with_ipv6=False, namespace_delay_sec=0):
    cleanup_netns_topology(vm)

    # One guest command controls relative namespace/GC initialization phases.
    vm.run(f"ip netns add {NS_A} && sleep {namespace_delay_sec} && ip netns add {NS_B}")
    vm.run(["ip", "link", "add", VETH_A, "type", "veth", "peer", "name", VETH_B])
    vm.run(["ip", "link", "set", VETH_A, "netns", NS_A])
    vm.run(["ip", "link", "set", VETH_B, "netns", NS_B])

    run_in_netns(vm, NS_A, ["ip", "link", "set", "lo", "up"])
    run_in_netns(vm, NS_B, ["ip", "link", "set", "lo", "up"])

    run_in_netns(vm, NS_A, ["ip", "addr", "add", f"{NS_ADDR_A}/24", "dev", VETH_A])
    run_in_netns(vm, NS_B, ["ip", "addr", "add", f"{NS_ADDR_B}/24", "dev", VETH_B])
    run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A, "up"])
    run_in_netns(vm, NS_B, ["ip", "link", "set", VETH_B, "up"])
    run_in_netns(vm, NS_A, ["ip", "route", "add", f"{NS_ADDR_B}/32", "dev", VETH_A])
    run_in_netns(vm, NS_B, ["ip", "route", "add", f"{NS_ADDR_A}/32", "dev", VETH_B])
    if with_ipv6:
        run_in_netns(vm, NS_A, ["ip", "-6", "addr", "add", f"{NS6_ADDR_A}/64", "dev", VETH_A, "nodad"])
        run_in_netns(vm, NS_B, ["ip", "-6", "addr", "add", f"{NS6_ADDR_B}/64", "dev", VETH_B, "nodad"])
        run_in_netns(vm, NS_A, ["ip", "-6", "route", "add", f"{NS6_ADDR_B}/128", "dev", VETH_A])
        run_in_netns(vm, NS_B, ["ip", "-6", "route", "add", f"{NS6_ADDR_A}/128", "dev", VETH_B])


def netns_link_mac(vm, namespace, dev):
    res = run_in_netns(vm, namespace, ["ip", "-j", "link", "show", "dev", dev])
    links = json.loads(res.stdout)
    if not links:
        pytest.fail(f"missing link {dev!r} in {namespace}")
    return links[0]["address"]


def ensure_netns_second_path(vm, with_ipv6=False):
    vm.run(["ip", "link", "add", VETH_A_ALT, "type", "veth", "peer", "name", VETH_B_ALT])
    vm.run(["ip", "link", "set", VETH_A_ALT, "netns", NS_A])
    vm.run(["ip", "link", "set", VETH_B_ALT, "netns", NS_B])
    run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A_ALT, "up"])
    run_in_netns(vm, NS_B, ["ip", "link", "set", VETH_B_ALT, "up"])

    mac_a = netns_link_mac(vm, NS_A, VETH_A_ALT)
    mac_b = netns_link_mac(vm, NS_B, VETH_B_ALT)
    run_in_netns(
        vm, NS_A, ["ip", "neigh", "replace", NS_ADDR_B, "lladdr", mac_b, "dev", VETH_A_ALT, "nud", "permanent"]
    )
    run_in_netns(
        vm, NS_B, ["ip", "neigh", "replace", NS_ADDR_A, "lladdr", mac_a, "dev", VETH_B_ALT, "nud", "permanent"]
    )
    if with_ipv6:
        run_in_netns(
            vm,
            NS_A,
            ["ip", "-6", "neigh", "replace", NS6_ADDR_B, "lladdr", mac_b, "dev", VETH_A_ALT, "nud", "permanent"],
        )
        run_in_netns(
            vm,
            NS_B,
            ["ip", "-6", "neigh", "replace", NS6_ADDR_A, "lladdr", mac_a, "dev", VETH_B_ALT, "nud", "permanent"],
        )


def run_ping_pong(vm, src_addr, dst_addr, src_port=None, dst_port=None):
    src_port = src_port or PORTS_A[0]
    dst_port = dst_port or PORTS_B[0]
    server = spawn_netns_scenario(
        vm,
        NS_B,
        "ping_server",
        {"bind_addr": dst_addr, "bind_port": dst_port, "reply": "pong"},
    )
    try:
        time.sleep(0.2)
        client_result = run_netns_scenario(
            vm,
            NS_A,
            "ping_client",
            {
                "bind_addr": src_addr,
                "bind_port": src_port,
                "target_addr": dst_addr,
                "target_port": dst_port,
                "payload": "ping",
            },
            timeout=10,
        )
        server_result = server.communicate(timeout=10)
    except Exception:
        server.terminate()
        raise

    assert_completed(client_result, "ping client")
    assert_completed(server_result, "ping server")
    server_data = parse_guest_json(server_result.stdout, "ping server stdout")
    client_data = parse_guest_json(client_result.stdout, "ping client stdout")
    assert server_data.get("received") == "ping"
    assert server_data.get("peer") == [src_addr, src_port]
    assert client_data.get("reply") == "pong"
    assert client_data.get("peer") == [dst_addr, dst_port]


def nft_ip_prefix(addr):
    return "ip6" if ":" in addr else "ip"


def make_netns_output_probe(vm, namespace, channels, udp_action="drop", tcp_action="accept"):
    table_name = f"phantun_netns_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table inet {table_name} >/dev/null 2>&1 || true",
        f"nft add table inet {table_name}",
        (f"nft 'add chain inet {table_name} output " "{ type filter hook output priority 0; policy accept; }'"),
    ]

    for src_addr, src_port, dst_addr, dst_port in channels:
        tag = flow_tag(src_addr, src_port, dst_addr, dst_port)
        ip_prefix = nft_ip_prefix(src_addr)
        lines.append(
            f"nft add rule inet {table_name} output "
            f"{ip_prefix} saddr {src_addr} {ip_prefix} daddr {dst_addr} "
            f"udp sport {src_port} udp dport {dst_port} "
            f'counter {udp_action} comment "udp_{tag}"'
        )
        lines.append(
            f"nft add rule inet {table_name} output "
            f"{ip_prefix} saddr {src_addr} {ip_prefix} daddr {dst_addr} "
            f"tcp sport {src_port} tcp dport {dst_port} "
            f'counter {tcp_action} comment "tcp_{tag}"'
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "inet", table_name, "output")


def make_netns_output_flag_probe(vm, namespace, rules):
    table_name = f"phantun_out_flags_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table inet {table_name} >/dev/null 2>&1 || true",
        f"nft add table inet {table_name}",
        (f"nft 'add chain inet {table_name} output " "{ type filter hook output priority 0; policy accept; }'"),
    ]

    for rule in rules:
        lines.append(
            f"nft 'add rule inet {table_name} output "
            f"{nft_ip_prefix(rule['src_addr'])} saddr {rule['src_addr']} "
            f"{nft_ip_prefix(rule['dst_addr'])} daddr {rule['dst_addr']} "
            f"tcp sport {rule['src_port']} tcp dport {rule['dst_port']} "
            f"tcp flags & (fin|syn|rst|ack) == {rule['flags_expr']} "
            f"counter {rule.get('action', 'accept')} comment \"{rule['comment']}\"'"
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "inet", table_name, "output")


def make_netns_output_ipv4_pure_ack_probe(vm, namespace, src_addr, src_port, dst_addr, dst_port):
    table_name = f"phantun_pure_ack_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table inet {table_name} >/dev/null 2>&1 || true",
        f"nft add table inet {table_name}",
        (f"nft 'add chain inet {table_name} output " "{ type filter hook output priority 0; policy accept; }'"),
        (
            f"nft 'add rule inet {table_name} output "
            f"ip saddr {src_addr} ip daddr {dst_addr} "
            f"tcp sport {src_port} tcp dport {dst_port} "
            "tcp flags & (fin|syn|rst|ack) == ack "
            "ip length 40 "
            'counter accept comment "pure_ipv4_ack"\''
        ),
    ]
    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "inet", table_name, "output")


def make_netns_prerouting_flag_drop_probe(vm, namespace, rules):
    table_name = f"phantun_prerouting_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table inet {table_name} >/dev/null 2>&1 || true",
        f"nft add table inet {table_name}",
        (
            f"nft 'add chain inet {table_name} prerouting "
            "{ type filter hook prerouting priority -500; policy accept; }'"
        ),
    ]

    for rule in rules:
        lines.append(
            f"nft 'add rule inet {table_name} prerouting "
            f"{nft_ip_prefix(rule['src_addr'])} saddr {rule['src_addr']} "
            f"{nft_ip_prefix(rule['dst_addr'])} daddr {rule['dst_addr']} "
            f"tcp sport {rule['src_port']} tcp dport {rule['dst_port']} "
            f"tcp flags & (fin|syn|rst|ack) == {rule['flags_expr']} "
            f"counter {rule.get('action', 'drop')} comment \"{rule['comment']}\"'"
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "inet", table_name, "prerouting")


def make_netns_ingress_drop_probe(vm, namespace, dev, rules):
    table_name = f"phantun_in_drop_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table netdev {table_name} >/dev/null 2>&1 || true",
        f"nft add table netdev {table_name}",
        (
            f"nft 'add chain netdev {table_name} ingress "
            f"{{ type filter hook ingress device {dev} priority 0; policy accept; }}'"
        ),
    ]

    for rule in rules:
        lines.append(
            f"nft 'add rule netdev {table_name} ingress "
            f"ip saddr {rule['src_addr']} ip daddr {rule['dst_addr']} "
            f"tcp sport {rule['src_port']} tcp dport {rule['dst_port']} "
            f"counter drop comment \"{rule['comment']}\"'"
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "netdev", table_name, "ingress")


def payload_bytes(payload):
    if isinstance(payload, str):
        return payload.encode()
    return payload


def tcp_payload_match_expr(payload):
    chunks = []
    payload = payload_bytes(payload)
    for offset in range(0, len(payload), 8):
        chunk = payload[offset : offset + 8]
        chunks.append(f"@th,{160 + offset * 8},{len(chunk) * 8} 0x{chunk.hex()}")
    return " ".join(chunks)


def make_netns_tcp_payload_probe(vm, namespace, payload_rules):
    table_name = f"phantun_payload_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table inet {table_name} >/dev/null 2>&1 || true",
        f"nft add table inet {table_name}",
        (f"nft 'add chain inet {table_name} output " "{ type filter hook output priority 0; policy accept; }'"),
    ]

    for rule in payload_rules:
        payload_match = tcp_payload_match_expr(rule["payload"])
        action = rule.get("action", "accept")
        lines.append(
            f"nft add rule inet {table_name} output "
            f'ip saddr {rule["src_addr"]} ip daddr {rule["dst_addr"]} '
            f'tcp sport {rule["src_port"]} tcp dport {rule["dst_port"]} '
            f"{payload_match} "
            f'counter {action} comment "{rule["comment"]}"'
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "inet", table_name, "output")


def make_netns_ingress_flag_drop_probe(vm, namespace, device, rules):
    table_name = f"phantun_ingress_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table netdev {table_name} >/dev/null 2>&1 || true",
        f"nft add table netdev {table_name}",
        (
            f"nft 'add chain netdev {table_name} ingress "
            f"{{ type filter hook ingress device {device} priority 0; policy accept; }}'"
        ),
    ]

    for rule in rules:
        lines.append(
            f"nft 'add rule netdev {table_name} ingress "
            f"{nft_ip_prefix(rule['src_addr'])} saddr {rule['src_addr']} "
            f"{nft_ip_prefix(rule['dst_addr'])} daddr {rule['dst_addr']} "
            f"tcp sport {rule['src_port']} tcp dport {rule['dst_port']} "
            f"tcp flags & (fin|syn|rst|ack) == {rule['flags_expr']} "
            f"counter {rule.get('action', 'drop')} comment \"{rule['comment']}\"'"
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "netdev", table_name, "ingress")


def make_netns_ingress_payload_drop_probe(vm, namespace, device, rules):
    table_name = f"phantun_ingress_{uuid.uuid4().hex[:8]}"
    lines = [
        f"nft delete table netdev {table_name} >/dev/null 2>&1 || true",
        f"nft add table netdev {table_name}",
        (
            f"nft 'add chain netdev {table_name} ingress "
            f"{{ type filter hook ingress device {device} priority 0; policy accept; }}'"
        ),
    ]

    for rule in rules:
        payload_match = tcp_payload_match_expr(rule["payload"])
        lines.append(
            f"nft 'add rule netdev {table_name} ingress "
            f"{nft_ip_prefix(rule['src_addr'])} saddr {rule['src_addr']} "
            f"{nft_ip_prefix(rule['dst_addr'])} daddr {rule['dst_addr']} "
            f"tcp sport {rule['src_port']} tcp dport {rule['dst_port']} "
            f"{payload_match} "
            f"counter {rule.get('action', 'drop')} comment \"{rule['comment']}\"'"
        )

    run_in_netns(vm, namespace, "\n".join(lines))
    return NetnsNftProbe(namespace, "netdev", table_name, "ingress")


def probe_comment(prefix, src_addr, src_port, dst_addr, dst_port):
    return f"{prefix}_{flow_tag(src_addr, src_port, dst_addr, dst_port)}"


def flow_tag(src_addr, src_port, dst_addr, dst_port):
    return f"{src_addr}_{src_port}_to_{dst_addr}_{dst_port}".replace(".", "_").replace(":", "_")
