import json
import os
import select
import shlex
import subprocess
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
# Not managed by the module: the raw peer is not another module endpoint.
RAW_PEER_PORT = 45000

# The kernel WireGuard pair of setup_wireguard_pair().
WG_ADDR_A = "10.10.0.1/24"
WG_ADDR_B = "10.10.0.2/24"
WG_PEER_A = "10.10.0.1"
WG_PEER_B = "10.10.0.2"
PORT_A = 2222
PORT_B = 3333

# Default selector and shaping payloads for tests that do not exercise the
# selector or payload parsing themselves.
MANAGED_LOCAL_PORTS = "2222,3333,4444,5555"
REQ = "HSREQ42"
RESP = "HSRESP42"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GUEST_SCENARIOS = str(PROJECT_ROOT / "tests/guest/scenarios.py")


class GuestProcess:
    def __init__(self, proc):
        self.proc = proc

    def wait_ready(self, timeout=30):
        """Wait until the scenario has announced that its socket can receive.

        Also returns if the scenario has exited; communicate() then tells why.
        """
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        line = b""
        while not line.endswith(b"\n"):
            if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                pytest.fail(f"guest scenario was not ready within {timeout}s: {self.proc.args[-1]}")
            # Byte by byte, because communicate() cannot see what a buffer holds.
            byte = os.read(fd, 1)
            if not byte:
                return
            line += byte
        if line != b"ready\n":
            pytest.fail(f"guest scenario printed {line!r} before it was ready")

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
        return vm.agent.call("counters", ns=self.namespace, family=self.family, table=self.table_name)[comment]

    def wait_for(self, vm, comment, minimum=1, timeout=10):
        """Wait until a rule has counted at least minimum packets, and return the count."""
        packets, reached = vm.agent.call(
            "wait_counter",
            ns=self.namespace,
            family=self.family,
            table=self.table_name,
            comment=comment,
            minimum=minimum,
            timeout=timeout,
        )
        if not reached:
            pytest.fail(f"nft rule {comment!r} counted {packets} packets in {timeout}s, expected {minimum}")
        return packets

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
    vm.spawned.append(proc)
    return GuestProcess(proc)


def run_guest_scenario(vm, scenario, config, check=True, **kwargs):
    return vm.run(["python3", GUEST_SCENARIOS, scenario, json.dumps(config)], check=check, **kwargs)


def spawn_guest_scenario(vm, scenario, config, namespace=None, **kwargs):
    """Start a scenario in the background and return once its socket can receive."""
    prefix = ["ip", "netns", "exec", namespace] if namespace else []
    config = json.dumps({**config, "announce_ready": True})
    process = spawn_guest_command(vm, [*prefix, "python3", GUEST_SCENARIOS, scenario, config], **kwargs)
    process.wait_ready()
    return process


def run_netns_scenario(vm, namespace, scenario, config, check=True, **kwargs):
    return run_in_netns(
        vm,
        namespace,
        ["python3", GUEST_SCENARIOS, scenario, json.dumps(config)],
        check=check,
        **kwargs,
    )


def spawn_netns_scenario(vm, namespace, scenario, config, **kwargs):
    return spawn_guest_scenario(vm, scenario, config, namespace, **kwargs)


def wait_for_guest_condition(vm, cmd, timeout, description, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if vm.run(cmd, check=False).returncode == 0:
            return
        time.sleep(interval)
    pytest.fail(f"{description} was not observed within {timeout}s")


def wait_for_guest_file(vm, path, timeout=5):
    if not vm.agent.call("wait_path", path=path, timeout=timeout):
        pytest.fail(f"guest file {path!r} did not appear within {timeout}s")


def write_guest_text(vm, path, content):
    vm.run(["python3", "-c", f"from pathlib import Path; Path({path!r}).write_text({content!r})"])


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


def read_module_stats(vm):
    return vm.agent.call("stats")


def read_module_stat(vm, name):
    return read_module_stats(vm)[name]


def assert_module_stats(vm, **expected):
    """Compare counters with exact values. Loading the module resets them to zero."""
    stats = read_module_stats(vm)
    wrong = {name: stats[name] for name, value in expected.items() if stats[name] != value}
    if wrong:
        pytest.fail(f"expected {expected!r}, but got {wrong!r} in {stats!r}")


def wait_for_stat(vm, name, comparison, value, timeout=10, reason=None):
    """Wait on the guest clock until the counter compares true, and return all counters."""
    stats, reached = vm.agent.call("wait_stat", name=name, comparison=comparison, value=value, timeout=timeout)
    if not reached:
        prefix = f"{reason}: " if reason else ""
        pytest.fail(f"{prefix}{name} {comparison} {value} not reached within {timeout}s: {stats!r}")
    return stats


def wait_for_flows_current(vm, expected, timeout=10, reason=None):
    return wait_for_stat(vm, "flows_current", "==", expected, timeout, reason)


def wait_for_stat_greater(vm, name, baseline, timeout=10):
    return wait_for_stat(vm, name, ">=", baseline + 1, timeout)


def load_managed_module(phantun_module, **kwargs):
    phantun_module.load(**{"managed_netns": "all", "managed_local_ports": MANAGED_LOCAL_PORTS, **kwargs})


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


def ensure_netns_topology(vm, with_ipv6=False, namespace_delay_sec=0, tx_queues=1):
    """Connect NS_A and NS_B with a veth pair. The guest_state fixture removes them."""
    cleanup_netns_topology(vm)
    ends = (
        (NS_A, VETH_A, NS_ADDR_A, NS6_ADDR_A, NS_ADDR_B, NS6_ADDR_B),
        (NS_B, VETH_B, NS_ADDR_B, NS6_ADDR_B, NS_ADDR_A, NS6_ADDR_A),
    )
    # One guest command, so that the delay controls the phase between the
    # namespaces' periodic work.
    commands = [
        "set -e",
        f"ip netns add {NS_A}",
        f"sleep {namespace_delay_sec}",
        f"ip netns add {NS_B}",
        f"ip link add {VETH_A} numtxqueues {tx_queues} netns {NS_A} type veth peer name {VETH_B} netns {NS_B}",
    ]
    for namespace, device, addr, addr6, _, _ in ends:
        commands.append(f"ip -n {namespace} link set lo up")
        commands.append(f"ip -n {namespace} addr add {addr}/24 dev {device}")
        commands.append(f"ip -n {namespace} link set {device} up")
        if with_ipv6:
            commands.append(f"ip -n {namespace} -6 addr add {addr6}/64 dev {device} nodad")
    # A route needs the device up, and on veth that takes both ends.
    for namespace, device, _, _, peer, peer6 in ends:
        commands.append(f"ip -n {namespace} route add {peer}/32 dev {device}")
        if with_ipv6:
            commands.append(f"ip -n {namespace} -6 route add {peer6}/128 dev {device}")
    vm.run("\n".join(commands))


def set_link_mtu(vm, mtu):
    for namespace, device in ((NS_A, VETH_A), (NS_B, VETH_B)):
        run_in_netns(vm, namespace, ["ip", "link", "set", device, "mtu", str(mtu)])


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


# Before the module's PRE_ROUTING hook (-399) and before defragmentation (-400).
NFT_PRIORITIES = {"prerouting": -500, "ingress": 0, "input": 0, "output": 0}


def make_nft_probe(vm, namespace, hook, rules, *, device=None, priority=None, policy="accept"):
    """Install a table with one chain and return its NetnsNftProbe.

    Each rule is (comment, match, action). It counts what it matches; the comment
    names the counter. The ingress hook is per device and sees packets before
    everything but link-layer taps.
    """
    family = "netdev" if hook == "ingress" else "inet"
    table = f"phantun_{hook}_{uuid.uuid4().hex[:8]}"
    attach = f"{hook} device {device}" if device else hook
    if priority is None:
        priority = NFT_PRIORITIES[hook]
    script = [
        f"add table {family} {table}",
        f"add chain {family} {table} {hook} " f"{{ type filter hook {attach} priority {priority}; policy {policy}; }}",
    ]
    for comment, match, action in rules:
        script.append(f'add rule {family} {table} {hook} {match} counter {action} comment "{comment}"')
    run_in_netns(vm, namespace, ["nft", "\n".join(script)])
    return NetnsNftProbe(namespace, family, table, hook)


def match_tuple(protocol, src_addr, src_port, dst_addr, dst_port):
    ip = "ip6" if ":" in src_addr else "ip"
    return f"{ip} saddr {src_addr} {ip} daddr {dst_addr} {protocol} sport {src_port} {protocol} dport {dst_port}"


def match_flags(flags):
    """PSH and URG are ignored."""
    return f"tcp flags & (fin|syn|rst|ack) == {flags}"


def match_tcp_payload(payload):
    """Match segments whose payload starts with these bytes, assuming a 20-byte TCP header."""
    payload = payload.encode() if isinstance(payload, str) else payload
    chunks = [(offset, payload[offset : offset + 8]) for offset in range(0, len(payload), 8)]
    return " ".join(f"@th,{160 + offset * 8},{len(chunk) * 8} 0x{chunk.hex()}" for offset, chunk in chunks)


def _tcp_rules(rules, default_action):
    """Translate rule dicts; flags_expr and payload are optional."""
    for rule in rules:
        match = match_tuple("tcp", rule["src_addr"], rule["src_port"], rule["dst_addr"], rule["dst_port"])
        if "flags_expr" in rule:
            match += " " + match_flags(rule["flags_expr"])
        if "payload" in rule:
            match += " " + match_tcp_payload(rule["payload"])
        yield rule["comment"], match, rule.get("action", default_action)


def make_netns_output_probe(vm, namespace, channels, udp_action="drop", tcp_action="accept"):
    rules = []
    for channel in channels:
        rules.append((probe_comment("udp", *channel), match_tuple("udp", *channel), udp_action))
        rules.append((probe_comment("tcp", *channel), match_tuple("tcp", *channel), tcp_action))
    return make_nft_probe(vm, namespace, "output", rules)


def make_netns_output_flag_probe(vm, namespace, rules):
    return make_nft_probe(vm, namespace, "output", _tcp_rules(rules, "accept"))


def make_netns_tcp_payload_probe(vm, namespace, rules):
    return make_nft_probe(vm, namespace, "output", _tcp_rules(rules, "accept"))


def make_netns_output_ipv4_pure_ack_probe(vm, namespace, src_addr, src_port, dst_addr, dst_port):
    match = match_tuple("tcp", src_addr, src_port, dst_addr, dst_port)
    rules = [("pure_ipv4_ack", f"{match} {match_flags('ack')} ip length 40", "accept")]
    return make_nft_probe(vm, namespace, "output", rules)


def make_netns_prerouting_flag_drop_probe(vm, namespace, rules):
    return make_nft_probe(vm, namespace, "prerouting", _tcp_rules(rules, "drop"))


def make_netns_ingress_drop_probe(vm, namespace, device, rules):
    return make_nft_probe(vm, namespace, "ingress", _tcp_rules(rules, "drop"), device=device)


def make_netns_ingress_flag_drop_probe(vm, namespace, device, rules):
    return make_nft_probe(vm, namespace, "ingress", _tcp_rules(rules, "drop"), device=device)


def make_netns_ingress_payload_drop_probe(vm, namespace, device, rules):
    return make_nft_probe(vm, namespace, "ingress", _tcp_rules(rules, "drop"), device=device)


def probe_comment(prefix, src_addr, src_port, dst_addr, dst_port):
    return f"{prefix}_{flow_tag(src_addr, src_port, dst_addr, dst_port)}"


def flow_tag(src_addr, src_port, dst_addr, dst_port):
    return f"{src_addr}_{src_port}_to_{dst_addr}_{dst_port}".replace(".", "_").replace(":", "_")


def guest_keypair(vm):
    private_key = vm.run(["wg", "genkey"]).stdout.strip()
    public_key = vm.run(f"printf '%s' {shlex.quote(private_key)} | wg pubkey").stdout.strip()
    return private_key, public_key


def write_guest_secret(vm, path, secret):
    vm.run(f"umask 077 && printf '%s' {shlex.quote(secret)} > {shlex.quote(path)}")


def latest_handshake_timestamp(vm, namespace):
    res = run_in_netns(vm, namespace, ["wg", "show", "wg0", "latest-handshakes"])
    parts = res.stdout.strip().split()
    if len(parts) < 2:
        return 0
    return int(parts[1])


def wait_for_handshake(vm, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if latest_handshake_timestamp(vm, NS_A) > 0 and latest_handshake_timestamp(vm, NS_B) > 0:
            return
        time.sleep(0.5)
    pytest.fail("WireGuard handshake did not complete on both peers")


def setup_wireguard_pair(vm, endpoint_a=NS_ADDR_A, endpoint_b=NS_ADDR_B, persistent_keepalive=1):
    """Connect wg0 in NS_A and NS_B. Without endpoint_a, NS_B only learns it from NS_A's first packet."""
    priv_a, pub_a = guest_keypair(vm)
    priv_b, pub_b = guest_keypair(vm)
    key_a_path = "/tmp/wg-a.key"
    key_b_path = "/tmp/wg-b.key"

    write_guest_secret(vm, key_a_path, priv_a)
    write_guest_secret(vm, key_b_path, priv_b)

    run_in_netns(vm, NS_A, ["ip", "link", "add", "wg0", "type", "wireguard"])
    run_in_netns(vm, NS_B, ["ip", "link", "add", "wg0", "type", "wireguard"])
    run_in_netns(vm, NS_A, ["ip", "address", "add", WG_ADDR_A, "dev", "wg0"])
    run_in_netns(vm, NS_B, ["ip", "address", "add", WG_ADDR_B, "dev", "wg0"])

    run_in_netns(
        vm,
        NS_A,
        [
            "wg",
            "set",
            "wg0",
            "listen-port",
            str(PORT_A),
            "private-key",
            key_a_path,
            "peer",
            pub_b,
            "allowed-ips",
            f"{WG_PEER_B}/32",
            "endpoint",
            f"{endpoint_b}:{PORT_B}",
            "persistent-keepalive",
            str(persistent_keepalive),
        ],
    )
    run_in_netns(
        vm,
        NS_B,
        [
            "wg",
            "set",
            "wg0",
            "listen-port",
            str(PORT_B),
            "private-key",
            key_b_path,
            "peer",
            pub_a,
            "allowed-ips",
            f"{WG_PEER_A}/32",
            *(["endpoint", f"{endpoint_a}:{PORT_A}"] if endpoint_a else []),
            "persistent-keepalive",
            str(persistent_keepalive),
        ],
    )
    run_in_netns(vm, NS_A, ["ip", "link", "set", "wg0", "up"])
    run_in_netns(vm, NS_B, ["ip", "link", "set", "wg0", "up"])
    return key_a_path, key_b_path
