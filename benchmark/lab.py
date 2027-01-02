"""The emulated network in the test VM: two hosts and the wire between them.

    NS_A  VETH_A --- WIRE_A  [bridge]  WIRE_B --- VETH_B  NS_B
    client               NS_WIRE                     server

Each host owns every other vCPU. Its applications and tunnel daemons run there,
and packets that arrive from the wire are processed on its first vCPU, like those
of a network card with one queue. Without that split, veth would process the
receiving host's work on the sender's CPU.
"""

import base64
import json
import os
import shlex
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import nixos
from guest_agent import KernelLog
from helpers import (
    NS_A,
    NS_ADDR_A,
    NS_ADDR_B,
    NS_B,
    PORT_A,
    PORT_B,
    VETH_A,
    VETH_B,
    WG_PEER_B,
    cleanup_netns_topology,
    make_nft_probe,
    run_in_netns,
    setup_wireguard_pair,
    wait_for_guest_condition,
)
from host import check_host, pick_cpus
from vm import VM, kernel_problems

GUEST_DIR = Path(__file__).resolve().parent / "guest"
sys.path.insert(0, str(GUEST_DIR))

from measure import ping_command, round_trips_us

VCPUS = 8
# Idle vCPUs stop their core without leaving the guest, as on bare metal. They own
# those cores anyway, and tunnels wake idle CPUs all the time.
VNG_ARGS = ("--qemu-opts=-overcommit cpu-pm=on",)
VM_LIFETIME_SEC = 24 * 3600

IPERF_PORT = 5201
UDP_PAYLOAD = 1300
# The largest that fits udp2raw's encryption. Everyone uses it, so that all
# tunnels process the same packets.
WIREGUARD_MTU = 1342

NS_WIRE = "pht-wire"
WIRE_A = "wire-a"
WIRE_B = "wire-b"
NAMESPACES = (NS_A, NS_B, NS_WIRE)
# Fits the bandwidth-delay product of 10 Gbps at 50 ms several times.
MAX_SOCKET_BUFFER = 256 << 20
# For programs that do not choose the size of their receive buffer, like Phantun.
# Linux's default of 208 KB overflows with the bursts that WireGuard sends.
DEFAULT_SOCKET_BUFFER = 4 << 20
# In pages. The kernel derives a limit from the guest's memory that is lower than
# what both ends of one such connection buffer, and transfers stall when they reach it.
TCP_MEM = "524288 786432 1048576"
# netem holds every packet for the emulated delay; its default limit of 1000
# would cap 25 ms at 480 Mbps.
NETEM_LIMIT = 200_000


@contextmanager
def booted_vm(log_dir):
    """Check the host and yield (vm, facts, warnings) with a VM that owns its CPUs."""
    if not nixos.ON_NIXOS or "BENCHMARK_VERSIONS" not in os.environ:
        sys.exit(f"Run this on NixOS, with: nix develop ./benchmark -c python3 {sys.argv[0]}")
    facts, warnings = check_host(pick_cpus(VCPUS))
    for warning in warnings:
        print(f"warning: {warning}", flush=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    vm = VM("host", log_dir, host_cpus=facts["pinned_cpus"], vng_args=VNG_ARGS, lifetime_sec=VM_LIFETIME_SEC)
    try:
        vm.start()
        yield vm, facts, warnings
    finally:
        vm.stop()


class Lab:
    def __init__(self, vm, module):
        self.vm = vm
        self.module = module
        count = len(vm.host_cpus)
        self.cpus = {NS_A: range(0, count, 2), NS_B: range(1, count, 2)}
        self.wireguard_peers = 0
        self.log = None
        self.daemons = []
        vm.run(
            f"sysctl -qw net.core.rmem_max={MAX_SOCKET_BUFFER} net.core.wmem_max={MAX_SOCKET_BUFFER}"
            f" net.core.rmem_default={DEFAULT_SOCKET_BUFFER}"
            f" net.ipv4.tcp_rmem='4096 131072 {MAX_SOCKET_BUFFER}' net.ipv4.tcp_wmem='4096 65536 {MAX_SOCKET_BUFFER}'"
            f" net.ipv4.tcp_mem='{TCP_MEM}'"
            # Stands in for the receive ring of a network card. UDP that a tunnel
            # decodes passes the same queue again, so results under gross overload
            # are pessimistic; run.py only reports rates that arrive.
            " net.core.netdev_max_backlog=10000 && modprobe -a tcp_bbr wireguard sch_netem tun"
        )

    def build(self):
        """Create the network. Every tunnel gets a new one."""
        cleanup_netns_topology(self.vm, NAMESPACES)
        self.log = KernelLog(self.vm)
        commands = ["set -e", *(f"ip netns add {ns}; ip -n {ns} link set lo up" for ns in NAMESPACES)]
        commands.append(f"ip -n {NS_WIRE} link add br0 type bridge")
        ends = ((NS_A, VETH_A, NS_ADDR_A, WIRE_A, NS_B), (NS_B, VETH_B, NS_ADDR_B, WIRE_B, NS_A))
        for ns, veth, addr, wire, receiver in ends:
            # Every packet is on the wire as it would be between two machines: one
            # datagram or segment each, with its checksum filled in and verified.
            no_offload = "tx off sg on tso off gso off"
            commands += [
                f"ip link add {veth} netns {ns} type veth peer name {wire} netns {NS_WIRE}",
                f"ip netns exec {ns} ethtool -K {veth} {no_offload} gro on",
                f"ip netns exec {NS_WIRE} ethtool -K {wire} {no_offload} gro off",
                f"ip -n {ns} addr add {addr}/24 dev {veth}",
                f"ip -n {NS_WIRE} link set {wire} master br0 up",
                f"ip -n {ns} link set {veth} up",
                f"ip netns exec {NS_WIRE} sh -c"
                f" 'echo {1 << self.cpus[receiver][0]:x} > /sys/class/net/{wire}/queues/rx-0/rps_cpus'",
            ]
        commands.append(f"ip -n {NS_WIRE} link set br0 up")
        self.vm.run("\n".join(commands))
        self.wait_for(NS_A, f"ping -c1 -W1 {NS_ADDR_B}", "a reply over the wire")

    def shape(self, rtt_ms):
        for wire in (WIRE_A, WIRE_B):
            run_in_netns(self.vm, NS_WIRE, f"tc qdisc del dev {wire} root 2>/dev/null || true")
            if rtt_ms:
                delay = f"netem delay {rtt_ms / 2}ms limit {NETEM_LIMIT}"
                run_in_netns(self.vm, NS_WIRE, f"tc qdisc add dev {wire} root {delay}")

    def add_wireguard(self, endpoint):
        """Connect the hosts with WireGuard; NS_A reaches its peer at the endpoint address."""
        self._align_wireguard_peers()
        setup_wireguard_pair(self.vm, endpoint_a=None, endpoint_b=endpoint, persistent_keepalive=0)
        self.wireguard_peers += 2
        for ns in (NS_A, NS_B):
            run_in_netns(self.vm, ns, ["ip", "link", "set", "wg0", "mtu", str(WIREGUARD_MTU)])
        self.wait_for(NS_A, f"ping -c1 -W1 {WG_PEER_B}", "a reply through WireGuard", timeout=20)

    def _align_wireguard_peers(self):
        """Make both hosts' next peers transmit on the second vCPU of their own host.

        WireGuard numbers all peers since it was loaded, and transmits the packets
        of peer N on CPU N % count. Left alone, every third tunnel would transmit
        on the vCPU that receives them on the other host, at a third of the speed.
        """
        count = len(self.vm.host_cpus)
        padding = (self.cpus[NS_A][1] - (self.wireguard_peers + 1)) % count
        if padding:
            peers = " ".join(f"peer {base64.b64encode(os.urandom(32)).decode()}" for _ in range(padding))
            self.vm.run(f"ip link add wg-pad type wireguard && wg set wg-pad {peers} && ip link del wg-pad")
            self.wireguard_peers += padding

    def daemon(self, ns, name, command, ready=None):
        """Start a process on the host's own CPUs, and wait until its log contains ready."""
        log = f"/tmp/bench-{name}.log"
        self.daemons.append(log)
        cpus = ",".join(map(str, self.cpus[ns]))
        command = f"ip netns exec {ns} taskset -c {cpus} env RUST_LOG=info {shlex.join(command)}"
        self.vm.run(f"setsid {command} </dev/null >{log} 2>&1 &")
        if ready:
            wait_for_guest_condition(self.vm, f"grep -q {shlex.quote(ready)} {log}", 10, f"{ready!r} in {log}")

    def wait_for(self, ns, command, description, timeout=10):
        wait_for_guest_condition(self.vm, f"ip netns exec {ns} {command}", timeout, description)

    def wire_protocols(self, action):
        """Return which of "tcp" and "udp" cross the wire while action() runs."""
        rules = [(protocol, f"ip protocol {protocol}", "accept") for protocol in ("tcp", "udp")]
        probes = [make_nft_probe(self.vm, NS_WIRE, "ingress", rules, device=wire) for wire in (WIRE_A, WIRE_B)]
        try:
            action()
            return {comment for comment, _, _ in rules if any(probe.packets(self.vm, comment) for probe in probes)}
        finally:
            for probe in probes:
                probe.cleanup(self.vm)

    def ping(self, target, count, interval_ms):
        """Return the round-trip times from NS_A in microseconds."""
        result = run_in_netns(self.vm, NS_A, ping_command(target, count, interval_ms))
        return round_trips_us(result.stdout)

    def tcp(self, target, duration, warmup=2, mbps=None, **options):
        """Measure one TCP stream, as fast as possible unless its rate is given."""
        rate = ["-b", f"{mbps}M"] if mbps else []
        return self._iperf(target, IPERF_PORT, ["-C", "bbr", *rate], duration, warmup, **options)

    def udp(self, target, duration, streams=1, bits_per_sec=0, gso=False, **options):
        """Measure UDP from PORT_A upwards to PORT_B, as fast as possible unless the total rate is given.

        With gso, both applications pass many datagrams to and from the kernel at once.
        """
        args = ["-u", "-l", str(UDP_PAYLOAD), "--cport", str(PORT_A), "-P", str(streams), "-w", "4M"]
        # The default pacing interval of 1 ms makes bursts that overflow socket buffers.
        args += ["-b", str(int(bits_per_sec / streams)), "--pacing-timer", "100", *(["--gsro"] if gso else [])]
        for last_attempt in (False, False, True):
            try:
                return self._iperf(target, PORT_B, args, duration, warmup=1, **options)
            except RuntimeError:
                # Leftovers of an overloaded transfer can break iperf3's handshake.
                if last_attempt:
                    raise
                time.sleep(2)
        raise AssertionError("unreachable")

    def _iperf(self, target, port, args, duration, warmup, ping=None, cycles_event="cycles"):
        """Run iperf3 from NS_A to NS_B and return the output of guest/measure.py.

        With ping, also measure round trips to that address during the transfer.
        """
        # Only the tunnels compete with incoming packets for CPU time. iperf3 is
        # just the load, and loses packets at random when it has to.
        cpus = {ns: ",".join(map(str, cpus[1:])) for ns, cpus in self.cpus.items()}
        config = {
            "ping": ping,
            "cycles_event": cycles_event,
            "duration": duration,
            "warmup": warmup,
            "server": {"ns": NS_B, "cpus": cpus[NS_B], "port": port},
            "client": {
                "ns": NS_A,
                "cpus": cpus[NS_A],
                "args": ["-c", target, "-p", str(port), "-t", str(duration), "-O", str(warmup), *args],
            },
        }
        result = self.vm.run(["python3", str(GUEST_DIR / "measure.py"), json.dumps(config)], check=False)
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or subprocess.list2cmdline(args))
        return json.loads(result.stdout)

    def daemon_logs(self):
        return self.vm.run(["tail", "-n", "30", *self.daemons], check=False).stdout if self.daemons else ""

    def tear_down(self):
        """Remove everything build() and the tunnel created. Return the kernel's complaints."""
        for signal, grace_sec in (("TERM", 1), ("KILL", 0.2)):
            pids = f"for ns in {' '.join(NAMESPACES)}; do ip netns pids $ns; done 2>/dev/null"
            if self.vm.run(f"{pids} | xargs -r kill -{signal}; {pids}", check=False).stdout.strip():
                time.sleep(grace_sec)
        self.daemons.clear()
        self.vm.reset_guest(self.log)
        problems = kernel_problems(self.log.read())
        self.log.close()
        return problems
