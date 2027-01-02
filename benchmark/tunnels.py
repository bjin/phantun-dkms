"""How each compared tunnel is set up.

Every tunnel carries UDP from CLIENT_PORTS in NS_A to PORT_B in NS_B. WireGuard
uses the first of them, and `iperf3 -u` one per stream. All tunnels run with the
options their documentation suggests, and with enough buffer space for bursts.
BENCHMARK.md explains the settings that differ from the defaults.
"""

from collections.abc import Callable
from dataclasses import dataclass

from helpers import NS_A, NS_ADDR_A, NS_ADDR_B, NS_B, PORT_A, PORT_B, VETH_A, VETH_B, run_in_netns
from lab import GUEST_DIR, Lab

LOCALHOST = "127.0.0.1"
# One stream mostly measures iperf3's sending thread. With two, both hosts have
# a CPU for each stream and one for the packets that arrive.
UDP_STREAMS = 2
CLIENT_PORTS = range(PORT_A, PORT_A + UDP_STREAMS)
# Fake-TCP port of the tunnels that run their own server.
TUNNEL_PORT = 4567
PHANTUN_TUN = "tun-phantun"
# In packets. The default of 500 overflows at high rates.
TUN_QUEUE_LEN = 10_000


@dataclass(frozen=True)
class Tunnel:
    key: str  # labelled in report.py
    start: Callable[[Lab], None]
    # Where the application in NS_A sends its UDP: the peer itself if the tunnel
    # is transparent, or the tunnel's local listener on the same port.
    target: str = NS_ADDR_B
    wire_protocol: str = "tcp"


def start_nothing(lab):
    pass


def start_phantun_dkms(lab):
    # Both selectors, so that iperf3's TCP control connection to PORT_B is left alone.
    peers = [f"{NS_ADDR_B}:{PORT_B}", *(f"{NS_ADDR_A}:{port}" for port in CLIENT_PORTS)]
    lab.module.load(
        managed_netns="all",
        managed_local_ports=",".join(map(str, [PORT_B, *CLIENT_PORTS])),
        managed_remote_peers=",".join(peers),
    )


def start_mimic(lab):
    # Filters on NS_A's ports in both namespaces, for the same reason as above.
    for ns, veth, side in ((NS_A, VETH_A, "local"), (NS_B, VETH_B, "remote")):
        filters = [arg for port in CLIENT_PORTS for arg in ("-f", f"{side}={NS_ADDR_A}:{port}")]
        lab.daemon(ns, f"mimic-{side}", ["mimic", "run", veth, *filters], "Mimic successfully deployed")


def nft_chain(lab, ns, chain):
    run_in_netns(lab.vm, ns, f"nft 'table ip benchmark {{ chain benchmark {{ {chain} }}; }}'")


def start_phantun(lab):
    for ns in (NS_A, NS_B):
        run_in_netns(lab.vm, ns, "sysctl -qw net.ipv4.ip_forward=1")
    nft_chain(
        lab,
        NS_A,
        f"type nat hook postrouting priority srcnat; iifname {PHANTUN_TUN} oifname {VETH_A} masquerade;",
    )
    nft_chain(
        lab,
        NS_B,
        "type nat hook prerouting priority dstnat;" f" iifname {VETH_B} tcp dport {TUNNEL_PORT} dnat to 192.168.201.2;",
    )
    ready = "Created TUN device"
    server = ["phantun_server", "-4", "--tun", PHANTUN_TUN, "-l", str(TUNNEL_PORT), "-r", f"{LOCALHOST}:{PORT_B}"]
    lab.daemon(NS_B, "phantun-server", server, ready)
    remote = f"{NS_ADDR_B}:{TUNNEL_PORT}"
    client = ["phantun_client", "-4", "--tun", PHANTUN_TUN, "-l", f"{LOCALHOST}:{PORT_B}", "-r", remote]
    lab.daemon(NS_A, "phantun-client", client, ready)
    for ns in (NS_A, NS_B):
        run_in_netns(lab.vm, ns, f"ip link set {PHANTUN_TUN} txqueuelen {TUN_QUEUE_LEN}")


def start_udp2raw(lab, *options):
    # Keeps the kernel from resetting the fake connection, like udp2raw's -a does with iptables.
    for ns, port in ((NS_A, "sport"), (NS_B, "dport")):
        nft_chain(lab, ns, f"type filter hook input priority filter; tcp {port} {TUNNEL_PORT} drop;")
    # Receivers merge fake-TCP segments (GRO), which udp2raw only undoes with --fix-gro.
    common = ["--raw-mode", "faketcp", "--fix-gro", "--disable-color", *options]
    server = ["udp2raw", "-s", "-l", f"{NS_ADDR_B}:{TUNNEL_PORT}", "-r", f"{LOCALHOST}:{PORT_B}"]
    server += ["--dev", VETH_B, *common]
    lab.daemon(NS_B, "udp2raw-server", server, "now listening at")
    client = ["udp2raw", "-c", "-l", f"{LOCALHOST}:{PORT_B}", "-r", f"{NS_ADDR_B}:{TUNNEL_PORT}"]
    client += ["--dev", VETH_A, *common]
    lab.daemon(NS_A, "udp2raw-client", client, "to client_ready")


def start_udp2raw_plain(lab):
    start_udp2raw(lab, "--cipher-mode", "none", "--auth-mode", "none", "--disable-anti-replay")


def start_control_relay(lab, tunnel):
    """Let iperf3's TCP control connection reach NS_B at the address of a tunnel's local UDP listener."""
    if tunnel.target == LOCALHOST:
        relay = ["python3", str(GUEST_DIR / "tcp_relay.py"), LOCALHOST, NS_ADDR_B, str(PORT_B)]
        lab.daemon(NS_A, "relay", relay)
        lab.wait_for(NS_A, f"ss -Hltn 'sport = :{PORT_B}' | grep -q .", "the control relay")


NO_TUNNEL = Tunnel("none", start_nothing, wire_protocol="udp")
TUNNELS = (
    NO_TUNNEL,
    Tunnel("phantun-dkms", start_phantun_dkms),
    Tunnel("mimic", start_mimic),
    Tunnel("phantun", start_phantun, target=LOCALHOST),
    Tunnel("udp2raw-plain", start_udp2raw_plain, target=LOCALHOST),
    Tunnel("udp2raw", start_udp2raw, target=LOCALHOST),
)
