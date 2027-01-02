#!/usr/bin/env python3
"""Render the records of a benchmark run as Markdown. Usage: report.py RESULTS_DIR"""

import json
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

TUNNEL_LABELS = {
    "phantun-dkms": "**phantun-dkms** (this project)",
    "mimic": "Mimic",
    "phantun": "Phantun",
    "udp2raw-plain": "udp2raw, encryption off",
    "udp2raw": "udp2raw, default encryption",
}
TCP_LABELS = {"direct": "No WireGuard, no tunnel", "none": "WireGuard only", **TUNNEL_LABELS}
UDP_LABELS = {"none": "No tunnel", **TUNNEL_LABELS}


def read_records(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def table(header, rows):
    lines = [header, ["---", *["---:"] * (len(header) - 1)], *rows]
    return "\n".join(f"| {' | '.join(line)} |" for line in lines)


class Results:
    def __init__(self, records):
        self.groups = defaultdict(list)
        for record in records:
            self.groups[record["category"], record["tunnel"], record["kind"]].append(record)

    def values(self, category, tunnel, kind, field):
        return [record[field] for record in self.groups[category, tunnel, kind]]

    def median(self, *key):
        return median(self.values(*key))

    def gbps(self, category, tunnel):
        """The median, and the range over all rounds."""
        values = [bps / 1e9 for bps in self.values(category, tunnel, "max", "bps")]
        text = f"{median(values):.2f}"
        return text if len(values) == 1 else f"{text} ({min(values):.2f}–{max(values):.2f})"

    def tunnels(self, category, kind, labels):
        return [(key, label) for key, label in labels.items() if (category, key, kind) in self.groups]


def shortfalls(results, category, labels, fixed_mbps):
    """Name the paths that did not deliver the fixed rate: less work also costs less CPU."""
    delivered = {
        label: results.median(category, key, "fixed", "bps") / 1e6
        for key, label in results.tunnels(category, "fixed", labels)
    }
    missed = [f"{label} {mbps:.0f} Mbps" for label, mbps in delivered.items() if mbps < 0.99 * fixed_mbps]
    if not missed:
        return f"In the median run, all paths delivered the {fixed_mbps} Mbps target."
    missed = ", ".join(missed)
    return f"In the median run, less than the {fixed_mbps} Mbps target, which understates their cost: {missed}."


def tcp_table(results, fixed_mbps):
    baseline = results.median("tcp", "none", "max", "bps")
    rows = []
    for key, label in results.tunnels("tcp", "max", TCP_LABELS):
        relative = results.median("tcp", key, "max", "bps") / baseline
        cpu = results.median("tcp", key, "fixed", "cpu_ghz")
        rows.append([label, results.gbps("tcp", key), f"{relative:.0%}", f"{cpu:.1f}"])
    header = ["Path", "Throughput, Gbps", "vs. WireGuard only", f"CPU, {fixed_mbps} Mbps target, GHz"]
    return f"{table(header, rows)}\n\n{shortfalls(results, 'tcp', TCP_LABELS, fixed_mbps)}"


def tcp_rtt_table(results):
    baseline = results.median("tcp-rtt", "none", "max", "bps")
    rows = []
    for key, label in results.tunnels("tcp-rtt", "max", TCP_LABELS):
        relative = results.median("tcp-rtt", key, "max", "bps") / baseline
        rows.append([label, results.gbps("tcp-rtt", key), f"{relative:.0%}"])
    return table(["Path", "Throughput, Gbps", "vs. WireGuard only"], rows)


def udp_table(results, payload, fixed_mbps):
    rows = []
    for key, label in results.tunnels("udp", "max", UDP_LABELS):
        packets = results.median("udp", key, "max", "bps") / 8 / payload
        cpu = results.median("udp", key, "fixed", "cpu_ghz")
        rows.append([label, results.gbps("udp", key), f"{packets / 1000:.0f}k", f"{cpu:.1f}"])
    header = ["Path", "Highest rate, Gbps", "Packets/s", f"CPU, {fixed_mbps} Mbps target, GHz"]
    return f"{table(header, rows)}\n\n{shortfalls(results, 'udp', UDP_LABELS, fixed_mbps)}"


def latency_table(results, fixed_mbps):
    rows = []
    for key, label in results.tunnels("latency", "idle", TCP_LABELS):
        cells = [
            f"{results.median('latency', key, kind, field):.0f}"
            for kind in ("idle", "loaded")
            for field in ("median_us", "p99_us")
        ]
        rows.append([label, *cells])
    header = ["Path", "Idle, µs", "99th percentile", f"{fixed_mbps} Mbps target, µs", "99th percentile"]
    # The load is the fixed-rate transfer of the first category.
    return f"{table(header, rows)}\n\n{shortfalls(results, 'tcp', TCP_LABELS, fixed_mbps)}"


def render(records, environment):
    results = Results(records)
    settings, host, versions = environment["settings"], environment["host"], environment["versions"]
    rounds = max(record["round"] for record in records)
    vcpus = len(host["pinned_cpus"])
    fixed_mbps, payload, rtt_ms = settings["fixed_mbps"], environment["udp_payload"], environment["rtt_ms"]
    stolen = max(max(record["raw"]["cpu"]["stolen"]) for record in records if "cpu" in record["raw"])
    tools = ", ".join(f"{name} {version}" for name, version in versions.items())
    warnings = "".join(f"- Warning: {warning}\n" for warning in environment["warnings"])
    buffers = ""
    if "default_socket_buffer" in environment:  # missing in older results
        buffers = (
            f"- Default socket buffer {environment['default_socket_buffer'] >> 20} MB for all tunnels,"
            f" TUN queue of {environment['tun_queue_len']} packets for Phantun\n"
        )
    runs = "a single run"
    if rounds > 1:
        runs = f"the median of {rounds} runs, throughput with the lowest and highest in parentheses"

    return f"""\
# Fake-TCP tunnel benchmark

Each number is {runs}. CPU is what sender and receiver
use together: 1 GHz is a billion clock cycles per second, or a quarter of a 4 GHz core. See BENCHMARK.md
for how this is measured.

## 1. TCP over WireGuard, clean link

One `iperf3` TCP stream inside a WireGuard tunnel, whose UDP packets go through each fake-TCP tunnel.
Higher throughput and lower CPU use are better.

{tcp_table(results, fixed_mbps)}

## 2. TCP over WireGuard, {rtt_ms} ms round trip

The same, over a link with {rtt_ms} ms of emulated round-trip time and no loss. Higher is better.

{tcp_rtt_table(results)}

## 3. UDP

`iperf3 -u -l {payload}` with {environment["udp_streams"]} streams straight through each fake-TCP tunnel, without WireGuard:
the highest total rate that arrives with less than 0.1% loss. Higher rates and lower CPU use are better.

{udp_table(results, payload, fixed_mbps)}

## 4. Latency

Round-trip time of a ping through WireGuard and each fake-TCP tunnel on the clean link, while the link is idle
and next to a TCP stream with a target of {fixed_mbps} Mbps. Lower is better.

{latency_table(results, fixed_mbps)}

## Setup

- Two hosts emulated by network namespaces in one KVM guest. Each host has {vcpus // 2} vCPUs, and every vCPU is
  pinned to its own physical core.
- {host["cpu"]}, Linux {environment["kernel"]}, {environment["date"]}
- {tools}
- WireGuard MTU {environment["wireguard_mtu"]} everywhere, the largest that fits udp2raw's encryption. TCP uses BBR.
- Wire: MTU 1500, no segmentation or checksum offload
{buffers}- Other work on the host took at most {stolen:.1%} of a vCPU's time during any transfer.
{warnings}"""


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    print(render(read_records(directory / "records.jsonl"), json.loads((directory / "environment.json").read_text())))
