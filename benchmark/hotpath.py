#!/usr/bin/env python3
"""Compare the packet cost of phantun-dkms in the worktree with a base revision, see BENCHMARK.md."""

import argparse
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from math import expm1, inf, log, sqrt
from pathlib import Path
from statistics import mean, stdev
from threading import Thread

BENCHMARK_DIR = Path(__file__).resolve().parent
ROOT = BENCHMARK_DIR.parent
sys.path.insert(0, str(ROOT / "tests"))

from helpers import NS_A, NS_ADDR_B, NS_B, WG_PEER_B
from lab import UDP_PAYLOAD, WIREGUARD_MTU, Lab, booted_vm
from tunnels import NO_TUNNEL, start_phantun_dkms
from vm import PhantunModule, build_dkms_tarball

WORK_DIR = BENCHMARK_DIR / "results" / "hotpath"
# IPv4 and TCP headers with timestamps
TCP_PAYLOAD = WIREGUARD_MTU - 52
KERNEL_CYCLES = "cycles:k"
SAMPLE_SEC = 4
MIN_PAIRS = 3
# Two-sided 95% quantiles of Student's t distribution, by degrees of freedom.
T95 = (inf, 12.71, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23, 2.20, 2.18, 2.16, 2.14, 2.13)
THROUGHPUT = "TCP over WireGuard, Gbps"
WIREGUARD_SEND = "WireGuard, send, cycles/packet"
WIREGUARD_RECEIVE = "WireGuard, receive, cycles/packet"
ONE_WAY_SEND = "One-way UDP, send, cycles/packet"
ONE_WAY_RECEIVE = "One-way UDP, receive, cycles/packet"
GSO_SEND = "One-way UDP GSO, send, cycles/packet"
GSO_RECEIVE = "One-way UDP GSO, receive, cycles/packet"
# These settle first, and WireGuard is what the module is for.
DECISIVE = (THROUGHPUT, WIREGUARD_SEND, WIREGUARD_RECEIVE)


class ModuleBuild(PhantunModule):
    """One build of the module. Several of them can take turns in the same VM."""

    def __init__(self, vm, name, project_info):
        super().__init__(vm, project_info)
        self.build_dir = f"/root/phantun-{name}"
        self.updates_dir = f"/lib/modules/{vm.kernel_ver}/updates"

    def build(self):
        self.vm.run(f"mkdir -p {self.build_dir} && tar xzf {self.tar_path} -C {self.build_dir}")
        self.vm.run(f"make -j -C {self.build_dir}")

    def install(self):
        self.vm.run(f"mkdir -p {self.updates_dir} && cp {self.build_dir}/phantun.ko {self.updates_dir}/ && depmod")
        # Lets modprobe load any of the builds without another slow depmod.
        self.vm.run(f"modinfo -F depends {self.build_dir}/phantun.ko | tr , '\\n' | xargs -r modprobe -a")

    def try_load(self, **kwargs):
        self.vm.run(f"cp {self.build_dir}/phantun.ko {self.updates_dir}/")
        return super().try_load(**kwargs)


def export_revision(revision):
    """Package another revision for DKMS, like the worktree."""
    tree = WORK_DIR / "base"
    tree.mkdir(parents=True)
    archive = subprocess.run(["git", "archive", revision], cwd=ROOT, capture_output=True, check=True)
    subprocess.run(["tar", "x", "-C", tree], input=archive.stdout, check=True)
    return build_dkms_tarball(tree)


def cycles_per_packet(result, payload, cpus):
    packets = result["end"]["sum_received"]["bits_per_second"] / 8 / payload * result["window_sec"]
    return sum(result["cpu"]["cycles"][cpu] for cpu in cpus) / packets


def measure(lab, start_tunnel):
    """Return one sample of all metrics.

    The transfers run at full speed. At a lower rate, the CPUs handle packets in
    batches of random sizes, and the cost per packet varies by several percent.
    """
    lab.build()
    start_tunnel(lab)
    # The module acknowledges every batch from a peer that never gets an answer,
    # so this is also the cost of sending and receiving those acknowledgements.
    one_way = lab.udp(NS_ADDR_B, SAMPLE_SEC, cycles_event=KERNEL_CYCLES)
    gso = lab.udp(NS_ADDR_B, SAMPLE_SEC, gso=True, cycles_event=KERNEL_CYCLES)
    lab.add_wireguard(NS_ADDR_B)
    wireguard = lab.tcp(WG_PEER_B, SAMPLE_SEC, cycles_event=KERNEL_CYCLES)
    lab.tear_down()
    return {
        THROUGHPUT: wireguard["end"]["sum_received"]["bits_per_second"] / 1e9,
        # Only the CPUs on which the module runs. The others encrypt and decrypt.
        WIREGUARD_SEND: cycles_per_packet(wireguard, TCP_PAYLOAD, [lab.cpus[NS_A][1]]),
        WIREGUARD_RECEIVE: cycles_per_packet(wireguard, TCP_PAYLOAD, [lab.cpus[NS_B][0]]),
        ONE_WAY_SEND: cycles_per_packet(one_way, UDP_PAYLOAD, lab.cpus[NS_A]),
        ONE_WAY_RECEIVE: cycles_per_packet(one_way, UDP_PAYLOAD, lab.cpus[NS_B]),
        GSO_SEND: cycles_per_packet(gso, UDP_PAYLOAD, lab.cpus[NS_A]),
        GSO_RECEIVE: cycles_per_packet(gso, UDP_PAYLOAD, lab.cpus[NS_B]),
    }


def change(pairs, metric):
    """Return the mean relative change from base to worktree, and both ends of its 95% confidence interval.

    Ratios are averaged as logarithms, so that a change and its reversal cancel out.
    The interval is therefore not symmetric.
    """
    ratios = [log(worktree[metric] / base[metric]) for base, worktree in pairs]
    center = mean(ratios)
    margin = inf
    if len(ratios) > 1:
        margin = T95[min(len(ratios), len(T95)) - 1] * stdev(ratios) / sqrt(len(ratios))
    return expm1(center), expm1(center - margin), expm1(center + margin)


def describe_change(delta, low, high):
    if high == inf:
        return f"{delta:+.1%}, first pair"
    return f"{delta:+.1%} [{low:+.1%}, {high:+.1%}]{', within noise' if low <= 0 <= high else ''}"


def uncertainty(delta, low, high):
    return max(delta - low, high - delta)


def render(pairs, without_module):
    rows = [("", "no module", "base", "worktree", "change, 95% confidence")]
    for metric, reference in without_module.items():
        digits = 2 if metric == THROUGHPUT else 0
        values = [reference, *(mean(sample[metric] for sample in samples) for samples in zip(*pairs))]
        rows.append((metric, *(f"{value:.{digits}f}" for value in values), describe_change(*change(pairs, metric))))
    widths = [max(len(row[column]) for row in rows) for column in range(4)]
    lines = [
        [row[0].ljust(widths[0]), *(row[column].rjust(widths[column]) for column in (1, 2, 3)), row[4]] for row in rows
    ]
    return "\n".join("  ".join(line) for line in lines)


def compare(lab, base, worktree, precision, max_pairs):
    print("Measuring without the module", flush=True)
    without_module = measure(lab, NO_TUNNEL.start)
    pairs = []
    while len(pairs) < max_pairs:
        # Every other pair in reverse, so that a drift of the host cancels out.
        order = (base, worktree) if len(pairs) % 2 == 0 else (worktree, base)
        samples = {}
        for lab.module in order:
            samples[lab.module] = measure(lab, start_phantun_dkms)
        pairs.append((samples[base], samples[worktree]))
        print(f"\nAfter {len(pairs)} of at most {max_pairs} pairs:\n{render(pairs, without_module)}", flush=True)
        if len(pairs) >= MIN_PAIRS and all(uncertainty(*change(pairs, metric)) <= precision for metric in DECISIVE):
            break


def profile(lab):
    """Print where the CPUs that run the module spend their time with WireGuard traffic."""
    lab.build()
    start_phantun_dkms(lab)
    lab.add_wireguard(NS_ADDR_B)
    seconds = 10
    for side, cpu in (("sends", lab.cpus[NS_A][1]), ("receives", lab.cpus[NS_B][0])):
        data = f"/root/{side}.data"
        # Starts with the measured part of the transfer, after iperf3's setup.
        record = f"sleep 2; perf record -q -e cycles:k -F 4999 -C {cpu} -o {data} -- sleep {seconds}"
        recorder = Thread(target=lab.vm.run, args=(record,))
        recorder.start()
        lab.tcp(WG_PEER_B, seconds + 2)
        recorder.join()
        report = f"perf report -i {data} --stdio --sort dso,symbol --percent-limit 0.7 2>/dev/null"
        lines = lab.vm.run(f"{report} | grep -v -e '^#' -e '^$' | sed 's/ *-  *- *$//'").stdout
        print(f"\nKernel cycles of the CPU that {side}:\n{lines}", flush=True)
    lab.tear_down()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="HEAD", metavar="REV", help="revision to compare with, HEAD by default")
    parser.add_argument(
        "--precision",
        type=float,
        default=2,
        metavar="PERCENT",
        help="stop when the changes with WireGuard are known this precisely, 2 by default",
    )
    parser.add_argument("--max-pairs", type=int, default=8, help="stop after this many measurements of both builds")
    parser.add_argument("--profile", action="store_true", help="show the worktree's hottest functions instead")
    return parser.parse_args()


def main():
    args = parse_args()
    shutil.rmtree(WORK_DIR, ignore_errors=True)
    sources = {"worktree": build_dkms_tarball()}
    if not args.profile:
        sources["base"] = export_revision(args.base)
    print("Booting the VM", flush=True)
    with booted_vm(WORK_DIR / "logs") as (vm, _, _):
        builds = {name: ModuleBuild(vm, name, project_info) for name, project_info in sources.items()}
        print(f"Building the module: {', '.join(builds)}", flush=True)
        with ThreadPoolExecutor() as pool:
            list(pool.map(ModuleBuild.build, builds.values()))
        for build in builds.values():
            build.install()
        lab = Lab(vm, builds["worktree"])
        if args.profile:
            profile(lab)
        else:
            compare(lab, builds["base"], builds["worktree"], args.precision / 100, args.max_pairs)


if __name__ == "__main__":
    main()
