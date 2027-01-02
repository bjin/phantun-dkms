"""Pick host CPUs for the VM, and check that nothing on the host distorts the results."""

import os
import sys
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from statistics import mean

CPU_ROOT = Path("/sys/devices/system/cpu")
# The harness boots a 4G guest. Swapping it out would ruin any measurement.
MIN_AVAILABLE_GB = 4.5
MAX_BACKGROUND_LOAD = 0.05


def parse_cpu_list(text):
    cpus = []
    for part in text.strip().split(","):
        first, _, last = part.partition("-")
        cpus += range(int(first), int(last or first) + 1)
    return tuple(cpus)


@dataclass(frozen=True)
class Core:
    threads: tuple  # CPU numbers of its hardware threads
    cache: str  # CPUs that share its last-level cache
    node: int
    max_khz: int


def physical_cores():
    cores = {}
    for cpu in parse_cpu_list((CPU_ROOT / "online").read_text()):
        root = CPU_ROOT / f"cpu{cpu}"
        threads = parse_cpu_list((root / "topology/thread_siblings_list").read_text())
        if threads in cores:
            continue
        caches = sorted((root / "cache").glob("index[0-9]"))
        cores[threads] = Core(
            threads=threads,
            cache=(caches[-1] / "shared_cpu_list").read_text().strip(),
            node=int(next(root.glob("node[0-9]*")).name.removeprefix("node")),
            max_khz=int((root / "cpufreq/cpuinfo_max_freq").read_text()),
        )
    return list(cores.values())


def pick_cpus(count):
    """Return one hardware thread each of count equally fast cores that share a cache.

    Sharing the last-level cache implies a single NUMA node. Cores that are left
    over serve the host and QEMU's own threads. Without any, these took at most
    0.5% of a vCPU's time; run.py reports how much it was.
    """
    cores = physical_cores()
    fastest = max(core.max_khz for core in cores)
    groups = defaultdict(list)
    for core in cores:
        # Leaves out the efficiency cores of hybrid CPUs.
        if core.max_khz >= 0.9 * fastest:
            groups[core.cache].append(core)
    group = max(groups.values(), key=len)
    if len(group) < count:
        sys.exit(f"The benchmark needs {count} equally fast cores that share a cache, this host has {len(group)}")
    # CPU 0 handles more of the host's own interrupts than others, so it goes last.
    group.sort(key=lambda core: (0 in core.threads, core.threads))
    return group[:count]


def busy_fraction(cpus, seconds):
    def idle_ticks():
        lines = (line.split() for line in open("/proc/stat"))
        return {fields[0]: int(fields[4]) + int(fields[5]) for fields in lines if fields[0].startswith("cpu")}

    before, start = idle_ticks(), time.monotonic()
    time.sleep(seconds)
    after, wall = idle_ticks(), time.monotonic() - start
    ticks = wall * os.sysconf("SC_CLK_TCK")
    return mean(max(0.0, 1 - (after[f"cpu{cpu}"] - before[f"cpu{cpu}"]) / ticks) for cpu in cpus)


def check_host(cores):
    """Return (facts, warnings) about the host. Exit if a benchmark would be pointless."""
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        sys.exit("/dev/kvm is not accessible; without KVM the results would be meaningless")

    warnings = []
    cpus = [thread for core in cores for thread in core.threads]
    load = busy_fraction(cpus, seconds=3)
    if load > MAX_BACKGROUND_LOAD:
        warnings.append(f"the benchmark's cores are already {load:.0%} busy")

    meminfo = dict(line.split(":") for line in open("/proc/meminfo"))
    available_gb = int(meminfo["MemAvailable"].split()[0]) / (1 << 20)
    if available_gb < MIN_AVAILABLE_GB:
        warnings.append(f"only {available_gb:.1f}G of memory is available, the guest may be swapped out")

    policy = CPU_ROOT / f"cpu{cores[0].threads[0]}" / "cpufreq"
    governor = (policy / "scaling_governor").read_text().strip()
    preference = policy / "energy_performance_preference"
    if preference.exists():
        governor += f"/{preference.read_text().strip()}"
    if "performance" not in governor.split("/"):
        warnings.append(f"the CPU frequency policy is {governor}, not performance")

    for supply in Path("/sys/class/power_supply").glob("*"):
        if (supply / "type").read_text().strip() == "Mains" and (supply / "online").read_text().strip() == "0":
            warnings.append("the host runs on battery")

    cpuinfo = (line.split(":", 1) for line in open("/proc/cpuinfo") if ":" in line)
    facts = {
        "cpu": next(value.strip() for name, value in cpuinfo if name.strip() == "model name"),
        "physical_cores": len(physical_cores()),
        "numa_nodes": sorted({core.node for core in cores}),
        "pinned_cpus": [core.threads[0] for core in cores],
        "background_load": round(load, 3),
        "frequency_policy": governor,
    }
    return facts, warnings
