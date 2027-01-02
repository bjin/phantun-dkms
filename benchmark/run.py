#!/usr/bin/env python3
"""Compare phantun-dkms with other UDP to fake-TCP tunnels, see BENCHMARK.md."""

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path
from statistics import median, quantiles

BENCHMARK_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCHMARK_DIR.parent / "tests"))

import pytest

import report
from helpers import NS_ADDR_B, WG_PEER_B, assert_module_stats
from lab import DEFAULT_SOCKET_BUFFER, UDP_PAYLOAD, VCPUS, WIREGUARD_MTU, Lab, booted_vm
from tunnels import NO_TUNNEL, TUN_QUEUE_LEN, TUNNELS, UDP_STREAMS, start_control_relay
from vm import PhantunModule, build_dkms_tarball

MAX_UDP_LOSS_PERCENT = 0.1
RTT_MS = 50
# Reference without WireGuard, only measured for the categories with TCP.
DIRECT = "direct"
# Results are only comparable if they agree in these.
CONDITIONS = {
    "vcpus": VCPUS,
    "wireguard_mtu": WIREGUARD_MTU,
    "udp_payload": UDP_PAYLOAD,
    "udp_streams": UDP_STREAMS,
    "rtt_ms": RTT_MS,
    "default_socket_buffer": DEFAULT_SOCKET_BUFFER,
    "tun_queue_len": TUN_QUEUE_LEN,
}


@dataclass(frozen=True)
class Settings:
    rounds: int = 5
    duration: int = 20
    fixed_mbps: int = 500
    pings: int = 2000
    # The search for the highest UDP rate stops when it is this close.
    udp_step_duration: int = 5
    udp_tolerance: float = 0.03


SMOKE = Settings(rounds=1, duration=4, pings=200, udp_step_duration=2, udp_tolerance=0.2)


def check_wire(protocols, tunnel):
    if protocols != {tunnel.wire_protocol}:
        raise RuntimeError(f"expected only {tunnel.wire_protocol} on the wire, got {protocols}")


def tcp_scenario(lab, tunnel, settings):
    """Yield (category, kind, result) for TCP through WireGuard, or without it if tunnel is None."""
    lab.build()
    target = NS_ADDR_B
    if tunnel:
        tunnel.start(lab)
        check_wire(lab.wire_protocols(lambda: lab.add_wireguard(tunnel.target)), tunnel)
        target = WG_PEER_B

    yield "latency", "idle", {"round_trips_us": lab.ping(target, settings.pings, interval_ms=2)}
    yield "tcp", "max", lab.tcp(target, settings.duration)
    fixed = lab.tcp(target, settings.duration, mbps=settings.fixed_mbps, ping=target)
    yield "latency", "loaded", {"round_trips_us": fixed.pop("round_trips_us")}
    yield "tcp", "fixed", fixed
    lab.shape(RTT_MS)
    yield "tcp-rtt", "max", lab.tcp(target, settings.duration, warmup=5)


def udp_scenario(lab, tunnel, settings):
    """Yield (category, kind, result) for `iperf3 -u` straight through the tunnel."""
    lab.build()
    tunnel.start(lab)
    start_control_relay(lab, tunnel)

    def transfer(bits_per_sec, duration):
        return lab.udp(tunnel.target, duration, UDP_STREAMS, bits_per_sec)

    def passes(result):
        return result["end"]["sum_received"]["lost_percent"] < MAX_UDP_LOSS_PERCENT

    protocols = lab.wire_protocols(lambda: transfer(10e6, 2))
    # iperf3's control connection is always TCP.
    check_wire(protocols if tunnel.wire_protocol == "tcp" else protocols - {"tcp"}, tunnel)

    yield "udp", "fixed", transfer(settings.fixed_mbps * 1e6, settings.duration)

    # Without a rate limit, the result is an upper bound: nobody can send faster.
    best = None
    result = transfer(0, settings.udp_step_duration)
    low, high = 0, result["end"]["sum_sent"]["bits_per_second"]
    if passes(result):
        best, low = result, high
    while high - low > settings.udp_tolerance * high:
        rate = (low + high) / 2
        # A second chance, so that one hiccup of the host does not halve the result.
        for _ in range(2):
            # Let the queues of the previous step drain.
            time.sleep(1)
            result = transfer(rate, settings.udp_step_duration)
            if passes(result):
                best, low = result, rate
                break
        else:
            high = rate
    yield "udp", "max", best


def summarize(category, result):
    if category == "latency":
        times = result["round_trips_us"]
        return {"median_us": median(times), "p99_us": quantiles(times, n=100)[98]}
    end = result["end"]
    cpu_ghz = sum(result["cpu"]["cycles"]) / result["window_sec"] / 1e9
    summary = {"bps": end["sum_received"]["bits_per_second"], "cpu_ghz": cpu_ghz}
    if category == "udp":
        summary["lost_percent"] = end["sum_received"]["lost_percent"]
    else:
        summary["retransmits"] = end["sum_sent"]["retransmits"]
    return summary


def check_valid(result, tunnel_key, vm):
    """Fail if the transfer measured something else than the tunnel."""
    fragments = {
        f"{ns} {name}": count
        for ns, counters in result.get("counters", {}).items()
        for name, count in counters.items()
        if name in ("Ip.FragCreates", "Ip.ReasmReqds") and count
    }
    if fragments:
        raise RuntimeError(f"packets were fragmented: {fragments}")
    if tunnel_key == "phantun-dkms":
        assert_module_stats(vm, oversized_payloads_dropped=0)


def run_scenario(lab, name, settings):
    """Return the records of one scenario. Retry it, because the full run takes hours."""
    stack, key = name.split(":")
    tunnel = {tunnel.key: tunnel for tunnel in TUNNELS}.get(key)
    scenario = tcp_scenario if stack == "tcp" else udp_scenario
    for last_attempt in (False, False, True):
        records = []
        try:
            for category, kind, result in scenario(lab, tunnel, settings):
                check_valid(result, key, lab.vm)
                record = {"category": category, "tunnel": key, "kind": kind}
                records.append(record | summarize(category, result) | {"raw": result})
        except (Exception, pytest.fail.Exception) as exc:
            print(f"  {name} failed: {exc}\n{lab.daemon_logs()}", flush=True)
            if last_attempt:
                raise
            records = None
        finally:
            problems = lab.tear_down()
        if problems:
            raise RuntimeError("the kernel reported problems:\n" + "\n".join(problems))
        if records:
            return records
    raise AssertionError("unreachable")


def scenarios(only):
    keys = [tunnel.key for tunnel in TUNNELS if not only or tunnel.key in only or tunnel is NO_TUNNEL]
    return [f"tcp:{DIRECT}", *(f"tcp:{key}" for key in keys), *(f"udp:{key}" for key in keys)]


def module_revision():
    """Return the commit of the benchmarked module, marked if its sources have uncommitted changes."""

    def git(*args):
        return subprocess.run(["git", *args], cwd=BENCHMARK_DIR.parent, capture_output=True, check=True, text=True)

    changes = git("status", "--porcelain", "--", "src", "Kbuild", "Makefile", "configure.ac", "dkms.conf").stdout
    return git("describe", "--always").stdout.strip() + ("-dirty" if changes else "")


def describe(kernel, facts, warnings, settings):
    return {
        "date": f"{datetime.now():%Y-%m-%d}",
        "kernel": kernel,
        "host": facts,
        "warnings": warnings,
        "versions": {"phantun-dkms": module_revision(), **json.loads(os.environ["BENCHMARK_VERSIONS"])},
        "settings": asdict(settings),
        **CONDITIONS,
    }


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true", help="one short round, to check that everything works")
    parser.add_argument("--rounds", type=int, help="how often to repeat each measurement")
    keys = [tunnel.key for tunnel in TUNNELS if tunnel is not NO_TUNNEL]
    parser.add_argument("--only", nargs="+", choices=keys, help="tunnels to compare, all by default")
    parser.add_argument("--resume", type=Path, metavar="DIR", help="continue the interrupted run with these results")
    return parser.parse_args()


def main():
    args = parse_args()
    settings = SMOKE if args.smoke else Settings()
    if args.rounds:
        settings = replace(settings, rounds=args.rounds)
    results_dir = args.resume or BENCHMARK_DIR / "results" / f"{datetime.now():%Y%m%d_%H%M%S}"
    environment_path = results_dir / "environment.json"
    records_path = results_dir / "records.jsonl"
    records = []
    if args.resume:
        environment = json.loads(environment_path.read_text())
        changed = [name for name, value in CONDITIONS.items() if environment.get(name) != value]
        if changed:
            sys.exit(f"Cannot resume {args.resume}, it was measured with a different {', '.join(changed)}")
        settings = Settings(**environment["settings"])
        records = report.read_records(records_path)
    done = {(record["round"], record["scenario"]) for record in records}

    names = scenarios(args.only)
    plan = [
        # Rotated, so that slow drifts of the host do not always hit the same tunnel.
        (round_, name)
        for round_ in range(1, settings.rounds + 1)
        for name in names[round_ - 1 :] + names[: round_ - 1]
        if (round_, name) not in done
    ]
    project_info = build_dkms_tarball()
    print(f"Results: {results_dir}", flush=True)
    with booted_vm(results_dir / "logs") as (vm, facts, warnings):
        if not args.resume:
            environment = describe(vm.kernel_ver, facts, warnings, settings)
            environment_path.write_text(json.dumps(environment, indent=2) + "\n")
        module = PhantunModule(vm, project_info)
        module.install()
        lab = Lab(vm, module)
        started = time.monotonic()
        for index, (round_, name) in enumerate(plan):
            new = [{"round": round_, "scenario": name, **record} for record in run_scenario(lab, name, settings)]
            # Written only when complete, so that --resume repeats an interrupted scenario.
            with records_path.open("a") as file:
                file.writelines(json.dumps(record) + "\n" for record in new)
            records += new
            values = ", ".join(f"{r['category']} {r['bps'] / 1e9:.2f} Gbps" for r in new if r["kind"] == "max")
            left = (time.monotonic() - started) / (index + 1) * (len(plan) - index - 1) / 60
            print(f"[{index + 1}/{len(plan)}] round {round_} {name}: {values} ({left:.0f} min left)", flush=True)

    text = report.render(records, json.loads(environment_path.read_text()))
    (results_dir / "report.md").write_text(text)
    print(f"\n{text}")


if __name__ == "__main__":
    main()
