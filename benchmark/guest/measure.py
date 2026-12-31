"""Run one iperf3 transfer between two namespaces and account for the guest's CPU time.

Takes one JSON object as its argument and prints one. It runs in the guest, so
that the CPU counters line up with the transfer and no SSH traffic falls between them.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "guest"))

from agent import Namespace, poll_until

# Keeps the CPU counters inside the measured part of the transfer.
MARGIN_SEC = 0.5
PING_INTERVAL_MS = 10
TCP_LISTEN = "0A"
TICKS_PER_SEC = os.sysconf("SC_CLK_TCK")


def stolen_seconds():
    lines = (line.split() for line in Path("/proc/stat").read_text().splitlines())
    return [int(fields[8]) / TICKS_PER_SEC for fields in lines if re.fullmatch(r"cpu\d+", fields[0])]


class CycleCounter:
    """Clock cycles that each CPU spends during a period, without those while it is halted.

    Unlike CPU time, they do not depend on the clock frequency, which rises with
    the load. CPU time from /proc/stat would also be wrong: a CPU that polls while
    it is idle handles the packets other CPUs send to it before the kernel stops
    counting idle time, which hides up to half of the work.
    """

    def __init__(self, event, seconds):
        self.seconds = seconds
        self.stolen = stolen_seconds()
        # One event only: counting several slows the guest by up to a quarter.
        command = ["perf", "stat", "-x,", "-a", "-A", "-e", event, "--", "sleep", str(seconds)]
        self.perf = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)

    def result(self):
        _, output = self.perf.communicate(timeout=self.seconds + 10)
        lines = (line.split(",") for line in output.splitlines())
        stolen = [(after - before) / self.seconds for before, after in zip(self.stolen, stolen_seconds())]
        return {"cycles": [int(fields[1]) for fields in lines if fields[0].startswith("CPU")], "stolen": stolen}


def ip_counters(ns):
    """Return the namespace's IP and UDP counters, e.g. {"Ip.FragCreates": 0}."""
    counters = {}
    with Namespace(ns):
        lines = Path("/proc/net/snmp").read_text().splitlines()
    for names, values in zip(lines[::2], lines[1::2]):
        prefix, *names = names.split()
        if prefix in ("Ip:", "Udp:"):
            counters |= {f"{prefix[:-1]}.{name}": int(value) for name, value in zip(names, values.split()[1:])}
    return counters


def ping_command(target, count, interval_ms):
    return ["ping", "-n", "-c", str(count), "-i", str(interval_ms / 1000), "-W", "1", target]


def round_trips_us(output):
    return [round(float(ms) * 1000) for ms in re.findall(r"time=([\d.]+) ms", output)]


def listening(ns, port):
    with Namespace(ns):
        sockets = [line.split() for path in ("tcp", "tcp6") for line in open(f"/proc/net/{path}")]
    return any(fields[1].endswith(f":{port:04X}") and fields[3] == TCP_LISTEN for fields in sockets)


def in_namespace(side, command):
    return ["ip", "netns", "exec", side["ns"], "taskset", "-c", side["cpus"], *command]


def main():
    config = json.loads(sys.argv[1])
    client, server = config["client"], config["server"]
    port = server["port"]
    window = config["duration"] - 2 * MARGIN_SEC
    before = {side["ns"]: ip_counters(side["ns"]) for side in (client, server)}
    result = {"window_sec": window}

    server_proc = subprocess.Popen(
        in_namespace(server, ["iperf3", "-s", "-1", "-p", str(port)]),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        if not poll_until(lambda: (None, listening(server["ns"], port)), timeout=5)[1]:
            sys.exit("the iperf3 server did not start listening")
        client_proc = subprocess.Popen(
            in_namespace(client, ["iperf3", "-J", *client["args"]]),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(config["warmup"] + MARGIN_SEC)
        counter = CycleCounter(config["cycles_event"], window)
        if config["ping"]:
            # Too few packets to matter for the CPU time.
            command = ping_command(config["ping"], round(window * 1000 / PING_INTERVAL_MS), PING_INTERVAL_MS)
            ping = subprocess.run(in_namespace(client, command), stdout=subprocess.PIPE, text=True)
            result["round_trips_us"] = round_trips_us(ping.stdout)
        result["cpu"] = counter.result()
        output, errors = client_proc.communicate(timeout=30)
    finally:
        server_proc.kill()
        server_proc.wait()

    after = {side["ns"]: ip_counters(side["ns"]) for side in (client, server)}
    report = json.loads(output or "{}")
    if "error" in report or not output:
        sys.exit(f"iperf3 failed: {report.get('error', errors.decode())}")
    result |= {
        "end": report["end"],
        "interval_bps": [interval["sum"]["bits_per_second"] for interval in report["intervals"]],
        "counters": {
            ns: {name: value - before[ns][name] for name, value in counters.items()} for ns, counters in after.items()
        },
    }
    print(json.dumps(result))


if __name__ == "__main__":
    main()
