# Benchmarking

`benchmark/` compares phantun-dkms with other tunnels that disguise UDP as TCP, and measures how changes of the module affect its packet cost. It needs one NixOS host and no second machine: everything runs in a KVM guest, like the tests in [TESTING.md](TESTING.md), whose harness it reuses.

| Command | Purpose | Duration |
|---|---|---|
| `benchmark/run.py` | Compare phantun-dkms, [Mimic](https://github.com/hack3ric/mimic), [Phantun](https://github.com/dndx/phantun) and [udp2raw](https://github.com/wangyu-/udp2raw) | 1.5 hours |
| `benchmark/run.py --smoke` | Check that all of it works; the numbers mean little | 9 minutes |
| `benchmark/hotpath.py` | Compare the module in the worktree with a base revision | first numbers after 1.5 minutes, done in 2 to 4 |
| `benchmark/hotpath.py --profile` | Show the hottest kernel functions of the worktree's module | 1.5 minutes |

## Running

`benchmark/flake.nix` provides all tools, including the compared tunnels, at pinned versions. It is independent of the main flake, so that their updates do not touch the build and test environment.

```bash
nix develop ./benchmark -c python3 benchmark/run.py --smoke
nix develop ./benchmark -c python3 benchmark/run.py
nix develop ./benchmark -c python3 benchmark/hotpath.py
```

The host needs KVM, 8 equally fast cores that share a cache, and 4.5G of free memory. The start of each run warns about anything that would distort results, such as other load or a power-saving CPU policy. Leave the host alone during a run.

`run.py` prints a report and writes it to `benchmark/results/<time>/report.md`, next to the raw measurements in `records.jsonl`. Git ignores that directory. `--resume DIR` continues an interrupted run, `--only mimic` leaves out the other tunnels, and `benchmark/report.py DIR` renders the report again.

## What is measured

Each tunnel runs with the options from its documentation, and with [larger buffers](#larger-buffers) than Linux's default. udp2raw runs twice: with its default encryption, and without any, like the other tunnels.

1. **TCP over WireGuard, clean link.** One `iperf3` TCP stream inside a WireGuard tunnel, whose UDP goes through the fake-TCP tunnel. This is what these tunnels are mostly used for. The table also shows the CPU cost of the same stream when it is limited to 500 Mbps. The report names tunnels that deliver less than that target, because their cost is understated.
2. **TCP over WireGuard, 50 ms round trip.** The same over a long-distance link. Bursts, reordering and queue overflows hurt more there, because TCP takes many round trips to recover.
3. **UDP.** `iperf3 -u` straight through the tunnel, without WireGuard's encryption, which would otherwise hide differences between the fast tunnels. The result is the highest rate that arrives with less than 0.1% loss, found by bisection. A single number for "UDP throughput" without a loss limit only shows how fast the sender can drop packets.
4. **Latency.** Round-trip time of a ping through WireGuard and the tunnel, on an idle link and next to a stream with a target of 500 Mbps.

Two references show what the tunnels start from: WireGuard without a tunnel, and the link without either.

Random packet loss is not a category. It only makes TCP's congestion control the limit, which is the same for every tunnel. The behavior of phantun-dkms under loss is covered by the tests.

## How it works

```
      host A                     wire                     host B
 iperf3, WireGuard,                                  iperf3, WireGuard,
 tunnel (vCPU 0 2 4 6)                               tunnel (vCPU 1 3 5 7)
        |                                                   |
   veth-pht-a ------ wire-a [bridge, netem] wire-b ------ veth-pht-b
```

`run.py` boots one VM with the host's kernel, builds the module in it with DKMS, and goes through all scenarios five times. Each scenario gets new network namespaces, loads the tunnel, checks with packet counters on the wire that the traffic really is TCP (or UDP without a tunnel), and then measures. The order rotates, so that slow changes of the host do not always hit the same tunnel. Tables show the median of the five runs, and the range for throughput.

| File | Content |
|---|---|
| `benchmark/run.py` | Scenarios of the comparison, their order, and saving of results |
| `benchmark/hotpath.py` | Comparison of two builds of the module, and profiles |
| `benchmark/lab.py` | The emulated network, WireGuard, and transfers |
| `benchmark/tunnels.py` | Setup of each tunnel. A new one needs an entry here and a label in `report.py` |
| `benchmark/host.py` | Choice of the host's CPUs, and checks of the host |
| `benchmark/report.py` | Tables |
| `benchmark/guest/measure.py` | Runs in the guest: one `iperf3` transfer with its CPU cycles and pings |

## What makes the results realistic

Emulating two machines and a network in one VM invites results that no real network would show. These are the measures against that. Where a number is given, it was measured while developing the benchmark.

**The emulated hardware is not the bottleneck.** Every vCPU is pinned to its own physical core, all on one NUMA node and with a common last-level cache. If the machine has only 8 cores, none stays free for its other work. The report shows how much time that took from the benchmark, at most 0.5% of a vCPU in tests. There is no network card or DMA involved. The emulated link carries about 19 Gbps, twice as much as WireGuard alone, and 9 Gbps at 50 ms. Socket buffers, the kernel's limit for TCP memory and netem's queue are large enough for that; with the defaults, transfers stall or stop at 480 Mbps.

**The two hosts do not share CPUs.** Applications and tunnel daemons are confined to their host's vCPUs. Packets that arrive on a host are processed on a fixed vCPU of that host, like those of a network card with one queue. By default, veth would let the sender do the receiver's work. `iperf3` stays off that vCPU: it is only the load generator, and random losses when it had to compete for the CPU changed UDP results by 40% between runs.

**WireGuard's workers stay on their host.** WireGuard transmits the packets of peer N on CPU N modulo the number of CPUs. Without precautions, every third setup would transmit on the CPU that receives on the other host, and reach only a third of the throughput. This would have looked like a slow tunnel.

**Packets look the same as on a real wire.** Segmentation and checksum offloads are off, so that each datagram is a packet of its own and its checksum is really computed and verified. Otherwise, veth would skip checksums, which favors phantun-dkms: it leaves them to the hardware, while Mimic always computes them. Receivers merge packets (GRO) like real network cards do.

**All tunnels carry the same packets.** The WireGuard MTU is 1342 for everyone. That is the most that fits udp2raw's encryption; the others would allow up to 1428. Fragmented or oversized packets fail the run.

**CPU cost is counted in clock cycles.** The CPU time that the kernel reports is wrong here by up to half, because an idle CPU that polls for work does not count all of it. Time also depends on the clock frequency, which rises with the load and thereby flatters expensive tunnels. Hardware cycle counters have neither problem. Only one is active at a time, since several slow the guest by up to a quarter.

**Idle CPUs behave as on bare metal.** The guest can halt its cores without a VM exit, so that waking a CPU costs about as much as on a real machine.

## Larger buffers

With Linux's default settings, the benchmark would measure the size of two buffers instead of Phantun's speed. WireGuard sends packets in bursts, and a program that reads them one by one needs room for what it has not read yet. These settings make room:

| Setting | Linux default | Benchmark | Applies to |
|---|---:|---:|---|
| Receive buffer of sockets, `net.core.rmem_default` | 208 KB | 4 MB | all tunnels, but only Phantun depends on it |
| Queue of the TUN device, `txqueuelen` | 500 packets | 10,000 packets | Phantun, the only one with a TUN device |

udp2raw chooses its own buffer of 1 MB; its maximum of 10 MB made it no faster. It also runs with `--dev`, which its documentation recommends for performance.

Medians of 2 runs with the defaults and 3 with larger buffers, in Gbps:

| Phantun | Linux defaults | Larger buffers |
|---|---:|---:|
| WireGuard | 0.70 | 1.46 |
| WireGuard at 50 ms | 1.48 | 1.58 |
| One-way UDP | 1.82 | 3.80 |

The clean link suffers most from the small receive buffer. Packets that do not fit are lost, and Phantun's threads change the order of others. Linux's TCP can then lose track of a missing packet, and waits about 200 ms for a timeout before it sends it again. With the defaults, that happened two to three times per second. The kernel tunnels do not depend on this buffer: phantun-dkms and Mimic reached the same speed with both sizes.

To use the same settings on a real host, set the first before starting Phantun, and the second after that:

```bash
sysctl -w net.core.rmem_default=4194304
ip link set tun0 txqueuelen 10000    # Phantun's TUN device
```

## Limits

- Compare the tunnels with each other, not with results from other machines. Both hosts, the wire and WireGuard's encryption for both sides share eight cores.
- Each host has 4 CPUs, and their number matters. With 3, phantun-dkms, Phantun and udp2raw were 4 to 8% slower with WireGuard on the clean link, and Phantun's one-way UDP reached 2.7 instead of 3.7 Gbps. Mimic was as fast as with 4. WireGuard without a tunnel was even 9% faster, for an unknown reason. The receiving CPU, which takes packets from the wire, used about 4.4 GHz in both cases.
- All tunnels are measured with one flow, or two for UDP. The number of cores used per flow differs between tunnels, but scaling to many flows is not covered.
- Results are only valid without overload. The queue that stands in for the network card's receive ring is also used for UDP that phantun-dkms has decoded. If more arrives than the receiver can handle, it therefore drops packets that it has already processed. A real card would drop them earlier.
- Without a tunnel, with phantun-dkms and with Mimic, the sender limits the UDP rate: `iperf3` cannot send fast enough to cause losses.
- `iperf3 -u` sends in one direction only. In that case phantun-dkms acknowledges every packet or batch that GRO merged, which costs it more than WireGuard traffic does, where the other direction carries the acknowledgements.

## Working on the hot path

`hotpath.py` builds the module from the worktree, including uncommitted changes, and from a base revision, and measures both in the same VM. The base is `HEAD` unless `--base` names another revision.

```
After 3 of at most 8 pairs:
                                     no module   base  worktree  change, 95% confidence
TCP over WireGuard, Gbps                 10.20   4.40      4.18  -5.1% [-6.3%, -3.8%]
WireGuard, send, cycles/packet            4427   9964     10155  +1.9% [-0.5%, +4.4%], within noise
WireGuard, receive, cycles/packet         4478  10597     11203  +5.8% [+4.7%, +6.8%]
One-way UDP, send, cycles/packet         10176  18553     17714  -4.5% [-5.8%, -3.1%]
One-way UDP, receive, cycles/packet      16786  19220     18561  -3.4% [-5.3%, -1.6%]
```

This example is a test of the benchmark itself: the worktree wastes 100 ns on every received packet, about 500 cycles.

- **Cycles per packet** are the kernel's, on the CPUs that run the module. The difference to "no module" is what the module costs, including the kernel functions it calls. In the example, the base spends about 5500 cycles on sending a packet and 6100 on receiving one.
- **WireGuard** rows are the ones to optimize for. Their send cost is measured on the vCPU of WireGuard's transmit worker, their receive cost on the one that takes packets from the wire.
- **One-way UDP** rows include the module's acknowledgements of every packet or GRO batch. They react to how packets happen to be batched: in the example they improve, because the slower receiver handles more packets at once. Do not judge a change by them alone.
- **One-way UDP GSO** rows are for applications that pass many datagrams to the kernel at once, like `wireguard-go`. A packet is still a single datagram on the wire.
- **Throughput** is limited by the busier of the two CPUs, which has been either of them. A change of one side also shows in the cycles of the other, because it handles batches of a different size.

Measurements of both builds alternate, and the table is updated after each pair, so an obvious result does not have to be waited for: stop with Ctrl-C at any time. By default, the run ends when the changes with WireGuard are known to ±2%, after 3 to 5 pairs. For smaller improvements, use `--precision 1`, which may also need a higher `--max-pairs`. A change "within noise" is not proven to be zero, and with seven rows, one that is barely outside its margin can still be chance.

`--profile` lists the hottest functions on the same two CPUs. `[phantun]` marks the module's own code, but much of its cost is in kernel functions such as checksums, allocations and route lookups.

A typical iteration: find a candidate with `--profile`, change the code, compare with `hotpath.py`, then run the tests that cover the changed path. Measure the final result with `run.py --only mimic`, which leaves out the slow user-space tunnels.
