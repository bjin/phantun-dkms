# End-to-end testing with virtme-ng

The integration tests use `pytest` and `virtme-ng` (vng). `virtme-ng` boots a QEMU virtual machine utilizing either the host kernel or a cached Ubuntu mainline kernel, while using a Copy-on-Write (COW) overlay of the host filesystem.

## Prerequisites

- `virtme-ng` and `dkms` installed on the host.
- Python 3.12 or newer (`os.setns()`).
- `nft`, `ip`, `tc` and `ping`. The guest uses the host's root filesystem, so these come from the host. The run aborts without the first three.
- `wg` (optional). Without it, the WireGuard tests are skipped.
- `dpkg-deb` (for `prepare-kernels.py` to extract kernels).

> **Important:** `virtme-ng` uses a **COW (Copy-on-Write)** filesystem. This means the guest VM sees a "snapshot" of the host filesystem at the moment it is created. Any subsequent modifications to host files (e.g. editing source code) will **not** be visible to the guest until the VM is restarted. 
>
> The test framework handles this by building the DKMS source tarball (`make dkms`) **before** spawning the VM, so the guest builds the current worktree.

### Arch Linux guest SSH startup

Arch's OpenSSH uses `/usr/share/empty.sshd` as its pre-authentication chroot. If that directory inherits non-root ownership or group/other write permissions, OpenSSH rejects it and VM startup times out. Debian/Ubuntu use `/run/sshd`, which virtme-ng already creates as guest root, so they need no such workaround.

The harness runs `tests/guest/bootstrap.py` through `vng --exec`, independently of SSH. For the existing Arch directory, it sets non-root ownership to `0:0` and removes group/other write bits as needed. Valid or absent directories are left alone. Changes stay in the guest's COW overlay and do not modify the host.

This guest-SSH setup gap was reproduced on 2026-10-04 with upstream virtme-ng [`main` at `da73944`](https://github.com/arighi/virtme-ng/blob/da73944e81bafd74de78fe37e08ff944b53e4d4e/virtme/guest/virtme-sshd-script). Upstream could handle Arch's chroot in that script before starting `sshd`.

### Running on NixOS

The flake's dev shell provides everything the suite needs, including `virtme-ng` and `dkms`, which nixpkgs does not package. Run all commands through it:

```bash
nix develop -c pytest                               # host kernel
nix develop -c python3 prepare-kernels.py v6.19.1
nix develop -c pytest --kernel v6.19.1              # prepared Ubuntu kernel
```

NixOS has no `/lib`, `/sbin/modprobe` or FHS ELF loader, so `tests/nixos.py` fills the gaps inside the guest. The host and the prepared kernels are not modified.

- **Guest tools.** The guest shares the host's Nix store. Guest commands get the dev shell's `PATH`, and `MODULE_DIR=/lib/modules` keeps `modprobe` away from a `phantun.ko` installed on the host.
- **Host kernel.** The harness links the running kernel's image, in-tree modules and build tree into a temporary directory that `virtme-ng` can boot. The build tree and compiler come from the kernel derivation's `dev` output, which is downloaded from the binary cache if missing, never compiled. If the harness cannot find that output, e.g. for a custom kernel, set `KDIR=/path/to/kernel/build`; the module is then built with the dev shell's gcc.
- **Prepared Ubuntu kernels.** The prebuilt kbuild tools in `linux-headers-*.deb` (`modpost`, `objtool`, ...) run through `nix-ld`, and the module is built with the dev shell's gcc. If a kernel was built with a newer gcc than `flake.lock` provides, use the host's nixpkgs: `nix develop --override-input nixpkgs nixpkgs -c pytest --kernel <ver>`.
- **virtme-ng.** `nix/virtme-ng-nixos.patch` adds a writable guest overlay for a root without `/lib`, and makes `vng --ssh` work on hosts that do not enable the OpenSSH service.

## Preparing Kernels

Before testing against a specific Ubuntu kernel version, you must prepare it on the host:

```bash
# Prepare one or more versions
python prepare-kernels.py v6.19.1 v6.19.2

# List all prepared kernels and verify their integrity
python prepare-kernels.py
```

This script:
1. Downloads `.deb` packages from the Ubuntu mainline repository to `kernels/<version>/`.
2. Extracts them using `dpkg-deb`.
3. Verifies the integrity of `vmlinuz` and kernel headers (automatically cleans up corrupted ones).
4. Repairs symlinks so DKMS can find headers correctly within the VM.

## Running the tests

### Test against host kernel (default)
```bash
pytest
```
The pytest configuration in `pyproject.toml` limits default collection to `tests/`, so bare `pytest` does not recurse into prepared kernel trees or build artifacts.

### Test against all prepared kernels
```bash
pytest --all-kernels
```

### Test against a specific cached kernel
```bash
pytest --kernel v6.19.1
```

### Test against multiple kernels (Matrix)
```bash
pytest --kernel host --kernel v6.19.1
```

### Several sessions at once
Every session boots its own VM on its own SSH port and writes its own logs, so independent `pytest` commands can run side by side, e.g. one per kernel or per group of test files. Each VM needs up to 4G of RAM.

With `pytest-xdist` installed, one command spreads the suite over several VMs:
```bash
pytest -n 4 --dist worksteal
```

### Debugging
To see real-time output (including module load logs and VM setup):
```bash
pytest -s
```
Logs are automatically saved to `$TMPDIR/phantun-test-logs/YYYYMMDD_HHMMSS_<pid>/<kernel>/` (`/tmp` by default; `nix develop` sets its own `TMPDIR`).

## Framework Structure

- `tests/vm.py`: the VM and the module inside it, as plain classes. The benchmark in [BENCHMARK.md](BENCHMARK.md) uses them as well.
- `tests/conftest.py`: Core framework. Provides:
  - `vm`: manages the virtme-ng / QEMU lifecycle (4G guest RAM, no `microvm`: its interrupt handling can hang the SSH connection). `vm.run()` raises `subprocess.TimeoutExpired` after 300s unless given another `timeout=`
  - `phantun_module`: installs via DKMS once per session and reloads module parameters through `/etc/modprobe.d/phantun.conf`. Unloading must succeed; otherwise the next test would run with the old parameters
  - `guest_state` (automatic): after each test, kills leftover guest processes, deletes all network namespaces and unloads the module. It then fails the test if the kernel logged a problem since the test started: `WARNING:`, `BUG`, a leaked device reference, or any message from outside the module that names a `[phantun]` symbol
  - `raw_link`: loads the module and returns a UDP application socket next to it and a scripted fake-TCP peer facing it, see [Scripted peer](#scripted-peer)
  - `dmesg`: waits for new kernel log lines. Reads are synchronous, so it can also show that a message was not logged
  - A failed test's report includes the nonzero module counters and the kernel log since the test started
  - `ipv6_runtime`: skips the test unless this module build loads with `ip_families=ipv6`; request it with `@pytest.mark.usefixtures("ipv6_runtime")`
- `tests/helpers.py`: Shared helper API for namespaces, guest scenario execution, nft probes, module loading, and module stat reads.
- `tests/guest_agent.py`, `tests/guest/agent.py`: host and guest side of one long-lived helper process per VM. It reads module and nft counters and the kernel log, and it polls for conditions on the guest's clock instead of through SSH round trips.
- `tests/endpoints.py`: `UdpSocket` and `RawPeer`, the endpoints behind `raw_link`.
- `tests/guest/wire.py`: IPv4/IPv6/TCP packet codec, used by the host tests and the guest scripts.
- `tests/nixos.py`: NixOS host support, see [Running on NixOS](#running-on-nixos).
- `tests/guest/bootstrap.py`: repairs ownership and permissions of the Arch and NixOS pre-auth chroots inside the guest.
- `tests/guest/scenarios.py`: Small checked-in guest-side Python scenarios used by the tests.

Test modules are grouped by the behavior under test, not by address family; IPv6 cases sit next to their IPv4 counterparts.

| Module | Covers |
|---|---|
| `tests/test_module_lifecycle.py` | Kernel-version sanity, DKMS-installed module load, unload, and reload |
| `tests/test_configure_probes.py` | `configure` kbuild feature probes give the same `config.h` with `KCFLAGS=-Werror` (stand-in for `CONFIG_WERROR=y` kernels such as OpenWrt's); warnings a probe-free module already raises under the test compiler are demoted |
| `tests/test_module_params.py` | Load-time parameter parsing and rejection (ports, peers, list lengths, enumerations, zero and oversized numbers, shaping payload encodings and sizes) and derived settings such as auto `replacement_protect_ms` |
| `tests/test_module_stats.py` | `/sys/module/phantun/stats/*` counters, their agreement with README.md, and `skb:kfree_skb` drop attribution |
| `tests/test_port_reservation.py` | `reserved_local_ports` TCP reservations across selector modes, namespaces, and address families |
| `tests/test_selectors.py` | Which traffic is owned in both directions: `managed_local_ports`, `managed_remote_peers`, both together, `managed_netns`, `ip_families`, loopback, and dropping raw UDP sent to owned ports (fragments, IPv6 Destination Options) |
| `tests/test_translation.py` | Basic UDP to fake-TCP translation: IPv4/IPv6 ping-pong, echo, four concurrent channels, zero-length UDP; sequence accounting across the wrap at 2^32; delivery of reordered, duplicated and gapped datagrams; delivery, boundaries and order of received GRO batches, also to `UDP_GRO` sockets; received IP and TCP options, fragments, and packets shared with a capture; outbound IP options, paged and GSO payloads |
| `tests/test_checksums.py` | Generated fake-TCP checksum state, translated UDP checksums at payload and GSO boundaries in both families (derived from a complete TCP checksum, or still partial), computed-zero UDP checksums, checksums inside VXLAN with and without VLANs around it, inbound bad-checksum drops |
| `tests/test_payload_size.py` | Outbound payloads of every size, established-flow UDP GSO superframes and their limits, payload caps in both directions on a jumbo path, path-MTU drops |
| `tests/test_netfilter.py` | Coexistence with conntrack/firewall policies, what hooks before and after the module see of a received datagram, `br_netfilter` including a full receive backlog, reinjection-cookie trust, forwarded fake TCP and raw UDP |
| `tests/test_metadata_routing.py` | Mark, DSCP, traffic class, UID, and oif propagation to fake TCP and route-cache keying, one transmit queue per flow, send-buffer accounting |
| `tests/test_topology.py` | Secondary, deprecated, and link-local addresses; route changes, device down and removal, IPv4/IPv6 address removal, and unrelated address changes that must keep the flow |
| `tests/test_handshake_half_open.py` | SYN and SYN\|ACK loss retries, number and spacing of retransmissions, duplicate SYNs, retry exhaustion under continued stale ACK/data, half-open limits, queued UDP survival and exactly-once delivery through recovery |
| `tests/test_handshake_shaping.py` | First and delayed one-shot hint hiding, mandatory control ACKs, reply progress with lost hints and no extra client data, handshake-only queue release, consumed-slot sequence reuse with missing history, ordinary application duplicates, and best-effort half-space retirement of an unconsumed slot |
| `tests/test_emit_failures.py` | Local fake-TCP send failures in each handshake and established state (terminal sender `OUTPUT` drops), transient shaping-output queue pressure without blocking application replies |
| `tests/test_packet_logging.py` | Bounded warning and replacement-info output under real packet floods, continued event accounting, and UDP delivery/recovery |
| `tests/test_liveness.py` | Healthy idle survival past the hard-idle timeout, hard-idle expiry, periodic probes despite successful/failed output, bidirectional payload-loss survival over a delayed live control path, half-open queued UDP recovery before hard idle, inbound-loss timeout and reinitiation, idle-ACK suppression |
| `tests/test_replacement.py` | Simultaneous-open collisions and late-handoff completion with queued UDP, protected admission under remote saturation, established generation replacement and protection, quarantine, reordered opener retry and data recovery, retired-record eviction |
| `tests/test_inbound_validation.py` | In both address families: inbound flag, ACK, alignment, and sequence validation in each state; ISN generation and collision ties; wrong-final-ACK retention followed by valid completion; RSTs from the peer and for unknown tuples |
| `tests/test_wireguard.py` | End-to-end kernel WireGuard over IPv4 and IPv6 underlays, endpoint roaming, TIME_WAIT ACK metadata |

The raw-IP checksum cases in `tests/test_checksums.py` verify packet bytes
independently of skb checksum flags.

### Scripted peer

Use `raw_link` for anything that depends on the exact packets of one module endpoint. The test plays the remote side:

```python
def test_example(raw_link, vm):
    app, peer = raw_link(handshake_request=REQ)  # module parameters
    app.send("queued")
    syn = peer.expect("syn")
    peer.send("syn|ack", seq=8190, ack=syn.seq + 1)
    peer.expect("ack", REQ, seq=syn.seq + 1, ack=8191)
    peer.expect("ack", "queued")
    peer.expect_silence()
    assert_module_stats(vm, flows_established=1, rst_sent=0)
```

- `expect()` is strict: the next segment on the tuple must match. A failure prints the whole exchange.
- `expect_silence()` proves that the module sent nothing else, without sleeping. It pings the module's kernel behind the peer's last packet. Both pass through the same per-CPU queue in order, so any reply arrives before the ping's. It cannot rule out output from a timer.
- The peer's port is not managed by the module, and its own kernel never sees the segments, so nothing else answers.
- `send_batch()` sends several payloads as one GSO skb, which is what GRO makes of consecutive segments. The test network has no GRO of its own, because it depends on timing.
- The default handshake and keepalive timers are longer than any test. Set them to test retransmissions.

### Where new tests and helpers go

- Add a test to the module that owns the behavior it asserts. An IPv6 variant goes next to its IPv4 counterpart and requests `ipv6_runtime`. Use `family_link` instead of `raw_link` to run a scripted-peer test in both families.
- Helpers used by more than one test module live in `tests/helpers.py`; helpers used by a single module stay in that module. Test modules never import from other `test_*.py` modules.
- Shared defaults in `tests/helpers.py`:
  - `MANAGED_LOCAL_PORTS`, `REQ`, `RESP`: standard selector and shaping payloads.
  - `load_managed_module(phantun_module, **kwargs)`: loads with `managed_netns=all` and `MANAGED_LOCAL_PORTS`.
  - `load_fast_liveness_module(phantun_module, **kwargs)`: same, plus a 1s keepalive interval, 2 keepalive misses, and 20 handshake retries.

### Best Practices

1. **Use the `phantun_module` fixture for module lifecycle**
   - Call `phantun_module.load(...)` with the parameters under test, for example:
   - `managed_local_ports="51820"`
   - `managed_remote_peers="198.51.100.20:51820"`
   - The helper unloads/reloads the module cleanly between parameter sets.

2. **Remember the VM sees a COW snapshot**
   - If you change tracked files after the VM has already booted, the guest will not see those edits.
   - Restart the pytest session / VM after source changes that must be visible inside the guest.

3. **Prefer endpoints over processes**
   - `raw_link` tests one module endpoint against a scripted peer, `module_link` connects two module endpoints. Both return sockets that the test drives directly. Use them unless the test needs something they do not offer, such as another address or a real application.
   - `ensure_netns_topology(vm)` creates the standard `pht-a` / `pht-b` veth setup. The harness removes it after the test.
   - `run_netns_scenario(...)` is for synchronous guest actions.
   - `spawn_netns_scenario(...)` is for long-running concurrent actors like servers, delayed senders, or capture helpers. It returns once the scenario's socket can receive, so traffic can follow immediately. A new scenario announces that with `_ready()`; `_socket()` and `_tcp_listener()` already call it.

4. **Prefer checked-in guest scenarios over inline Python**
   - Add reusable guest behavior to `tests/guest/scenarios.py` instead of embedding heredoc Python in tests.
   - The guest runs them from the host's filesystem, which it shares.

5. **Use the right nft probe for the question you are asking**
   - All probes come from `make_nft_probe(...)`. Call it directly for a match that the functions below do not cover.
   - `probe.packets(vm, comment)` reads a counter, `probe.wait_for(vm, comment, minimum)` waits for one.
   - `make_netns_output_probe(...)`: verify raw UDP vs translated TCP on namespace `output`.
   - `make_netns_output_flag_probe(...)`: verify specific TCP flag patterns (`SYN`, `SYN|ACK`, `RST|ACK`, keepalive ACKs, etc.).
   - `make_netns_tcp_payload_probe(...)`: verify specific TCP payloads such as shaping/control payloads or queued responder data.
   - `make_netns_ingress_flag_drop_probe(...)`: drop packets on veth ingress for packet-loss tests.
   - `make_netns_ingress_payload_drop_probe(...)`: drop specific TCP payloads on veth ingress.

6. **For packet-loss tests, drop on veth ingress, not sender output**
   - Use the `netdev` ingress probes on `VETH_A` / `VETH_B` to simulate on-path loss.
   - Do not drop on sender `OUTPUT` when you mean network loss; that turns the test into a local send failure instead (covered by `tests/test_emit_failures.py`).
   - Check that the drop rule matched. Otherwise the test also passes when nothing was lost.
   - With a scripted peer, a lost packet is one that the peer captured and did not answer.

7. **Read stats and logs through helpers**
   - Use `assert_module_stats(vm, name=value, ...)` for exact counters. Loading the module resets them, so no baseline is needed. Check the counter of the feature under test: a test whose counter stays at zero never reached that feature.
   - Use `wait_for_stat(vm, name, comparison, value)` for a counter that changes later, and `read_module_stats(vm)` for anything else.
   - Use the `dmesg` fixture when the observable result is a kernel log line instead of a packet or stat counter.

8. **Handle expected failures explicitly**
   - Pass `check=False` when the test intentionally expects a guest command or `modprobe` to fail.
   - For successful guest scenarios, use `assert_completed(...)` from `tests/helpers.py` or explicit `pytest.fail(...)` checks for clearer errors.

9. **Keep assertions specific to the behavior under test**
   - For selector tests, check whether raw UDP escaped vs translated TCP appeared.
   - For shaping tests, check both on-wire payload probes and what the UDP app actually received.
   - For recovery tests, check both data-plane success and control-plane side effects such as `RST`, collision stats, queued packets, or quarantine behavior.

10. **Run the smallest useful subset first**
   - During development, prefer targeted invocations such as:
   - `pytest tests/test_handshake_half_open.py -q`
   - `pytest tests/test_replacement.py::test_established_bare_syn_replacement -q -vv`
   - Expand to the broader regression suite once the focused case passes.

11. **Control timing instead of hoping for it**
   - Do not sleep to give the guest time to act. Wait for the counter, packet or datagram that proves it did, and use `peer.expect_silence()` to show that nothing happened.
   - When elapsed time is what the test is about, compare the timestamps of captured segments (`segment.time`). They come from the guest kernel, so a slow host or SSH connection does not affect them. Assert only the bound that a slow machine cannot break.
   - If a test requires specific events to cross in flight (e.g., simultaneous connection opens), do not rely on Python's sequential execution or small `time.sleep()` calls. The CPU scheduler will ruin your assumptions under load, causing flakiness.
   - Use `tc netem` to exercise a delayed wire path, not as a substitute for a state barrier:
     ```python
     vm.run(["ip", "netns", "exec", NS_A, "tc", "qdisc", "add", "dev", VETH_A, "root", "netem", "delay", "150ms"])
     ```
   - A fixed delay does not make sequential SSH commands atomic. For simultaneous open, capture both real SYN ISNs, release the lower-ISN winner's ingress first, and observe `collisions_won` before opening the loser's ingress. Otherwise SYNACK can complete the handshake while the winner's bare-SYN gate is still closed, so no winner-side collision is processed.
   - Keep UDP sockets alive behind a bounded setup barrier, then start their ordinary receive timeout after releasing the handshake. Preserve assertions on both collision decisions, queued payload delivery, and admission release. Clean up captures, clients, gates, and qdiscs in `finally`.

## GitHub Actions slowness warning

> **Important:** GitHub's hosted runners are already virtualized. Our test framework then boots another QEMU guest through `virtme-ng`, so CI is effectively nested QEMU. Tests that finish quickly on a local machine can run much slower on GitHub Actions, and short-lived states may come and go between host-side polls.

When adding or debugging tests, assume GitHub CI is the worst-case scheduler and timing environment:

- Prefer observables that persist long enough to survive slow polling: nft counters, cumulative module stats, guest-visible outcomes, or dmesg lines. Do not make a test depend only on catching a brief intermediate value such as a momentary `flows_current` spike.
- If a test must poll guest state, read it in as few guest round-trips as possible. Extend shared helpers when needed instead of open-coding many small SSH commands inside a loop.
- Use `tc netem` or another data-plane control to force ordering/overlap. Do not rely on tiny `time.sleep()` gaps to create races that only happen on a fast laptop.
- Before merging a timing-sensitive test, ask whether the assertion still holds if the runner is 5-10x slower and host/guest time are both noisy. If not, the test is probably checking the wrong thing.
