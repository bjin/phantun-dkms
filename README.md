# phantun-dkms

[![Latest Release](https://img.shields.io/github/v/release/bjin/phantun-dkms.svg?display_name=release)](https://github.com/bjin/phantun-dkms/releases/latest)
[![GitHub branch status](https://github.com/bjin/phantun-dkms/actions/workflows/ci.yml/badge.svg)](https://github.com/bjin/phantun-dkms/actions/workflows/ci.yml)

If you already know [**Phantun**](https://github.com/dndx/phantun/): this is a **Linux kernel module implementation of Phantun's fake-TCP idea**.

Phantun runs as a **user-space client/server** pair around a **TUN interface**. `phantun-dkms` keeps the translation in the **kernel**, intercepts **existing UDP sockets** directly, and avoids the TUN topology.

## Phantun compatibility

`phantun-dkms` is **not advertised as compatible with Phantun endpoints**.

The important nuance: the **basic wire packet shape is intentionally the same**, so the TCP/UDP header overhead story is the same too. For MTU budgeting, Phantun's documentation is still the right mental model.

What changed is the **behavioral contract** around that wire format. I have not tried to make mixed `phantun` / `phantun-dkms` endpoints interoperate, and I would currently assume they **most likely will not** work seamlessly.

Main reasons:

- **Untested interoperability**: mixed deployments have not been validated.
- **Randomized initiator ISN**: `phantun-dkms` randomizes the initial sequence number; Phantun historically uses `0`, which is easier for DPI to fingerprint.
- **Symmetric role model**: `phantun-dkms` drops fixed client/server node roles and uses per-flow **initiator** / **responder** roles instead.
- **TCP-like keepalive behavior**: `phantun-dkms` sends keepalive ACKs and tears flows down after repeated misses; that is another behavior difference that may break mixed-endpoint expectations.
- **Other protocol-level improvements**: several behavior changes make accidental compatibility less likely, even though the fake-TCP packet shape stays close.

Short version: **same broad wire shape, different enough behavior that you should treat this as kernel-to-kernel only unless proven otherwise**.


## If you know Phantun, here are the practical differences

| Topic | Phantun | `phantun-dkms` |
|---|---|---|
| **Where it runs** | User space | Linux kernel module |
| **Traffic model** | TUN interface plus routing/NAT around it | Direct interception of selected existing UDP sockets |
| **Process model** | Separate client/server binaries | No separate daemon; same module runs on both hosts |
| **Node roles** | Fixed client and server | No node-level client/server split; each flow has initiator/responder only |
| **Application integration** | App talks through Phantun's TUN topology | App keeps its existing UDP socket |
| **Traffic selection** | Bind/listen topology around TUN endpoints | Selector-based ownership via `managed_local_ports` and/or `managed_remote_peers` |
| **Full-mesh setup** | Configure a tunnel for each node pair, so a mesh grows O(n²) | Configure selectors once per node; no per-pair tunnels |
| **Firewall/NAT plumbing** | Requires TUN-side DNAT/SNAT/masquerade setup | No Phantun-specific TUN DNAT/masquerade plumbing; module stays on the normal host path and integrates with conntrack |
| **Inbound raw UDP policy** | Ownership handled by TUN topology | Selector-matched raw inbound UDP is dropped on non-loopback ingress |
| **Liveness / keepalive** | No matching kernel-module keepalive behavior here | TCP-like keepalive ACKs plus missed-keepalive teardown |
| **Protocol compatibility** | Phantun contract | Mixed Phantun / `phantun-dkms` use is **untested and likely not seamless** |
| **Address family** | IPv4 and IPv6 | IPv4 and IPv6, with `ip_families=both/ipv4/ipv6` selection |

## What still feels like Phantun

The core fake-TCP shape is still familiar:

- strict 3-way handshake
- data rides in TCP `ACK` packets carrying payload
- `seq` / `ack` track payload bytes
- no FIN close state machine
- `RST` is the teardown/error signal

So if you already understand why Phantun works on the wire, you already understand most of the packet-level idea here.

## Can it coexist with Phantun?

Yes.

`phantun-dkms` explicitly ignores traffic on **loopback devices**, including UDP between local loopback endpoints. That means a local Phantun setup using `127.0.0.1` can coexist without the kernel module trying to steal it.

## How to think about this project

Instead of creating a TUN interface and routing traffic through it, `phantun-dkms` does this:

> Pick the UDP traffic to own, steal it in kernel, send fake TCP on the wire, turn inbound fake TCP back into UDP before the local app sees it.

That is the whole model.

## When this is useful

Use this when you want Phantun-like fake TCP, but you want:

- **no TUN device**
- **no user-space forwarding daemon**
- your app to keep its **real UDP socket**
- explicit control over **which local ports or remote peers** get translated

Typical target: **WireGuard** or **`wireguard-go`**.

## Performance

| | WireGuard, Gbps | WireGuard at 50 ms RTT, Gbps | One-way UDP, Gbps | CPU at 500 Mbps, GHz | Ping at 500 Mbps, µs |
|---|---:|---:|---:|---:|---:|
| *No tunnel* | 9.17 | 4.37 | 10.24 | 2.2 | 85 |
| **`phantun-dkms`** | **8.58** | **3.94** | **7.66** | **2.5** | **88** |
| [Mimic](https://github.com/hack3ric/mimic) (eBPF) | 6.03 | 3.22 | 7.41 | 2.7 | 89 |
| [Phantun](https://github.com/dndx/phantun) | 1.41 | 1.57 | 3.72 | 9.6 | 281 |
| [udp2raw](https://github.com/wangyu-/udp2raw), encryption off | 0.93 | 0.86 | 1.41 | 10.2 | 216 |
| udp2raw, default encryption | 0.69 | 0.70 | 1.13 | 11.9 | 230 |

With WireGuard, `phantun-dkms` is about 6 times as fast as Phantun on a fast link and 2.5 times at 50 ms. At 500 Mbps on the fast link, it uses about a quarter of Phantun's CPU cycles. Compared with Mimic, which also runs in the kernel, it is 42% faster on the fast link, 22% at 50 ms and 3% with one-way UDP. With WireGuard at 500 Mbps, it uses about 10% fewer cycles.

- **WireGuard**: one `iperf3` TCP stream through WireGuard and the tunnel. CPU and ping are measured on the fast link, while that stream is limited to 500 Mbps.
- **One-way UDP**: `iperf3 -u` without WireGuard, at the highest rate with less than 0.1% packet loss.
- **CPU**: clock cycles that both ends use together. A fully used 4 GHz core counts as 4 GHz.

Each number is the median of 5 runs in this environment:

- **Hosts**: two emulated ones in one VM, with 4 CPU cores each (Ryzen 7 PRO 8845HS, Linux 7.3.9, January 2027). Both share one CPU, so compare the rows with each other rather than with your own network.
- **Link**: virtual, with an MTU of 1500 and no segmentation or checksum offloads. The fast link carries about 19 Gbps without WireGuard and a tunnel.
- **Traffic**: one TCP stream with BBR, through WireGuard with an MTU of 1342 for every tunnel. One-way UDP consists of two flows with 1300 bytes per datagram.
- **Versions**: Mimic 0.7.2 (development version of December 2026), Phantun 0.8.1, udp2raw 20261129.0.
- **Settings**: the options from each tunnel's documentation, and larger buffers than Linux's default: 4 MB for sockets, and 10,000 packets for the queue of Phantun's TUN device. With Linux's default buffers, Phantun loses packets and reaches only about 0.7 Gbps with WireGuard on the fast link. `phantun-dkms` and Mimic do not depend on them.

[BENCHMARK.md](BENCHMARK.md) has the details and shows how to run it yourself.

## Quick start

### Build & Install from source code

```bash
make
sudo make modules_install
```

The static `Makefile` bootstraps `./autogen.sh` and `./configure` only when their generated files are missing or stale.

If kernel autodetection fails, pass `KDIR=/path/to/kernel/build` to `make`.

### Build release artifacts locally

```bash
make dkms
make dkms-deb
make dkms-rpm
```

### Install from DKMS package (latest release)

* Arch Linux: Install AUR package [phantun-dkms](https://aur.archlinux.org/packages/phantun-dkms)
* Debian/Ubuntu: Download and install `.deb` file from [latest release](https://github.com/bjin/phantun-dkms/releases/latest)
* Fedora, RHEL/Rocky 9 and newer: Download the `.rpm` file from [latest release](https://github.com/bjin/phantun-dkms/releases/latest) and install it with `dnf install ./phantun-dkms_*.rpm`. On RHEL/Rocky, enable [EPEL](https://docs.fedoraproject.org/en-US/epel/getting-started/) first, as it provides `dkms`
* Other Distributions: Extract `.tar.gz` dkms tarball from [latest release](https://github.com/bjin/phantun-dkms/releases/latest) to `/usr/src/phantun-0.x.y`, and run `dkms add` manually

### Install on NixOS from the flake

Add the flake input:

```nix
inputs.phantun-dkms = {
  url = "github:bjin/phantun-dkms";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Then import the NixOS module and configure the kernel parameters with typed options:

```nix
{
  imports = [ inputs.phantun-dkms.nixosModules.default ];

  services.phantun = {
    enable = true;
    loadOnBoot = true;
    managedRemotePeers = [
      "198.51.100.20:51820"
      "[2001:db8::20]:51820"
    ];
    handshakeRequest = "hello";
    handshakeResponse = "base64:d29ybGQ=";
    keepaliveIntervalSec = 15;
    keepaliveMisses = 3;
  };
}
```

`loadOnBoot = false` leaves the package and generated modprobe configuration available for manual `modprobe phantun`, but does not add `phantun` to `boot.kernelModules`.
Set `services.phantun.managedNetns = "all";` when the managed application intentionally runs outside the initial network namespace.

The `nixpkgs.follows` line makes this module use the consumer flake's `nixpkgs` input instead of keeping a second transitive `nixpkgs` pinned by this repository.


### Install on a stock OpenWrt or ImmortalWrt router

Follow the [installation guide](https://bjin.github.io/phantun-dkms-openwrt/).
Currently, selected subtargets are supported on stable releases of OpenWrt and ImmortalWrt, 25.12 and newer. Snapshots and older releases are not supported. Your router's exact distribution, version, target/subtarget, and kernel must be listed on the installation page.
To request support for another subtarget, follow the [target request instructions](https://github.com/bjin/phantun-dkms-openwrt#requesting-a-target): add it to `matrix.json` and open a pull request (PR), or open an issue naming your device and target.

### Simplest load: own one local UDP port

```bash
sudo modprobe phantun managed_local_ports=51820
```

### Own one exact remote peer instead

```bash
sudo modprobe phantun managed_remote_peers=198.51.100.20:51820
```

```bash
sudo modprobe phantun managed_remote_peers='[2001:db8::20]:51820'
```

### Require both local port and remote peer

```bash
sudo modprobe phantun \
  managed_local_ports=51820 \
  managed_remote_peers=198.51.100.20:51820
```

## Traffic ownership model

The module only touches traffic that matches one or both selector lists.

| Selector | Meaning | Typical use |
|---|---|---|
| `managed_local_ports` | Own this local UDP/TCP port | "Translate my local WireGuard listen port" |
| `managed_remote_peers` | Own this exact remote `IPv4:port` or `[IPv6]:port` | "Translate only traffic for this peer" |

Rules:

- **At least one** selector list must be non-empty.
- If you configure **both**, **both must match**.
- Selector ownership applies only to **non-loopback** traffic.
- Raw inbound UDP that matches the selectors is dropped on **non-loopback ingress** so traffic is not delivered both as raw UDP and translated UDP.
- `ip_families=both|ipv4|ipv6` selects which IP families are translated; it defaults to `both`. On kernels without IPv6 support, default `both` degrades to IPv4-only with a warning, while explicit `ipv6` is rejected.
- IPv6 `managed_remote_peers` entries must be bracketed, for example `[2001:db8::20]:51820`; unbracketed IPv6 endpoints are rejected as ambiguous.
- `managed_remote_peers` is exact-address matching. If a remote host rotates its public source address, including IPv6 privacy-address rotation, update the configured peer address or use `managed_local_ports` for server-like endpoints that should accept any remote address on the owned local port.
- IPv6 link-local endpoint addresses are not supported. Selector-matched traffic with a link-local local or remote endpoint is rejected instead of translated.
- Outbound translation supports only unicast destinations. After selector matching and the loopback exemption, IPv4 multicast, limited broadcast, route-classified subnet-directed broadcast, and IPv6 multicast (including scoped groups) are dropped before UDP conntrack confirmation or flow/queue admission. These packets do not fall back to raw UDP; unselected group/broadcast traffic remains ordinary UDP.

### Namespace attachment

`managed_netns=init|all` controls where the module attaches before selectors are evaluated:

| Value | Meaning |
|---|---|
| `init` | Default. Attach only to the initial network namespace (`init_net`), which is the normal host namespace. |
| `all` | Compatibility mode. Attach to every network namespace created through Linux pernet hooks. |

This boundary controls which namespaces receive flow tables, topology notifiers, optional reserved TCP sockets, and IPv4/IPv6 netfilter hooks. Inside each attached namespace, `managed_local_ports` and `managed_remote_peers` still decide traffic ownership. If your UDP application intentionally runs in a separate network namespace, container namespace, or test namespace, set `managed_netns=all`.

VRF/l3mdev deployments are not supported. Namespace attachment does not add VRF
isolation: IPv4 inbound ownership checks use the namespace's `local` routing
table, not a VRF table, and flow identity has no VRF discriminator. Outbound UDP
may therefore be intercepted while inbound fake TCP falls through to the real
TCP stack. Use separate network namespaces rather than overlapping VRF tuples.

### Selector modes

| Mode | What you set | Tradeoff |
|---|---|---|
| **Local-only** | `managed_local_ports` | Easiest and closest to Phantun's **server-side selector model**: own traffic by local service port. |
| **Peer-only** | `managed_remote_peers` | Closest to Phantun's **client-side selector model**: own traffic by chosen remote peer. Inbound TCP ownership becomes broad for that remote `IPv4:port` or `[IPv6]:port`, so use only when that peer is dedicated to this translator. |
| **Intersection** | Both | Most explicit and usually safest. |

### Optional local TCP reservation for local-only mode

`managed_local_ports` tells `phantun-dkms` which traffic to intercept. It does **not** automatically make the module the real kernel TCP owner of that port.

That matters in **local-only** mode (`managed_local_ports` set, `managed_remote_peers` empty): inbound fake TCP for the chosen port is intercepted before the normal TCP stack sees it, but another application can still successfully `bind()` / `listen()` on the same TCP port. The result is misleading ownership: the application appears to own the port, yet the fake-TCP traffic you expected to reach it is intercepted by `phantun-dkms` first.

For a WireGuard-server-style deployment, this means `managed_local_ports=51820` alone can shadow another TCP listener on port `51820` even though the listener started successfully. If that same host or namespace also runs user-space Phantun on `127.0.0.1:51820`, the default behavior is still safe because loopback traffic is ignored.

`managed_remote_peers` narrows ownership to an exact remote `IPv4:port` or `[IPv6]:port`, so unrelated listeners on the same local port are not broadly shadowed in the same way. That is why `reserved_local_ports` is only honored in pure local-only mode.

`reserved_local_ports` is optional and defaults to empty. The special values `off` and empty input both disable it.

| Value | Meaning |
|---|---|
| empty / omitted | disabled (default) |
| `off` | disabled |
| comma-separated ports (max 64) | reserve only the listed ports that also appear in `managed_local_ports` |
| `all` | reserve every effective `managed_local_ports` entry |

Rules and trade-offs:

- only honored when `managed_local_ports` is set and `managed_remote_peers` is empty
- reservation is attempted in selected namespaces only
- reservation uses wildcard kernel binds on enabled families: `0.0.0.0:<port>` for IPv4 and `[::]:<port>` for IPv6
- wildcard reservation also blocks loopback listeners on the same port in that namespace
- if a port is already occupied, the module stays active and logs that truthfully instead of failing the load

Use `reserved_local_ports` only when you want `phantun-dkms` to proactively claim those fake-TCP ports and you are willing to give up loopback TCP coexistence on those same ports in selected namespaces. If you want a local WireGuard server and a user-space Phantun process to share the host by using `127.0.0.1:<port>`, keep this parameter unset.


## Everyday parameters

### Selectors and attachment

| Parameter | Type | Default | Meaning |
|---|---|---:|---|
| `managed_local_ports` | integer array, max 64 | empty | Local ports the module owns. For WireGuard, usually the local listen port. |
| `managed_remote_peers` | string array, max 64 | empty | Exact peers in `x.y.z.w:p` or `[IPv6]:p` form. |
| `ip_families` | string | `both` | Enabled translation families: `both`, `ipv4`, or `ipv6`. |
| `managed_netns` | string | `init` | Namespace attachment scope: `init` for the initial network namespace only, or `all` for every network namespace. |

Validation rules:

- `managed_local_ports`: `1..65535`
- `managed_netns`: `init` or `all`
- `managed_remote_peers`: valid `IPv4:port` or bracketed `[IPv6]:port`
- at least one selector list required

### Optional local TCP reservation

| Parameter | Type | Default | Meaning |
|---|---|---:|---|
| `reserved_local_ports` | string | empty | Optional local-only TCP reservation set. Empty or `off` disables it, `all` reserves every `managed_local_ports` entry, and a comma-separated list of up to 64 ports reserves only the listed `managed_local_ports` subset. Ignored unless `managed_local_ports` is set and `managed_remote_peers` is empty. |
### Optional timing and behavior

| Parameter | Default | Meaning |
|---|---:|---|
| `handshake_request` | empty | Optional initiator payload sent as first fake-TCP payload. |
| `handshake_response` | empty | Optional responder payload; effective only when `handshake_request` is also set. |
| `handshake_timeout_ms` | `1000` | Handshake retransmit timeout. |
| `handshake_retries` | `6` | Maximum handshake retry count before `RST` teardown. |
| `keepalive_interval_sec` | `30` | Periodic keepalive ACK interval, independent of accepted RX and ordinary/control TX. |
| `keepalive_misses` | `3` | Positive inbound-silence interval budget. Teardown follows `max(2, keepalive_misses) * keepalive_interval_sec`, not a count of unanswered packets. |
| `hard_idle_timeout_sec` | `300` | GC timeout since the last recorded activity, including accepted inbound keepalives; not an absolute or application-idle flow lifetime. |
| `reopen_guard_bytes` | `4194304` | Minimum sequence-space distance before reopening same tuple; accepts `0..1073741823` and rejects values `>= 1073741824`. |
| `half_open_limit` | `4096` | Total admitted half-open ceiling `L` per network namespace, shared by families/selectors. Reserve `R = max(1, floor(L / 4))` for local-origin handshakes when `L > 1`, otherwise `R = 0`. Remote-origin flows are capped at `L - R`; local opens may use all unused total capacity. A simultaneous-open role change retains its local-origin charge. Establishment or teardown releases the slot. |
| `replacement_quarantine_ms` | `3000` | Non-sliding previous-generation quarantine window after established tuple replacement. Matching old-generation packets are silently dropped; bare SYNs are exempt and use state-specific duplicate/replacement handling. |
| `replacement_protect_ms` | `0` (auto) | Established-initiator bare-SYN replacement protection window. During the window, aligned bare replacement SYNs to an established initiator are silently dropped to suppress stale simultaneous-initiation loser SYNs. After the window expires, normal replacement handling resumes. |

Every numeric parameter must be greater than zero, except `reopen_guard_bytes`
and `replacement_protect_ms`.

During a fresh handshake, ordinary stale ACK/data (ACK required, optional PSH,
no SYN/RST/FIN/URG) is silently ignored instead of resetting the tuple and losing
queued UDP. Exact valid completion still wins. Malformed controls, different
or misaligned half-open SYNs, and known-tuple RST retain strict reset handling.
One exception: a misaligned SYN that arrives while waiting for a SYN|ACK is
answered with RST, but the flow and its queued UDP are kept.
Duplicate current openers retransmit the same SYNACK. A different SYN in
`SYN_RCVD` removes the half-open, including its queued UDP; a useful opener can
retry to create a fresh responder without being quarantined by arrival-order
inference. Stale ACK/data does not restart the original retry budget/deadline.

The simultaneous-open loser makes a one-time `SYN_SENT` to `SYN_RCVD` role
handoff with a full responder retry/lifetime budget, even near initiator expiry.
Its local-origin admission slot, queued UDP and packet metadata transfer
atomically, so saturated remote admission cannot evict that queued datagram.

Both endpoints independently send periodic keepalives, even while receiving
pure ACKs or successfully transmitting application/control packets. Upgrade
**both endpoints** for healthy idle survival; an older inbound-driven peer can
still suppress its own probes. Successful local output does not prove peer
delivery and never refreshes inbound liveness or postpones probes. Failed
keepalive sends are paced at one attempt per interval, not retried every GC scan.
The 250 ms payload-ACK suppression optimization is separate.

`keepalive_misses=1` is supported: the silence timeout is two intervals, allowing
one nominal response interval after the first probe opportunity. GC delay and
network latency consume that margin, so choose larger values for noisy or
high-latency paths. Defaults give a 90-second inbound-silence timeout.
Seconds-based timers must fit their millisecond conversion, and the complete
silence timeout must fit the kernel's signed jiffies range. Hard-idle expiry
still takes precedence and tears down silently.

`hard_idle_timeout_sec` uses the flow's last recorded activity, not its creation
time or last application payload. Accepted inbound packets, including pure ACKs
and keepalives, refresh that clock; local queue admission and successful
payload/immediate-control sends can also refresh it. Periodic keepalive attempts
do not. A healthy application-idle flow can therefore remain established
indefinitely while keepalives arrive often enough. The timeout is checked every
half `keepalive_interval_sec`, at most every 30 seconds, so a flow can expire
that much later than configured. DEAD tombstones receive no
new activity and are collected against their retained activity timestamp.

### Shaping payload formats

`handshake_request` and `handshake_response` accept:

| Form | Example | Meaning |
|---|---|---|
| Plain string | `HELLO` | Send bytes as-is |
| Hex | `hex:deadbeef` | Decode remaining text as hex |
| Base64 | `base64:YWJj` | Decode remaining text as Base64 when the target kernel supports it |

Malformed `hex:` payloads reject module load. Malformed `base64:` payloads reject module load when the target kernel provides Base64 decode; on kernels without in-kernel Base64 support, Base64 payloads are ignored with a kernel warning.

The kernel accepts at most 1024 characters for a string parameter, including the prefix. That allows a payload of 1024 bytes as a plain string, 510 as `hex:`, or 762 as `base64:`, which always fits the fake-TCP payload limit of either family.

## Common setups

### Own a WireGuard port

```bash
sudo modprobe phantun managed_local_ports=51820
```

### Own a WireGuard port, but only for one peer

```bash
sudo modprobe phantun \
  managed_local_ports=51820 \
  managed_remote_peers=198.51.100.20:51820
```

### Add optional request/response shaping hints

```bash
sudo modprobe phantun \
  managed_local_ports=51820 \
  managed_remote_peers=198.51.100.20:51820 \
  handshake_request=HELLO \
  handshake_response=WORLD
```

### Persist across reboots

Create `/etc/modprobe.d/phantun.conf`:

```text
options phantun \
  managed_local_ports=51820 \
  managed_remote_peers=198.51.100.20:51820
```

Then:

```bash
sudo modprobe phantun
```

## Operational notes for Phantun users

| Topic | What changes here |
|---|---|
| **No TUN plumbing** | Do not copy Phantun's TUN DNAT/SNAT/masquerade setup into this project. |
| **Conntrack** | Original UDP conntrack state supports stateful firewall handling of translated replies, not ordinary UDP NAT traversal; see [Conntrack and NAT](#conntrack-and-nat). |
| **Loopback** | Loopback traffic is still left alone by the data path, so default local Phantun-on-loopback setups can coexist. Only an effective `reserved_local_ports` wildcard bind in pure local-only mode blocks loopback listeners on the same port in a selected namespace; ignored or failed reservations do not. |
| **MTU** | Fake TCP adds 12 bytes relative to UDP. Fixed outbound payload caps apply even on jumbo paths; see [Payload size and path MTU](#payload-size-and-path-mtu). |
| **Handshake buffering** | During handshake, the module queues at most **one** outbound UDP packet per flow; later packets may be dropped and must rely on normal app retransmission. |
| **Zero-length UDP** | A zero-length outbound UDP datagram on a managed tuple is consumed and counted as dropped; it does not create a flow and is not delivered, because fake-TCP data is carried in ACK payload bytes and the wire protocol has no representation for an empty datagram. |
| **Shaping semantics** | `handshake_request` / `handshake_response` are hints, not a verified sub-protocol. |
| **Keepalive** | `phantun-dkms` has TCP-like keepalive behavior; that is another reason mixed Phantun / `phantun-dkms` endpoints should not be assumed to interoperate. |

### Conntrack and NAT

Phantun confirms the original tracked UDP entry before stealing the outbound
packet so translated replies can match established host-firewall policy. The
stolen UDP does not reach later `OUTPUT` DNAT or `POSTROUTING`
SNAT/MASQUERADE hooks; those rules do not rewrite the managed outbound UDP.

Generated fake TCP is explicitly conntrack-untracked, and owned inbound fake
TCP is intercepted before normal ingress conntrack/NAT. Do not expect ordinary
conntrack-based NAT on the Phantun host to translate that carrier. Decapsulated
UDP still traverses later ingress conntrack and firewall hooks.

This is distinct from NAT performed by another device on the network path.
Validate the intended endpoint and NAT arrangement separately; conntrack
integration here is not a general host-NAT compatibility guarantee.

### Payload size and path MTU

The generated fake-TCP IP packet is limited to 1500 bytes, independently of the
interface or route MTU. The maximum **outbound UDP payload**, excluding the UDP
header, is:

| Underlay family | Maximum UDP payload |
|---|---:|
| IPv4 | 1460 bytes |
| IPv6 | 1440 bytes |

Larger payloads are consumed/dropped during translation without returning a
size error or generating PMTU feedback to the UDP application; `sendto()`
success does not mean delivery. These drops increment `oversized_payloads_dropped`
and `udp_packets_dropped`. For UDP GSO, the cap applies to each datagram, not the
entire superframe. A superframe otherwise stays one packet for firewall rules and
route-cache counters, like a TCP one.

Like ordinary UDP, a payload counts against the application's send buffer until it
has left the host. Owner matches of firewall rules (`meta skuid`) and security
modules see the application as the sender of its fake-TCP packet. Packets that the
module generates on its own have no owner.

A smaller path MTU can impose a lower usable limit; a jumbo MTU does not raise
these caps. Budget the application's encapsulation headers as well when setting
a tunnel MTU.

An inbound payload may be slightly larger, up to what a UDP datagram can carry
in a 1500-byte IP packet: 1472 bytes over IPv4 or 1452 over IPv6. The module
never sends that much itself. A larger one resets the flow and counts in
`oversized_payloads_dropped`.

### IPv4 reverse-path filtering

Decapsulated UDP is received on the fake-TCP ingress interface. On a policy-routed WireGuard client, strict IPv4 reverse-path filtering (`rp_filter=1`) drops it when the peer's reverse route selects the WireGuard interface instead of the physical underlay. IPv6 has no kernel `rp_filter` equivalent, although firewall-based reverse-path checks can impose the same constraint.

Use one of these methods:

1. **Use loose RPF on the underlay interface.** This is the recommended general solution for asymmetric or dynamic client routing:

   ```text
   net.ipv4.conf.<underlay-interface>.rp_filter = 2
   ```

   Linux uses the maximum of `all` and the interface setting, so this keeps other interfaces strict when `all` remains `0` or `1`. Persist the setting through the host's network or sysctl configuration.

2. **Keep strict RPF and add an explicit WireGuard peer rule.** Route the UDP reverse lookup through the underlay before the full-tunnel policy rule:

   ```bash
   ip -4 rule add pref <priority> \
     to <peer-ipv4> ipproto udp dport <peer-port> lookup main
   ```

   The `main` table must route the peer over the physical underlay. Update the rule when the endpoint changes. This also routes matching raw WireGuard UDP through `main` if phantun is absent; add a fail-closed OUTPUT rule when that fallback is not acceptable.

phantun does not modify `rp_filter`; source-validation policy remains under operator control.

### Reinjection and packet marks

Phantun turns an inbound fake-TCP packet into UDP in its `PRE_ROUTING` hook at
priority `-399`, and then runs the `PRE_ROUTING` hooks again for the datagram.
`tcpdump`, tc `ingress` and nftables `ingress` see only the TCP packet. Conntrack
and all later hooks see only the datagram. Behind `br_netfilter`, IPsec transport
mode or SRv6, the datagram is received a second time from the device and visible
everywhere.

If the network card or GRO has merged fake-TCP segments, the datagrams stay merged
like those of UDP GRO: firewall rules count them as one packet, raw sockets read
them at once, and UDP sockets get them one by one unless they enable `UDP_GRO`.

On that second pass, decapsulated UDP temporarily uses one random
per-network-namespace `skb->mark` value with its high bit set. Phantun clears any
exact matching ingress mark before loopback or protocol dispatch, including on
externally marked packets. Only UDP receives the reinjection exemption from
selector-owned raw-UDP dropping; TCP still undergoes normal ownership and fake-TCP
validation.

An externally applied matching UDP mark also receives that exemption: the hook
cannot distinguish it from genuine reinjection. Avoid treating this cookie as
a public bypass API or assuming every high-bit mark is preserved. For mark
debugging, observe packets before Phantun's `PRE_ROUTING` priority of `-399`;
the cookie is not a configurable or stable value.

## Runtime stats

The module exports counters under:

```text
/sys/module/phantun/stats/
```

Counters under `/sys/module/phantun/stats/*` are module-global and aggregate all managed network namespaces; they are not per-netns counters when `managed_netns=all`.

Packet-triggered warnings (including local send failures) and collision/replacement
info logs use the kernel's per-callsite rate limiting. Repeated events can therefore
outnumber their log lines; suppressed diagnostics do not suppress packet processing
or counter updates. Use these counters to measure failures and collision/replacement
activity rather than counting log messages. Startup, configuration, and unload logs
remain unthrottled.

Example:

```bash
cat /sys/module/phantun/stats/flows_created
cat /sys/module/phantun/stats/rst_sent
```

### Useful counters

Counters are monotonic. Some counters are aggregates and a single packet/event
can increment both an aggregate and a more specific reason counter:

- `udp_queue_full_dropped`, `udp_raw_inbound_dropped`,
  `udp_translation_failed_dropped`, and `udp_reinject_failed_dropped` are also
  counted in `udp_packets_dropped`.
- `tcp_misaligned_syn_rejected` and `tcp_unknown_tuple_rejected` are also
  counted in `tcp_protocol_rejected`.
- `oversized_payloads_dropped` covers both directions: outbound oversized UDP or
  established sends whose generated fake TCP exceeds the current route MTU are
  also counted in `udp_packets_dropped`; inbound oversized fake-TCP is also
  counted in `tcp_protocol_rejected` when the module rejects it with RST.
- These reason counters are useful labels, not a full partition. They will not
  always add up to the aggregate counter.

| Stat file | Meaning |
|---|---|
| **Flow lifecycle and capacity** | |
| `flows_created` | Flow objects successfully inserted into the flow table. |
| `flows_established` | Flows that reached `ESTABLISHED`. |
| `flows_current` | Flow objects currently present in the flow table. |
| `half_open_rejected` | Valid half-open openers rejected because the per-netns total ceiling or remote-origin allowance was full. |
| `handshake_retries_exhausted` | Half-open flows torn down after the handshake retransmit budget ran out. |
| `established_liveness_timeouts` | Established flows torn down after the configured inbound-silence timeout. |
| **Replacement and simultaneous-init recovery** | |
| `replacements_accepted` | Established flows that accepted a valid bare, aligned replacement SYN on the same tuple. |
| `replacement_quarantine_dropped` | Delayed previous-generation packets silently dropped during the non-sliding established replacement quarantine window. Bare SYNs are exempt. |
| `replacement_protect_dropped` | Established initiator replacement SYNs silently dropped while the replacement-protect window was active. |
| `retired_evicted` | Best-effort retired flow metadata records evicted because a hash bucket reached its cap. |
| `collisions_won` | Simultaneous-initiation collisions where the local side kept initiator role. |
| `collisions_lost` | Simultaneous-initiation collisions where the local side switched to responder role. |
| **Shaping and control payloads** | |
| `request_payloads_injected` | `handshake_request` payloads injected by the module. |
| `response_payloads_injected` | `handshake_response` payloads injected by the module. |
| `shaping_payloads_dropped` | Candidates hidden from UDP by the one-shot reserved shaping slot, at most one per direction and flow generation; not a general duplicate-control counter. |
| **RST and UDP packet accounting** | |
| `rst_sent` | Fake-TCP RST packets successfully sent. A RST is often a reaction to a rejection or teardown; use the rejection/drop counters to tell why it was sent. |
| `idle_acks_suppressed` | Immediate pure ACKs skipped for inbound established packets or GRO batches because the flow recently sent local UDP payload within the short idle-ACK suppression window. |
| `route_cache_hits` | Established fake-TCP payload sends that reused the per-flow dst cache after `dst_check()` accepted it. |
| `route_cache_misses` | Established fake-TCP payload sends that needed a fresh route lookup because no matching valid cached dst was available. |
| `udp_packets_queued` | Selected outbound UDP packets accepted into a flow's one-skb queue. Queue-full drops are counted separately. |
| `udp_packets_dropped` | Aggregate UDP datagrams consumed by the module and not successfully queued, translated, or delivered. |
| `udp_queue_full_dropped` | Selected outbound UDP dropped because the flow's one-skb queue was already occupied. Also increments `udp_packets_dropped`. |
| `udp_raw_inbound_dropped` | Selector-owned raw inbound UDP intentionally dropped in `PRE_ROUTING` to avoid raw and translated duplicate delivery. Also increments `udp_packets_dropped`. |
| `udp_translation_failed_dropped` | Selected outbound UDP consumed after local translation/open/send plumbing failed. Also increments `udp_packets_dropped`; half-open admission-limit rejects are counted by `half_open_rejected` instead. |
| `udp_reinject_failed_dropped` | Inbound fake-TCP payloads dropped because the packet could not be translated for lack of memory or, if it has to be [received a second time](#reinjection-and-packet-marks), because the receive backlog was full. Also increments `udp_packets_dropped`. |
| **Fake-TCP rejection and validation** | |
| `tcp_protocol_rejected` | Aggregate owned fake-TCP packets rejected as invalid for the current protocol/state-machine context. Check narrower counters below for common reasons. |
| `tcp_misaligned_syn_rejected` | Owned bare SYNs rejected because `seq % 4095 != 0`. Also increments `tcp_protocol_rejected`. |
| `tcp_unknown_tuple_rejected` | Owned fake-TCP packets with no live flow rejected because they were not valid new openers. Also increments `tcp_protocol_rejected`; misaligned bare SYNs use `tcp_misaligned_syn_rejected` instead. |
| `bad_checksum_dropped` | Fake-TCP packets dropped due to invalid TCP checksum. These are not counted as protocol rejections. |
| `oversized_payloads_dropped` | Payloads too large for module limits, plus established sends whose generated fake TCP exceeds the current route MTU. Outbound oversized UDP also increments `udp_packets_dropped`; inbound oversized fake-TCP also increments `tcp_protocol_rejected` when rejected with RST. |

## Build, reload, unload

| Task | Command |
|---|---|
| Build | `make` |
| Refresh compile database | `make compile_commands` |
| Install module | `sudo make modules_install` |
| Load module | `sudo modprobe phantun ...` |
| Unload module | `sudo rmmod phantun` |

## Limits and current status

- IPv4 and IPv6 are supported, with `ip_families=both|ipv4|ipv6` selecting active translation families.
- By default, hooks are installed only in the initial network namespace. Use `managed_netns=all` for namespace/container workloads that need translation outside `init_net`.
- Linux kernel compatibility: from `5.10` to `7.4`.
- Mixed **Phantun** / **`phantun-dkms`** deployments are **untested** and should be treated as **likely non-seamless**.
- **No FIN close state machine**.
- This is a **kernel-to-kernel protocol variant** in practice, even though the basic packet shape stays close to Phantun.
- Shaping uses a one-shot reserved starting sequence, not payload bytes or arrival order. The first matching candidate consumes the slot; later loss cannot keep it armed across wrap. A never-consumed slot also retires early on observed half-space progress, but missing history leaves an inherited sequence-reuse ambiguity with at most one candidate suppressed. Arbitrarily delayed or duplicated controls are not guaranteed to stay hidden.
- Missing, delayed, duplicated, or lost shaping hints do not by themselves fail the connection. Response sequence space is reserved at establishment; after attempting the optional response, queued responder UDP is released without waiting for a response ACK or another client datagram. The queue is handshake-only, and ordinary established application duplicates remain deliverable.

For protocol internals and state-machine details, see [**`DESIGN.md`**](./DESIGN.md).

## License

Project license: **GPL-2.0-or-later**, see `LICENSE` file
