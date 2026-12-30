"""Load-time module parameter parsing, validation, and derived settings."""

import pytest

from helpers import MANAGED_LOCAL_PORTS, kernel_has_base64_support

PORT = {"managed_local_ports": 1234}
# The kernel's own limit for a string parameter.
MAX_PARAM_CHARS = 1024


def ports(count):
    return ",".join(str(2000 + index) for index in range(count))


def peers(count):
    return ",".join(f"192.0.2.1:{2000 + index}" for index in range(count))


REJECTED = {
    "no-selector": {},
    "local-port-0": {"managed_local_ports": 0},
    "local-port-65536": {"managed_local_ports": 65536},
    "65-local-ports": {"managed_local_ports": ports(65)},
    "peer-garbage": {"managed_remote_peers": "not-a-peer"},
    "peer-without-port": {"managed_remote_peers": "192.0.2.1"},
    "peer-port-0": {"managed_remote_peers": "192.0.2.1:0"},
    "peer-port-65536": {"managed_remote_peers": "192.0.2.1:65536"},
    "ipv6-peer-port-0": {"managed_remote_peers": "[2001:db8::1]:0"},
    "ipv6-peer-without-brackets": {"managed_remote_peers": "2001:db8::1:3333"},
    "65-peers": {"managed_remote_peers": peers(65)},
    "managed-netns": {**PORT, "managed_netns": "bogus"},
    "ip-families": {**PORT, "ip_families": "bogus"},
    "hex-request-digits": {**PORT, "handshake_request": "hex:zz"},
    "hex-response-length": {**PORT, "handshake_request": "req", "handshake_response": "hex:abc"},
    "reopen-guard-at-cap": {**PORT, "reopen_guard_bytes": 1 << 30},
    "seconds-exceed-milliseconds": {**PORT, "keepalive_interval_sec": 4294968},
    # A valid uint millisecond value with its sign bit set converts to
    # MAX_JIFFY_OFFSET == (LONG_MAX >> 1) - 1. Two such intervals fit; three do
    # not, on both 32-bit and 64-bit kernels. UINT_MAX must not overflow either.
    "silence-timeout-3-misses": {**PORT, "keepalive_interval_sec": 4294967, "keepalive_misses": 3},
    "silence-timeout-max-misses": {**PORT, "keepalive_interval_sec": 4294967, "keepalive_misses": 4294967295},
    **{
        f"zero-{name}": {**PORT, name: 0}
        for name in (
            "handshake_timeout_ms",
            "handshake_retries",
            "keepalive_interval_sec",
            "keepalive_misses",
            "hard_idle_timeout_sec",
            "half_open_limit",
            "replacement_quarantine_ms",
        )
    },
}

ACCEPTED = {
    "local-port-65535": {"managed_local_ports": 65535},
    "64-local-ports": {"managed_local_ports": ports(64)},
    "64-peers": {"managed_remote_peers": peers(64)},
    "reopen-guard-0": {**PORT, "reopen_guard_bytes": 0},
    "reopen-guard-below-cap": {**PORT, "reopen_guard_bytes": (1 << 30) - 1},
    "silence-timeout-1-miss": {**PORT, "keepalive_interval_sec": 4294967, "keepalive_misses": 1},
    "silence-timeout-2-misses": {**PORT, "keepalive_interval_sec": 4294967, "keepalive_misses": 2},
}


def is_loaded(vm):
    return vm.run(["test", "-d", "/sys/module/phantun"], check=False).returncode == 0


def assert_rejected(vm, result, error="Invalid argument"):
    assert result.returncode != 0, "modprobe unexpectedly succeeded"
    # Depending on the guest shell, diagnostics may surface on either stream.
    assert error in result.stdout + result.stderr
    assert not is_loaded(vm)


@pytest.mark.parametrize("params", REJECTED.values(), ids=REJECTED.keys())
def test_module_rejects(phantun_module, vm, params):
    assert_rejected(vm, phantun_module.try_load(**params))


@pytest.mark.parametrize("params", ACCEPTED.values(), ids=ACCEPTED.keys())
def test_module_accepts(phantun_module, vm, params):
    phantun_module.load(**params)
    assert is_loaded(vm)


def test_module_rejects_invalid_base64_when_kernel_supports_decode(phantun_module, vm):
    if not kernel_has_base64_support(vm):
        pytest.skip("kernel lacks in-kernel base64 decode support")
    assert_rejected(vm, phantun_module.try_load(**PORT, handshake_request="base64:@@@@"))


def test_module_load_ignores_base64_prefix_without_kernel_support(phantun_module, dmesg, vm):
    if kernel_has_base64_support(vm):
        pytest.skip("kernel provides in-kernel base64 decode support")
    phantun_module.load(**PORT, handshake_request="base64:YWJj", handshake_response="base64:ZGVm")
    assert dmesg.wait_for("base64 parameter is unsupported by this kernel, ignoring")
    assert dmesg.wait_for("registered IPv4 LOCAL_OUT/PRE_ROUTING hooks")


def test_longest_shaping_payload_is_sent(raw_link):
    request = "A" * MAX_PARAM_CHARS
    app, peer = raw_link(handshake_request=request)
    app.send("application")
    peer.accept(4095, final_payload=request)
    peer.expect("ack", "application", seq=peer.ack)


@pytest.mark.parametrize("name", ["handshake_request", "handshake_response"])
def test_kernel_rejects_longer_shaping_payload(phantun_module, vm, name):
    params = {**PORT, "handshake_request": "req", name: "A" * (MAX_PARAM_CHARS + 1)}
    assert_rejected(vm, phantun_module.try_load(**params), error="No space left on device")


def test_replacement_protect_auto_config_logs_effective_window(phantun_module, dmesg):
    phantun_module.load(
        managed_local_ports=MANAGED_LOCAL_PORTS,
        replacement_protect_ms=0,
        replacement_quarantine_ms=7000,
        handshake_timeout_ms=800,
        handshake_retries=3,
    )
    assert dmesg.wait_for("replacement_protect_ms = 0 (auto effective 800)")
