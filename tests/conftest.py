import os
from datetime import datetime
from functools import partial
from pathlib import Path

import pytest

from endpoints import Endpoint, RawPeer, UdpSocket
from guest_agent import KernelLog
from helpers import (
    NS6_ADDR_A,
    NS6_ADDR_B,
    NS_A,
    NS_ADDR_A,
    NS_ADDR_B,
    NS_B,
    PORTS_A,
    PORTS_B,
    RAW_PEER_PORT,
    VETH_A,
    VETH_B,
    ensure_netns_topology,
    load_managed_module,
    require_runtime_ipv6_support,
    run_in_netns,
)
from vm import VM, PhantunModule, build_dkms_tarball, kernel_problems


def pytest_addoption(parser):
    parser.addoption(
        "--kernel",
        action="append",
        default=[],
        help="Kernel version to test (e.g. host or v6.19.1). Can be specified multiple times.",
    )
    parser.addoption(
        "--all-kernels",
        action="store_true",
        default=False,
        help="Test against all prepared kernels in the kernels/ directory.",
    )


def pytest_generate_tests(metafunc):
    if "vm" in metafunc.fixturenames:
        kernels = metafunc.config.getoption("kernel")
        all_kernels_flag = metafunc.config.getoption("all_kernels")

        if all_kernels_flag:
            project_root = Path(__file__).parent.parent
            kernels_root = project_root / "kernels"
            if kernels_root.exists():
                # Find all subdirectories that have an .extracted file
                for d in sorted(kernels_root.iterdir()):
                    if d.is_dir() and (d / ".extracted").exists():
                        if d.name not in kernels:
                            kernels.append(d.name)

        if not kernels:
            metafunc.parametrize("vm", ["host"], indirect=True, scope="session")
        else:
            metafunc.parametrize("vm", kernels, indirect=True, scope="session")


@pytest.fixture(scope="session")
def session_log_dir():
    tmp_base = os.environ.get("TMPDIR", "/tmp")
    base_dir = Path(tmp_base) / "phantun-test-logs"
    # The PID separates sessions that start within the same second.
    log_dir = base_dir / f"{datetime.now():%Y%m%d_%H%M%S}_{os.getpid()}"
    log_dir.mkdir(parents=True)
    return log_dir


@pytest.fixture(autouse=True)
def guest_state(vm):
    """Clean up the guest after each test, and fail the test if the kernel reported a problem.

    The module is unloaded before the log is checked, so that a problem in its
    teardown is attributed to the test that caused it.
    """
    log = KernelLog(vm)
    yield log
    vm.reset_guest(log)
    problems = kernel_problems(log.read())
    log.close()
    if problems:
        pytest.fail("the kernel reported problems:\n" + "\n".join(problems))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Attach the module's counters and the test's kernel log to a failure."""
    report = (yield).get_result()
    if not report.failed or "guest_state" not in getattr(item, "funcargs", {}):
        return
    try:
        counters = item.funcargs["vm"].agent.call("stats")
        log = item.funcargs["guest_state"].read()
    except (OSError, RuntimeError) as exc:
        report.sections.append(("guest state", f"unavailable: {exc}"))
        return
    report.sections.append(("nonzero module counters", "\n".join(f"{k} = {v}" for k, v in counters.items() if v)))
    report.sections.append(("kernel log during the test", "\n".join(log)))


@pytest.fixture
def dmesg(vm):
    return KernelLog(vm)


@pytest.fixture(scope="session")
def project_info():
    return build_dkms_tarball()


@pytest.fixture(scope="session")
def vm(request, session_log_dir):
    kernel_set_str = request.param
    vm_instance = VM(kernel_set_str, session_log_dir)
    try:
        vm_instance.start()
        yield vm_instance
    finally:
        vm_instance.stop()


@pytest.fixture(scope="session")
def phantun_module(vm, project_info):
    mod = PhantunModule(vm, project_info)
    try:
        mod.install()
        yield mod
    finally:
        mod.uninstall()


@pytest.fixture
def ipv6_runtime(phantun_module):
    # Request via @pytest.mark.usefixtures("ipv6_runtime") on tests that need
    # this module build to load with ip_families=ipv6.
    require_runtime_ipv6_support(phantun_module)


@pytest.fixture
def module_link(phantun_module, vm):
    """Return a function that loads the module and connects two managed UDP sockets.

    It returns the sockets in NS_A and NS_B, with a module endpoint on both sides.
    """

    def connect(**module_options):
        load_managed_module(phantun_module, **module_options)
        ensure_netns_topology(vm)
        a = Endpoint(NS_A, VETH_A, NS_ADDR_A, PORTS_A[0])
        b = Endpoint(NS_B, VETH_B, NS_ADDR_B, PORTS_B[0])
        return UdpSocket(vm, a, b), UdpSocket(vm, b, a)

    return connect


@pytest.fixture
def raw_link(phantun_module, vm):
    """Return a function that loads the module and connects it to a scripted peer.

    It returns (app, peer): a UDP application socket on a managed port in NS_A, and
    a RawPeer in NS_B on an unmanaged port. Handshake and keepalive timers are long
    by default, so that the module only sends what the test provokes. The module's
    link does not take GSO skbs, so that the peer sees what a wire would carry.
    """

    def connect(ipv6=False, tx_queues=1, **module_options):
        load_managed_module(
            phantun_module, **{"handshake_timeout_ms": 30000, "keepalive_interval_sec": 600, **module_options}
        )
        ensure_netns_topology(vm, with_ipv6=ipv6, tx_queues=tx_queues)
        run_in_netns(vm, NS_A, ["ip", "link", "set", VETH_A, "gso_max_segs", "1"])
        module = Endpoint(NS_A, VETH_A, NS6_ADDR_A if ipv6 else NS_ADDR_A, PORTS_A[0])
        remote = Endpoint(NS_B, VETH_B, NS6_ADDR_B if ipv6 else NS_ADDR_B, RAW_PEER_PORT)
        return UdpSocket(vm, module, remote), RawPeer(vm, remote, module)

    return connect


@pytest.fixture(params=["ipv4", "ipv6"])
def family_link(raw_link, request):
    """raw_link in each address family, for behavior that depends on packet parsing or flow lookup."""
    ipv6 = request.param == "ipv6"
    if ipv6:
        request.getfixturevalue("ipv6_runtime")
    return partial(raw_link, ipv6)
