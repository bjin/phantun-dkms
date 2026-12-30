import fcntl
import hashlib
import pytest
import subprocess
import time
import os
import signal
import shlex
import shutil
import socket
import sys
import tempfile
from pathlib import Path
from datetime import datetime

import nixos
from helpers import require_runtime_ipv6_support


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


# Without these, most of the suite has nothing to run or to observe with.
REQUIRED_GUEST_TOOLS = ("ip", "modprobe", "nft", "python3", "tc")


def pick_ssh_port():
    # virtme-ng uses the number as the VM's vsock CID, or as a localhost TCP port
    # where vsock is unavailable. Its fixed default lets only one VM run per host.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


class VM:
    def __init__(self, kernel_set_str, session_log_dir):
        self.kernel_set_str = kernel_set_str
        # Each VM of a multi-kernel run keeps its own logs.
        self.log_dir = Path(session_log_dir) / kernel_set_str
        self.log_dir.mkdir()
        self.proc = None
        self.dmesg_proc = None
        self.base_ssh_cmd = []
        self.temp_dir = None
        self.kernel_ver = None
        self.guest_env = nixos.guest_env()

    def run(self, cmd, check=True, timeout=300, **kwargs):
        if isinstance(cmd, list):
            cmd_str = " ".join(shlex.quote(c) for c in cmd)
        else:
            cmd_str = cmd

        ssh_cmd = self.base_ssh_cmd + [f"{self.guest_env}bash -c {shlex.quote(cmd_str)}"]
        res = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        if check and res.returncode != 0:
            print(f"SSH command failed: {ssh_cmd}")
            print(f"stdout: {res.stdout}")
            print(f"stderr: {res.stderr}")
            res.check_returncode()
        return res

    def start(self):
        guest_bootstrap = Path(__file__).resolve().parent / "guest" / "bootstrap.py"
        ssh_port = pick_ssh_port()
        cmd = [
            "vng",
            "--ssh",
            ssh_port,
            "--user",
            "root",
            # On vng's default microvm machine, a virtio-mmio interrupt can stay
            # pending in QEMU's userspace IOAPIC (seen with 11.1.3). SSH runs
            # over vsock, so it then hangs until another device interrupts.
            "--disable-microvm",
            # vng defaults to 1G and one vCPU per host CPU. With >= 6 vCPUs the
            # DKMS build compiles all six units at once (~200 MiB per cc1), so
            # 1G OOM-kills it.
            "--memory",
            "4G",
            "--exec",
            f"{shlex.quote(sys.executable)} {shlex.quote(str(guest_bootstrap))} && exec sleep 3600",
        ]

        self.ubuntu_kernel_dir = None

        if self.kernel_set_str == "host":
            self.kernel_ver = subprocess.run(["uname", "-r"], capture_output=True, text=True, check=True).stdout.strip()
            if nixos.ON_NIXOS:
                self.temp_dir = tempfile.mkdtemp(prefix="phantun-host-kernel-")
                vmlinuz, compiler_path = nixos.link_host_kernel(self.kernel_ver, Path(self.temp_dir))
                self.guest_env = nixos.guest_env(*compiler_path)
                cmd.extend(["-r", str(vmlinuz)])
            else:
                # Default to host kernel by using -r without argument
                cmd.extend(["-r"])
        else:
            # Assume it is a pre-extracted ubuntu kernel
            self.kernel_ver = self.kernel_set_str
            project_root = Path(__file__).parent.parent
            kernels_dir = project_root / "kernels" / self.kernel_ver

            if not kernels_dir.exists() or not (kernels_dir / ".extracted").exists():
                pytest.exit(
                    f"Kernel {self.kernel_ver} not found or not extracted in {kernels_dir}. Please run ./prepare-kernels.py {self.kernel_ver} first."
                )

            self.ubuntu_kernel_dir = kernels_dir
            vmlinuz_paths = list(kernels_dir.glob("boot/vmlinuz-*"))
            if not vmlinuz_paths:
                raise Exception(f"No vmlinuz found in {kernels_dir}")

            vmlinuz = vmlinuz_paths[0]
            # Override kernel_ver with the actual full version string from vmlinuz
            self.kernel_ver = vmlinuz.name.replace("vmlinuz-", "")
            cmd.extend(["-r", str(vmlinuz)])

            # Map host kernel modules directory to guest with a COW overlay so DKMS can install into updates/ without modifying host cache
            host_mod_dir = str(self.ubuntu_kernel_dir / "lib" / "modules" / self.kernel_ver)
            cmd.append(f"--overlay-rwdir=/lib/modules/{self.kernel_ver}={host_mod_dir}")

        vng_log_path = self.log_dir / "vng.log"
        self.vng_log = open(vng_log_path, "w")
        # Keep virtme-ng and OpenSSH socket paths short even when TMPDIR points
        # at a long nested CI work directory.
        runtime_tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
        if len(str(runtime_tmpdir / "virtme-ng-sock")) > 80:
            runtime_tmpdir = Path("/tmp")

        runtime_env = os.environ.copy()
        runtime_env["TMPDIR"] = str(runtime_tmpdir)

        self.proc = subprocess.Popen(
            cmd,
            stdout=self.vng_log,
            stderr=subprocess.STDOUT,
            preexec_fn=os.setsid,
            env=runtime_env,
        )

        # Get SSH cmd
        res = subprocess.run(
            ["vng", "--ssh-client", ssh_port, "--dry-run"],
            capture_output=True,
            text=True,
            env=runtime_env,
        )
        if res.returncode != 0:
            raise Exception(f"Failed to get ssh client command: {res.stderr}")
        full_ssh_cmd = shlex.split(res.stdout.strip())
        if "--" in full_ssh_cmd:
            self.base_ssh_cmd = full_ssh_cmd[: full_ssh_cmd.index("--")]
        else:
            self.base_ssh_cmd = full_ssh_cmd
        try:
            l_index = self.base_ssh_cmd.index("-l")
            self.base_ssh_cmd[l_index + 1] = "root"
        except ValueError:
            self.base_ssh_cmd.extend(["-l", "root"])

        control_socket_hash = hashlib.sha256(f"{self.log_dir}:{self.kernel_ver}:{id(self)}".encode())
        control_socket_name = f"pht-ssh-{control_socket_hash.hexdigest()[:16]}"
        # Use the same socket-safe temp base for OpenSSH control sockets.
        control_socket_dir = runtime_tmpdir

        self.control_socket = control_socket_dir / control_socket_name
        self.base_ssh_cmd[1:1] = [
            "-o",
            "ControlMaster=auto",
            "-o",
            f"ControlPath={self.control_socket}",
            "-o",
            "ControlPersist=2m",
        ]

        # Wait for SSH
        success = False
        for _ in range(60):
            time.sleep(1)
            try:
                res = self.run(["uname", "-a"], check=False)
                if res.returncode == 0:
                    success = True
                    break
            except Exception:
                pass
            if self.proc.poll() is not None:
                self.vng_log.close()
                raise Exception(f"vng process died prematurely. Log: {vng_log_path.read_text()}")

        if not success:
            raise Exception("Timeout waiting for vng SSH to be available")

        if nixos.ON_NIXOS:
            nixos.prepare_guest(self)

        missing = [tool for tool in REQUIRED_GUEST_TOOLS if self.run(f"command -v {tool}", check=False).returncode]
        if missing:
            pytest.exit(f"Commands missing in the test VM: {', '.join(missing)}", returncode=1)

        if self.ubuntu_kernel_dir:
            self.run(["depmod", "-a", self.kernel_ver])

            gcc_target = self.run("command -v gcc").stdout.strip()
            for v in [16, 15, 14, 13]:
                if self.run(f"test -x /usr/bin/gcc-{v}", check=False).returncode == 0:
                    gcc_target = f"/usr/bin/gcc-{v}"
                    break

            # Symlink compilers that Ubuntu kernel Makefile might explicitly ask for
            for ver in [12, 13, 14, 15, 16]:
                self.run(f"test -e /usr/bin/gcc-{ver} || ln -sf {gcc_target} /usr/bin/gcc-{ver}", check=False)
                self.run(
                    f"test -e /usr/bin/x86_64-linux-gnu-gcc-{ver} || ln -sf {gcc_target} /usr/bin/x86_64-linux-gnu-gcc-{ver}",
                    check=False,
                )

        # Start dmesg collector
        self.dmesg_file_path = self.log_dir / "dmesg.log"
        self.dmesg_file = open(self.dmesg_file_path, "w")
        self.dmesg_proc = subprocess.Popen(
            self.base_ssh_cmd + [f"{self.guest_env}dmesg -w"],
            stdout=self.dmesg_file,
            stderr=subprocess.STDOUT,
        )
        time.sleep(1)

    def stop(self):
        if self.dmesg_proc:
            self.dmesg_proc.terminate()
            self.dmesg_proc.wait()
            self.dmesg_file.close()

        if hasattr(self, "control_socket") and self.control_socket.exists():
            subprocess.run(self.base_ssh_cmd + ["-O", "exit"], check=False, capture_output=True)

        if hasattr(self, "vng_log") and not self.vng_log.closed:
            self.vng_log.close()
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait()

        if self.temp_dir and os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)


@pytest.fixture(scope="session")
def session_log_dir():
    tmp_base = os.environ.get("TMPDIR", "/tmp")
    base_dir = Path(tmp_base) / "phantun-test-logs"
    # The PID separates sessions that start within the same second.
    log_dir = base_dir / f"{datetime.now():%Y%m%d_%H%M%S}_{os.getpid()}"
    log_dir.mkdir(parents=True)
    return log_dir


class DmesgMonitor:
    def __init__(self, dmesg_file_path):
        self.dmesg_file_path = dmesg_file_path
        # Record starting offset
        if self.dmesg_file_path.exists():
            with open(self.dmesg_file_path, "r") as f:
                f.seek(0, 2)
                self.offset = f.tell()
        else:
            self.offset = 0
        self.pending_lines = []

    def get_new_lines(self):
        if not self.dmesg_file_path.exists():
            return []
        with open(self.dmesg_file_path, "r") as f:
            f.seek(self.offset)
            lines = f.read().splitlines()
            self.offset = f.tell()  # advance offset so we only read new lines each time
            return lines

    def clear(self):
        self.pending_lines = []

    def wait_for(self, substr, timeout=5):
        start_time = time.time()
        while time.time() - start_time < timeout:
            self.pending_lines.extend(self.get_new_lines())

            for i, line in enumerate(self.pending_lines):
                if substr in line:
                    del self.pending_lines[0:i]
                    return True

            time.sleep(0.5)
        return False


@pytest.fixture(scope="function")
def dmesg(vm):
    return DmesgMonitor(vm.dmesg_file_path)


@pytest.fixture(scope="session")
def project_info():
    test_dir = Path(__file__).parent
    proj_root = test_dir.parent
    dkms_conf = proj_root / "dkms.conf"

    version = "unknown"
    if dkms_conf.exists():
        for line in dkms_conf.read_text().splitlines():
            if line.startswith("PACKAGE_VERSION="):
                version = line.split("=")[1].strip('"').strip("'")
                break

    # Prepare tarball BEFORE VM starts because of COW filesystem. Concurrent
    # sessions share the output file, so let only one of them write it.
    with open(proj_root / "Makefile") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        subprocess.run(["make", "dkms"], cwd=proj_root, check=True)
    tar_path = proj_root / f"phantun-dkms_{version}.tar.gz"

    return {"root": proj_root, "version": version, "tar_path": tar_path}


@pytest.fixture(scope="session")
def vm(request, session_log_dir):
    kernel_set_str = request.param
    vm_instance = VM(kernel_set_str, session_log_dir)
    try:
        vm_instance.start()
        yield vm_instance
    finally:
        vm_instance.stop()


class PhantunModule:
    def __init__(self, vm, project_info):
        self.vm = vm
        self.version = project_info["version"]
        self.root = project_info["root"]
        self.tar_path = project_info["tar_path"]
        self.dkms_name = f"phantun/{self.version}"
        self.mod_name = "phantun"

    def install(self):
        dkms_src = f"/usr/src/phantun-{self.version}"
        self.vm.run(f"mkdir -p {dkms_src} && tar xzf {self.tar_path} -C {dkms_src}")

        # Clean up existing entry if present (e.g. from host or failed run)
        self.vm.run(["dkms", "remove", self.dkms_name, "--all"], check=False)
        self.vm.run(["dkms", "add", self.dkms_name])
        try:
            self.vm.run(["dkms", "build", self.dkms_name])
        except subprocess.CalledProcessError:
            res_log = self.vm.run(
                f"cat /var/lib/dkms/{self.dkms_name}/build/make.log || true",
                check=False,
            )
            res_config_log = self.vm.run(
                f"cat /var/lib/dkms/{self.dkms_name}/build/config.log || true",
                check=False,
            )
            print("MAKE.LOG:\n", res_log.stdout)
            print("CONFIG.LOG:\n", res_config_log.stdout)
            raise
        self.vm.run(["dkms", "install", self.dkms_name])

    def uninstall(self):
        self.unload()
        self.vm.run(["dkms", "remove", self.dkms_name, "--all"], check=False)

    def load(self, **kwargs):
        self.unload()
        opts = [f"{k}={v}" for k, v in kwargs.items()]
        opts_str = " ".join(opts)

        if opts_str:
            self.vm.run(f"echo 'options {self.mod_name} {opts_str}' > /etc/modprobe.d/phantun.conf")
        else:
            self.vm.run(["rm", "-f", "/etc/modprobe.d/phantun.conf"])

        self.vm.run(["modprobe", "-v", self.mod_name])

    def unload(self):
        # If unloading fails, the next modprobe is a no-op that succeeds, and the
        # following test would run with this test's parameters.
        self.vm.run(f"test ! -d /sys/module/{self.mod_name} || modprobe -r {self.mod_name}")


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
