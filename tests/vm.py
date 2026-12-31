"""The test VM and the module inside it, shared by the pytest suite and benchmark/."""

import fcntl
import hashlib
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

import nixos
from guest_agent import GuestAgent

# Without these, most of the suite has nothing to run or to observe with.
REQUIRED_GUEST_TOOLS = ("ip", "modprobe", "nft", "python3", "tc")


def pick_ssh_port():
    # virtme-ng uses the number as the VM's vsock CID, or as a localhost TCP port
    # where vsock is unavailable. Its fixed default lets only one VM run per host.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


class VM:
    def __init__(self, kernel_set_str, session_log_dir, host_cpus=None, vng_args=(), lifetime_sec=3600):
        """With host_cpus, the guest gets one vCPU per listed host CPU, pinned to it."""
        self.kernel_set_str = kernel_set_str
        self.host_cpus = host_cpus
        self.vng_args = vng_args
        # Bounds how long a VM can outlive a session that was killed.
        self.lifetime_sec = lifetime_sec
        # Each VM of a multi-kernel run keeps its own logs. Options that reorder
        # tests, such as --failed-first, can start the same kernel twice.
        self.log_dir = Path(session_log_dir) / kernel_set_str
        self.log_dir.mkdir(exist_ok=True)
        self.proc = None
        self.dmesg_proc = None
        self.base_ssh_cmd = []
        self.temp_dir = None
        self.kernel_ver = None
        self.guest_env = nixos.guest_env()
        self._agent = None
        # Host-side clients of commands that spawn_guest_command() started.
        self.spawned = []

    @property
    def agent(self):
        # After a timeout the agent is gone; that must not fail the next tests.
        if self._agent is None or self._agent.proc.poll() is not None:
            self._agent = GuestAgent(self)
        return self._agent

    def reset_guest(self, log):
        """Remove what a test left behind: processes, sockets, namespaces, and the module."""
        for process in self.spawned:
            if process.poll() is None:
                process.kill()
            process.wait()
        self.spawned.clear()
        try:
            self.agent.call("reset", keep=log.id)
        finally:
            self.run("ip netns list | cut -d' ' -f1 | xargs -r -n1 ip netns del")
            self.run("test ! -d /sys/module/phantun || modprobe -r phantun")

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
            f"{shlex.quote(sys.executable)} {shlex.quote(str(guest_bootstrap))} && exec sleep {self.lifetime_sec}",
        ]
        if self.host_cpus:
            cmd += ["--cpus", str(len(self.host_cpus)), "--pin", ",".join(map(str, self.host_cpus))]
        cmd += self.vng_args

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
        self.vng_log = open(vng_log_path, "a")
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
        self.dmesg_file = open(self.dmesg_file_path, "a")
        self.dmesg_proc = subprocess.Popen(
            self.base_ssh_cmd + [f"{self.guest_env}dmesg -w"],
            stdout=self.dmesg_file,
            stderr=subprocess.STDOUT,
        )
        time.sleep(1)

    def stop(self):
        if self._agent:
            self._agent.close()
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


# Messages with which the kernel reports a bug, plus anything that names a module
# symbol but was not logged by the module. Lockup and stall watchdogs are left out:
# they also fire when a busy CI host starves the VM, and a real lockup makes the
# test time out.
KERNEL_PROBLEM = re.compile(
    r"\bBUG\b(?!: (soft|workqueue) lockup)|WARNING:|Oops|UBSAN|general protection|Kernel panic"
    r"|page allocation failure|unregister_netdevice: waiting|hw csum failure|Dead loop on virtual device"
    r"|\[phantun\]"
)


def kernel_problems(lines):
    return [line for line in lines if KERNEL_PROBLEM.search(line) and not line.startswith("phantun: ")]


def build_dkms_tarball(proj_root=Path(__file__).resolve().parent.parent):
    """Package a source tree for DKMS, by default the worktree.

    Call it before the VM starts, because of its COW filesystem.
    """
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
        """Reload the module. A parameter that is None is left at its default."""
        self.try_load(**kwargs).check_returncode()

    def try_load(self, **kwargs):
        """Like load(), but return the result of modprobe instead of raising."""
        self.unload()
        opts = " ".join(f"{k}={v}" for k, v in kwargs.items() if v is not None)
        self.vm.run(f"echo {shlex.quote(f'options {self.mod_name} {opts}')} > /etc/modprobe.d/phantun.conf")
        return self.vm.run(["modprobe", "-v", self.mod_name], check=False)

    def unload(self):
        # If unloading fails, the next modprobe is a no-op that succeeds, and the
        # following test would run with this test's parameters.
        self.vm.run(f"test ! -d /sys/module/{self.mod_name} || modprobe -r {self.mod_name}")
