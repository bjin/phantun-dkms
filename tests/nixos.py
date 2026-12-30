"""NixOS host support for the test VM, see "Running on NixOS" in TESTING.md."""

import os
import shlex
import subprocess
from pathlib import Path

import pytest

ON_NIXOS = Path("/etc/NIXOS").exists()


def guest_env(*path_prefix):
    """Shell prefix that gives guest commands the `nix develop` environment.

    The guest shares the host's /nix/store, so PATH entries stay valid there.
    Distro guests find their tools in FHS directories and need no prefix.
    """
    if "IN_NIX_SHELL" not in os.environ:
        return ""
    names = ("NIX_HARDENING_ENABLE", "NIX_LD", "NIX_LD_LIBRARY_PATH")
    env = {name: os.environ[name] for name in names if name in os.environ}
    env["PATH"] = ":".join([*path_prefix, os.environ["PATH"], "/usr/sbin:/usr/bin:/sbin:/bin"])
    # NixOS kmod prefers /run/{booted,current}-system, i.e. the host's modules
    # including an installed phantun.ko, over the tree DKMS installs into.
    env["MODULE_DIR"] = "/lib/modules"
    return "export " + " ".join(f"{name}={shlex.quote(value)}" for name, value in env.items()) + "; "


def link_host_kernel(kver, root):
    """Lay out the running NixOS kernel under root the way vng expects.

    vng looks for modules in lib/modules/<kver> next to boot/vmlinuz-<kver>.
    Returns the kernel image path and the PATH entries of its compiler.
    """
    for system in (Path("/run/booted-system"), Path("/run/current-system")):
        modules = system / "kernel-modules" / "lib" / "modules" / kver
        if modules.is_dir():
            break
    else:
        pytest.exit(f"No modules for host kernel {kver} in the booted or current NixOS system")
    image = (system / "kernel").resolve()

    def nix_store(*args):
        res = subprocess.run(["nix-store", *args], capture_output=True, text=True)
        if res.returncode != 0:
            pytest.exit(f"Cannot locate the build tree of host kernel {kver}, set KDIR to it: {res.stderr}")
        return res.stdout.split()

    kdir = os.environ.get("KDIR")
    compiler_path = []
    if not kdir:
        # The system profile only references the kernel image and modules. The
        # build tree is the "dev" output of the same derivation; fetch it from
        # the binary cache if needed. This never compiles a kernel.
        (deriver,) = nix_store("--query", "--deriver", str(image))
        (dev,) = nix_store("--query", "--binding", "dev", deriver)
        nix_store("--realise", dev)
        kdir = f"{dev}/lib/modules/{kver}/build"
        # Kconfig recorded the features of the compiler that built the kernel, so
        # its headers may not compile with an older one from the dev shell.
        compiler_path = [f"{ref}/bin" for ref in nix_store("--query", "--references", dev) if "-gcc-wrapper-" in ref]

    moddir = root / "lib" / "modules" / kver
    moddir.mkdir(parents=True)
    (moddir / "build").symlink_to(kdir)
    # Leave out updates/ and extra/, which may hold the host's phantun.ko, and
    # the indexes that cover them. vng runs depmod when modules.dep is missing.
    for name in ("kernel", "modules.builtin", "modules.builtin.modinfo", "modules.order"):
        (moddir / name).symlink_to(modules / name)

    vmlinuz = root / "boot" / f"vmlinuz-{kver}"
    vmlinuz.parent.mkdir()
    vmlinuz.symlink_to(image)
    return vmlinuz, compiler_path


def prepare_guest(vm):
    # Directories that a distro's dkms package creates.
    vm.run("mkdir -p /usr/src /var/lib/dkms")

    # The kernel autoloads modules (nft, tc, wg, ...) through /sbin/modprobe with
    # a minimal environment, and the prebuilt kbuild tools in Ubuntu's
    # linux-headers name an FHS loader. NixOS provides neither.
    modprobe = f'#!/bin/sh\n{vm.guest_env}exec modprobe "$@"\n'
    vm.run(
        f"mkdir -p /sbin && printf %s {shlex.quote(modprobe)} > /sbin/modprobe && chmod +x /sbin/modprobe"
        ' && ln -sf "$(command -v nix-ld)" /lib64/ld-linux-x86-64.so.2'
    )

    # The host's own phantun options must not leak into the tests.
    vm.run("sed -i '/^options phantun /d' /etc/modprobe.d/*.conf")
