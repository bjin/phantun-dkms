{
  lib,
  fetchFromGitHub,
  replaceVars,
  python3Packages,
  pkgsStatic,
  file,
  kmod,
  openssh,
  qemu_kvm,
  virtiofsd,
  zstd,
}:

python3Packages.buildPythonApplication {
  pname = "virtme-ng";
  # v1.42 does not load the vsock transport from the initramfs, which `vng --ssh`
  # needs in NixOS guests: they have neither udevd in PATH nor /sbin/modprobe.
  version = "1.42-unstable-2026-12-11";
  pyproject = true;

  src = fetchFromGitHub {
    owner = "arighi";
    repo = "virtme-ng";
    rev = "9137d929e468e0838dc9cbc0ffb84b03fa554c42";
    hash = "sha256-u7yeuxaXK+YYLbmaCV94mRHP+xTSZeyLX8lVp/9fcEw=";
  };

  patches = [ (replaceVars ./virtme-ng-nixos.patch { inherit openssh; }) ];

  # The guest scripts start before PATH can resolve `env bash`.
  postPatch = ''
    patchShebangs virtme/guest
  '';

  # Use the static version instead of `git describe`.
  env.VNG_PACKAGE = "1";

  build-system = with python3Packages; [
    argparse-manpage
    setuptools
  ];

  dependencies = with python3Packages; [
    argcomplete
    requests
  ];

  makeWrapperArgs = [
    "--prefix"
    "PATH"
    ":"
    (lib.makeBinPath [
      file
      kmod
      openssh
      pkgsStatic.busybox # runs in the initramfs, without any libraries
      qemu_kvm
      virtiofsd
      zstd
    ])
  ];

  meta = {
    description = "Run kernels inside a virtualized snapshot of the live system";
    homepage = "https://github.com/arighi/virtme-ng";
    license = lib.licenses.gpl2Only;
    platforms = lib.platforms.linux;
    mainProgram = "vng";
  };
}
