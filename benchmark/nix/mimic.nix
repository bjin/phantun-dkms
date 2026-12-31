{
  lib,
  stdenv,
  fetchFromGitHub,
  bpftools,
  clang,
  libbpf,
}:

# nixpkgs' `mimic` is an unrelated text-to-speech engine.
stdenv.mkDerivation {
  pname = "mimic-bpf";
  # Releases up to v0.7.2 need an out-of-tree kernel module. Development versions
  # do not, and Mimic's own published benchmark uses one of those as well.
  version = "0.7.2-unstable-2026-12-29";

  src = fetchFromGitHub {
    owner = "hack3ric";
    repo = "mimic";
    rev = "b3125fe75697be75b23dd6a13a4725d9bef4bbf0";
    hash = "sha256-mdn5zSG72mYJl7mZoDKUL4SEUFhUMxOJ5tM07S8TpsU=";
  };

  nativeBuildInputs = [ bpftools ];
  buildInputs = [ libbpf ];

  # The hardening flags do not exist for the BPF target.
  hardeningDisable = [ "all" ];

  makeFlags = [
    "MODE=release"
    "BPFTOOL=${lib.getExe' bpftools "bpftool"}"
    # Not in nativeBuildInputs, where it would also become the C compiler.
    "BPF_CC=${lib.getExe' clang "clang"}"
  ];
  buildFlags = [ "build" ];

  installPhase = ''
    runHook preInstall
    install -D -m 0755 out/mimic $out/bin/mimic
    runHook postInstall
  '';

  meta = {
    description = "eBPF UDP to TCP obfuscator";
    homepage = "https://github.com/hack3ric/mimic";
    license = lib.licenses.gpl2Only;
    platforms = lib.platforms.linux;
    mainProgram = "mimic";
  };
}
