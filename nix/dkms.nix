{
  lib,
  stdenvNoCC,
  fetchFromGitHub,
}:

# Only meant for the dev shell: dkms finds make, gcc, kmod, etc. in PATH.
stdenvNoCC.mkDerivation (finalAttrs: {
  pname = "dkms";
  version = "3.5.3";

  src = fetchFromGitHub {
    owner = "dkms-project";
    repo = "dkms";
    tag = "v${finalAttrs.version}";
    hash = "sha256-YgMmAPQNcVEXFaOem1k6pDlF1uOcUoT5ZkyBCCrj0bk=";
  };

  buildFlags = [ "dkms" ];

  # The install target also writes to /etc and /var.
  installPhase = ''
    runHook preInstall
    install -D -m 0755 dkms $out/bin/dkms
    runHook postInstall
  '';

  meta = {
    description = "Dynamic Kernel Module Support";
    homepage = "https://github.com/dkms-project/dkms";
    license = lib.licenses.gpl2Plus;
    platforms = lib.platforms.linux;
    mainProgram = "dkms";
  };
})
