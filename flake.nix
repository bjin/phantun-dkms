{
  description = "Phantun fake-TCP Linux kernel module";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        rec {
          phantun = pkgs.linuxPackages.callPackage ./nix/package.nix { };
          default = phantun;
        }
      );

      # Runs the virtme-ng/pytest suite on NixOS, see TESTING.md. The guest shares
      # the host's store, so these tools serve both sides of the VM boundary.
      devShells = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            # Kbuild chooses its own hardening flags.
            hardeningDisable = [ "all" ];

            packages = with pkgs; [
              # Module build, on the host and by DKMS in the guest
              autoconf
              automake
              kmod
              libtool
              pahole
              (callPackage ./nix/dkms.nix { })

              # Test driver, prepare-kernels.py and format.sh
              # python3 goes first: virtme-ng also propagates one, without packages.
              (python3.withPackages (ps: [
                ps.black
                ps.pytest
              ]))
              (callPackage ./nix/virtme-ng.nix { })
              clang-tools
              dpkg
              openssh

              # Used by the tests in the guest
              iproute2
              iputils
              nftables
              nix-ld
              util-linux
              wireguard-go
              wireguard-tools
            ];

            env = {
              # Ubuntu's linux-headers ship prebuilt kbuild tools (modpost, objtool,
              # ...) that need an FHS loader. The guest installs nix-ld as that
              # loader, so prepared kernels stay unmodified.
              NIX_LD = pkgs.stdenv.cc.bintools.dynamicLinker;
              NIX_LD_LIBRARY_PATH = lib.makeLibraryPath (
                with pkgs;
                [
                  elfutils
                  openssl
                  stdenv.cc.cc
                  zlib
                  zstd
                ]
              );
            };
          };
        }
      );

      nixosModules = rec {
        phantun = import ./nix/nixos-module.nix;
        default = phantun;
      };

      formatter = forAllSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        pkgs.writeShellApplication {
          name = "phantun-dkms-nixfmt";
          runtimeInputs = [ pkgs.nixfmt ];
          text = ''
            if [ "$#" -eq 0 ]; then
              set -- flake.nix nix/*.nix
            fi

            exec nixfmt "$@"
          '';
        }
      );
    };
}
