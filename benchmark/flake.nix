{
  description = "Benchmark of phantun-dkms against other UDP to fake-TCP tunnels";

  # Separate from the main flake, so that benchmarked versions can move without
  # touching the module's build and test environment.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      lib = pkgs.lib;

      mimic = pkgs.callPackage ./nix/mimic.nix { };

      # Same sources as upstream's udp2raw_amd64_hw_aes release binary. The
      # default build only has software AES.
      udp2raw = pkgs.udp2raw.overrideAttrs (old: {
        preBuild = (old.preBuild or "") + ''
          makeFlagsArray+=('SOURCES=$(SOURCES_AES_ACC) lib/aes_acc/asm/x64.S')
        '';
      });
    in
    {
      packages.${system} = {
        inherit mimic udp2raw;
        inherit (pkgs) phantun;
      };

      # The guest shares the host's store, so these tools serve both sides of the
      # VM boundary, as in the main flake's dev shell.
      devShells.${system}.default = pkgs.mkShell {
        # Kbuild chooses its own hardening flags.
        hardeningDisable = [ "all" ];

        packages = with pkgs; [
          # Module build, on the host and by DKMS in the guest
          autoconf
          automake
          kmod
          libtool
          pahole
          (callPackage ../nix/dkms.nix { })

          # Driver. python3 goes first: virtme-ng also propagates one, without packages.
          (python3.withPackages (ps: [ ps.pytest ]))
          (callPackage ../nix/virtme-ng.nix { })
          openssh

          # Used in the guest
          ethtool
          iperf3
          iproute2
          iputils
          nftables
          nix-ld
          perf
          util-linux
          wireguard-tools

          # Compared tunnels
          mimic
          phantun
          udp2raw
        ];

        # Recorded in the report.
        env.BENCHMARK_VERSIONS = builtins.toJSON {
          iperf3 = lib.getVersion pkgs.iperf3;
          mimic = "${mimic.version} (${builtins.substring 0 7 mimic.src.rev})";
          phantun = lib.getVersion pkgs.phantun;
          udp2raw = lib.getVersion udp2raw;
        };
      };
    };
}
