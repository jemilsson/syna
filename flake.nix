{
  description = "key-attestation-verifier: hardware key attestation chain verifier";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    crane.url = "github:ipetkov/crane";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, flake-utils, crane, fenix, ... }:
    let
      moduleFile = ./nix/modules/enforce-privileged-ssh.nix;

      perSystem = flake-utils.lib.eachDefaultSystem (system:
        let
          pkgs = import nixpkgs { inherit system; };
          rustToolchain = fenix.packages.${system}.stable.toolchain;
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;

          src = craneLib.cleanCargoSource ./.;
          commonArgs = {
            inherit src;
            strictDeps = true;
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ ];
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          kav = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
          });
          # Build with the `test-stubs` Cargo feature so the NixOS integration
          # test can short-circuit verification via env vars. NEVER use this
          # binary on production systems.
          kavTest = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
            pname = "key-attestation-verifier-test-stubs";
            cargoExtraArgs = "--features test-stubs";
            doCheck = false;
          });

          nixosTest = pkgs.callPackage ./nix/tests/enforce-privileged-ssh.nix {
            kavTestPackage = kavTest;
            moduleFile = moduleFile;
            nixosTest = pkgs.testers.nixosTest;
          };
        in
        {
          packages.default = kav;
          packages.key-attestation-verifier = kav;
          packages.key-attestation-verifier-test-stubs = kavTest;

          checks =
            {
              inherit kav;
              kav-clippy = craneLib.cargoClippy (commonArgs // {
                inherit cargoArtifacts;
                cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings";
              });
              kav-fmt = craneLib.cargoFmt { inherit src; };
              kav-test = craneLib.cargoTest (commonArgs // {
                inherit cargoArtifacts;
              });
            }
            // pkgs.lib.optionalAttrs (system == "x86_64-linux" || system == "aarch64-linux") {
              enforce-privileged-ssh-test = nixosTest;
            };

          devShells.default = pkgs.mkShell {
            inputsFrom = [ kav ];
            packages = with pkgs; [
              rustToolchain
              pkg-config
              just
              yubikey-manager
              tpm2-tools
              openssh
              age
              age-plugin-yubikey
            ];
          };
        });
    in
    perSystem // {
      # `nixosModules.default` and `.enforcePrivilegedSsh` are the bare module.
      # Consumers are expected to set
      # `services.key-attestation-verifier.enforcePrivilegedSsh.package` to a
      # built `key-attestation-verifier` derivation (typically
      # `inputs.kav.packages.${system}.default`).
      nixosModules.default = moduleFile;
      nixosModules.enforcePrivilegedSsh = moduleFile;
    };
}
