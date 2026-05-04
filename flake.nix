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
        in {
          packages.default = kav;
          packages.key-attestation-verifier = kav;

          checks = {
            inherit kav;
            kav-clippy = craneLib.cargoClippy (commonArgs // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings";
            });
            kav-fmt = craneLib.cargoFmt { inherit src; };
            kav-test = craneLib.cargoTest (commonArgs // {
              inherit cargoArtifacts;
            });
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
      nixosModules.default = ./nix/modules/enforce-privileged-ssh.nix;
      nixosModules.enforcePrivilegedSsh = ./nix/modules/enforce-privileged-ssh.nix;
    };
}
