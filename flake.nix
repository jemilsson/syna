{
  description = "syna: hardware key attestation chain verifier";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    flake-utils.url = "github:numtide/flake-utils";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # ------------------------------------------------------------------
    # Trust-root sources are NOT flake inputs.
    #
    # Multiple upstreams (TrustedTpm.cab, fido-mds3) republish content
    # under stable URLs without bumping any version metadata, breaking
    # locked NAR hashes and forcing surprise lock updates with no
    # reviewable diff. Instead, all trust roots live in `trust-anchors/`
    # checked into the repo, refreshed periodically by the operator via
    # `scripts/refresh-roots.sh`. The flake build is hermetic against
    # that in-repo tree.
    #
    # See docs/trust-roots.md for provenance and refresh procedure.
    # ------------------------------------------------------------------
  };

  outputs = { self, nixpkgs, flake-utils, fenix, ... }:
    let
      perSystem = flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (system:
        let
          pkgs = import nixpkgs { inherit system; };
          # Honor rust-toolchain.toml so cargo-driven local builds and
          # nix-driven CI builds agree on the rustc/clippy version.
          rustToolchain = fenix.packages.${system}.fromToolchainFile {
            file = ./rust-toolchain.toml;
            sha256 = "sha256-Qxt8XAuaUR2OMdKbN4u8dBJOhSHxS+uS06Wl9+flVEk=";
          };
          buildRustCrateForPkgs = pkgs: pkgs.buildRustCrate.override {
            rustc = rustToolchain;
            cargo = rustToolchain;
          };

          # Python env retained for the devShell (refresh-roots.sh and
          # extract-mds3.py both need `cryptography`). Not used by the
          # build itself any longer.
          pythonEnv = pkgs.python3.withPackages (p: [ p.cryptography ]);

          trustAnchorsSrc = ./trust-anchors;

          # ----------------------------------------------------------
          # Trust-roots derivation. Now a thin copy + per-cert validate
          # over the in-tree `trust-anchors/`. No network, no IFD, no
          # cabextract. The shape it produces is the same one build.rs
          # has always consumed via SYNA_TRUST_ROOTS_DIR.
          # ----------------------------------------------------------
          trustRoots = pkgs.runCommand "syna-trust-roots"
            {
              nativeBuildInputs = [ pkgs.openssl pkgs.coreutils pkgs.gawk ];
              src = trustAnchorsSrc;
            } ''
            set -euo pipefail
            mkdir -p $out
            cp -rL --no-preserve=mode "$src"/. $out/

            # Validate every cert in every PEM file parses with openssl.
            # We deliberately use `openssl x509` rather than Python's
            # `cryptography` because the TPM EK bundle contains certs
            # that violate strict RFC 5280 (negative serials, malformed
            # issuer SETs); openssl accepts them, real verifiers do too,
            # and rejecting them here would be a false positive.
            total=0
            while IFS= read -r pem; do
              # Split into per-cert temp files and validate each.
              awk -v dir="$out" '
                /-----BEGIN CERTIFICATE-----/ { n++; out=dir "/.cert-" n ".pem"; printing=1 }
                printing { print > out }
                /-----END CERTIFICATE-----/ { close(out); printing=0 }
              ' "$pem"
              count=0
              for cert in $out/.cert-*.pem; do
                [ -e "$cert" ] || continue
                openssl x509 -in "$cert" -noout 2>/dev/null \
                  || { echo "invalid cert in $pem"; exit 1; }
                count=$((count+1))
                rm -f "$cert"
              done
              if [ "$count" -eq 0 ]; then
                echo "no certs in $pem"; exit 1
              fi
              total=$((total + count))
            done < <(find $out -type f -name '*.pem')
            echo "trustRoots: validated $total certs"

            # Tripwires matching the previous Nix-driven build so a
            # silent regression in the snapshot fails closed.
            tpm_n=$(awk '/-----BEGIN CERTIFICATE-----/{n++}END{print n+0}' \
              $out/tpm-ek/roots.pem)
            test "$tpm_n" -ge 40
            android_n=$(awk '/-----BEGIN CERTIFICATE-----/{n++}END{print n+0}' \
              $out/android-key/google-attestation-roots.pem)
            test "$android_n" -ge 2
            # FIDO MDS3 per-AAGUID PEMs are named by description-slug
            # (no AAGUID prefix); the AAGUID lives in fido/manifest.json.
            mds3_n=$(awk 'BEGIN{n=0} /"path":/{n++} END{print n}' \
              $out/fido/manifest.json)
            test "$mds3_n" -ge 80
          '';

          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./build.rs
              ./src
              ./tests
              ./contrib
              ./trust-anchors
              ./nix/darwin
            ];
          };

          crateOverrides = pkgs.defaultCrateOverrides // {
            syna = _attrs: {
              inherit src;
              nativeBuildInputs = [ pkgs.pkg-config ];
              # Feed the validated trust roots to build.rs via env var.
              SYNA_TRUST_ROOTS_DIR = "${trustRoots}";
            };
          };

          cargoNix = pkgs.callPackage ./Cargo.nix {
            inherit buildRustCrateForPkgs;
            defaultCrateOverrides = crateOverrides;
          };
          cargoNixTestStubs = pkgs.callPackage ./Cargo.nix {
            inherit buildRustCrateForPkgs;
            defaultCrateOverrides = crateOverrides;
            rootFeatures = [ "default" "test-stubs" ];
          };

          syna = cargoNix.rootCrate.build;
          synaTest = cargoNixTestStubs.rootCrate.build;

          # Clippy wrapper substituting clippy-driver for rustc ONLY on the
          # root `syna` crate so all dependencies remain cached with rustc.
          clippyRustc = pkgs.writeShellScriptBin "rustc" ''
            exec ${rustToolchain}/bin/clippy-driver "$@"
          '';
          cargoNixAllFeatures = pkgs.callPackage ./Cargo.nix {
            inherit buildRustCrateForPkgs;
            defaultCrateOverrides = crateOverrides;
            rootFeatures = [ "default" "test-stubs" "real-fixtures" ];
          };
          synaClippyBase = (cargoNixAllFeatures.internal.builtRustCratesWithFeatures {
            packageId = "syna";
            features = [ "default" "test-stubs" "real-fixtures" ];
            buildRustCrateForPkgsFunc = pkgs: (buildRustCrateForPkgs pkgs).override {
              defaultCrateOverrides = crateOverrides;
            };
            runTests = true;
          }).crates.syna;
          synaClippy = synaClippyBase.override {
            rust = clippyRustc;
            buildTests = true;
            capLints = "forbid";
            extraRustcOpts = [ "-W" "clippy::all" "-D" "warnings" ];
            extraRustcOptsForBuildRs = [ "-W" "clippy::all" "-D" "warnings" ];
          };

          synaFmt = pkgs.runCommand "syna-fmt"
            {
              nativeBuildInputs = [ rustToolchain ];
              inherit src;
            } ''
            set -euo pipefail
            find "$src" -type f -name '*.rs' -print0 \
              | xargs -0 rustfmt --edition 2021 --check
            touch "$out"
          '';

          synaTestCheck = cargoNix.rootCrate.build.override {
            runTests = true;
          };

          synaSshTest = pkgs.callPackage ./nix/tests/syna-ssh.nix {
            synaTestPackage = synaTest;
            sshModule = ./nix/modules/ssh.nix;
            commonModule = ./nix/modules/_common.nix;
            nixosTest = pkgs.testers.nixosTest;
          };
          synaAgenixTest = pkgs.callPackage ./nix/tests/syna-agenix.nix {
            synaTestPackage = synaTest;
            sshModule = ./nix/modules/ssh.nix;
            agenixModule = ./nix/modules/agenix.nix;
            commonModule = ./nix/modules/_common.nix;
            nixosTest = pkgs.testers.nixosTest;
          };
        in
        {
          packages.default = syna;
          packages.syna = syna;
          packages.syna-test-stubs = synaTest;
          packages.trustRoots = trustRoots;

          checks =
            {
              inherit syna;
              syna-clippy = synaClippy;
              syna-fmt = synaFmt;
              syna-test = synaTestCheck;
            }
            // pkgs.lib.optionalAttrs (system == "x86_64-linux" || system == "aarch64-linux") {
              syna-ssh-test = synaSshTest;
              syna-agenix-test = synaAgenixTest;
            };

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              rustToolchain
              crate2nix
              pkg-config
              just
              yubikey-manager
              tpm2-tools
              openssh
              age
              age-plugin-yubikey
              pythonEnv
              cabextract
              curl
            ];
            SYNA_TRUST_ROOTS_DIR = "${trustRoots}";
          };
        });
    in
    let
      packageDefaultModule = { lib, pkgs, ... }: {
        services.syna.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      };
    in
    perSystem // {
      nixosModules._common = {
        imports = [
          ./nix/modules/_common.nix
          packageDefaultModule
        ];
      };
      nixosModules.ssh = {
        imports = [
          ./nix/modules/ssh.nix
          packageDefaultModule
        ];
      };
      nixosModules.agenix = {
        imports = [
          ./nix/modules/agenix.nix
          packageDefaultModule
        ];
      };
      nixosModules.default = {
        imports = [
          ./nix/modules/ssh.nix
          ./nix/modules/agenix.nix
          packageDefaultModule
        ];
      };
    };
}
