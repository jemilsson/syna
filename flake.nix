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

    # ------------------------------------------------------------------
    # Trust-root sources (content-addressed via flake.lock).
    # See docs/trust-roots.md for provenance and refresh procedure.
    # ------------------------------------------------------------------

    # FIDO Alliance Metadata Service v3 -- a JWT enumerating per-AAGUID
    # attestation root certificates for FIDO2 authenticators.
    fido-mds3 = {
      url = "https://mds3.fidoalliance.org/";
      flake = false;
    };

    # GlobalSign Root CA - R3 (DER). Anchors the FIDO MDS3 JWT signing chain
    # (mds.fidoalliance.org -> GlobalSign EV CA G3 -> GlobalSign R3).
    fido-mds-root = {
      url = "https://secure.globalsign.com/cacert/root-r3.crt";
      flake = false;
    };

    # Yubico PIV attestation root CA. Stable, signed by Yubico.
    yubico-piv-root = {
      url = "https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem";
      flake = false;
    };

    # Yubico FIDO U2F device attestation CA bundle.
    yubico-fido-u2f-bundle = {
      url = "https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt";
      flake = false;
    };

    # Apple App Attestation Root CA. Used for App Attest / SE-backed keys.
    apple-app-attestation-root = {
      url = "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem";
      flake = false;
    };

    # NOTE: TPM EK vendor roots (Infineon, AMD, Intel, STM, Nuvoton) are NOT
    # bundled. Each vendor publishes per-batch manufacturer CAs without a
    # single unified root, and AMD/Intel canonical URLs return 4xx as of the
    # branch date. TPM EK chains continue to require user-supplied roots via
    # `--roots-dir`. See docs/trust-roots.md "TPM EK roots".
  };

  outputs = { self, nixpkgs, flake-utils, crane, fenix, ... }@inputs:
    let
      moduleFile = ./nix/modules/enforce-privileged-ssh.nix;

      perSystem = flake-utils.lib.eachDefaultSystem (system:
        let
          pkgs = import nixpkgs { inherit system; };
          # Honor rust-toolchain.toml so cargo-driven local builds and
          # nix-driven CI builds agree on the rustc/clippy version. Without
          # this `fenix.stable` would track latest stable, drifting ahead
          # of rust-toolchain.toml and surfacing newer clippy lints in CI
          # that the local invocation does not see.
          rustToolchain = fenix.packages.${system}.fromToolchainFile {
            file = ./rust-toolchain.toml;
            sha256 = "sha256-Qxt8XAuaUR2OMdKbN4u8dBJOhSHxS+uS06Wl9+flVEk=";
          };
          craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;

          # ----------------------------------------------------------
          # Trust-roots derivation. Verifies the MDS3 JWT signature
          # against the GlobalSign R3 anchor, extracts per-AAGUID
          # attestation roots, and assembles a single tree consumed by
          # the Rust build.
          # ----------------------------------------------------------
          extractMds3 = ./nix/extract-mds3.py;
          pythonEnv = pkgs.python3.withPackages (p: [ p.cryptography ]);

          trustRoots = pkgs.runCommand "kav-trust-roots"
            {
              nativeBuildInputs = [ pythonEnv pkgs.openssl pkgs.coreutils pkgs.gawk ];
            } ''
            set -euo pipefail
            mkdir -p $out/{piv,fido,tpm-ek,apple}

            # 1. Yubico PIV root.
            install -m 0444 ${inputs.yubico-piv-root} \
              $out/piv/yubico-piv-ca-1.pem
            openssl x509 -in $out/piv/yubico-piv-ca-1.pem -noout -subject

            # 2. Yubico FIDO U2F bundle (multi-PEM). The published file has a
            # leading text banner; extract only the PEM blocks.
            awk '/-----BEGIN CERTIFICATE-----/{p=1} p; /-----END CERTIFICATE-----/{p=0}' \
              ${inputs.yubico-fido-u2f-bundle} > $out/fido/yubico-fido-u2f-ca-1.pem
            test -s $out/fido/yubico-fido-u2f-ca-1.pem

            # 3. Apple App Attestation root.
            install -m 0444 ${inputs.apple-app-attestation-root} \
              $out/apple/app-attestation-root.pem
            openssl x509 -in $out/apple/app-attestation-root.pem -noout -subject

            # 4. FIDO MDS3 -- verify JWT signature, then extract per-AAGUID
            # attestation root certificates. Failure here MUST fail the build;
            # there is no unverified-blob fallback.
            python3 ${extractMds3} \
              ${inputs.fido-mds3} \
              ${inputs.fido-mds-root} \
              $out/fido

            # 5. Top-level manifest aggregating provenance.
            cat > $out/manifest.json <<'EOF'
            {
              "generated_by": "kav-trust-roots",
              "fido_mds_root_url": "https://secure.globalsign.com/cacert/root-r3.crt",
              "fido_mds3_url": "https://mds3.fidoalliance.org/",
              "yubico_piv_url": "https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem",
              "yubico_fido_u2f_url": "https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt",
              "apple_app_attestation_url": "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem"
            }
            EOF
          '';

          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let baseName = baseNameOf (toString path); in
              (craneLib.filterCargoSources path type)
              || baseName == "build.rs"
              || (pkgs.lib.hasInfix "/roots-snapshot/" (toString path))
              || baseName == "roots-snapshot";
          };

          commonArgs = {
            inherit src;
            strictDeps = true;
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ ];
            # Feed the Nix-built trust roots to build.rs via env var.
            KAV_TRUST_ROOTS_DIR = "${trustRoots}";
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          kav = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
          });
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
          packages.trustRoots = trustRoots;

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
              pythonEnv
            ];
            KAV_TRUST_ROOTS_DIR = "${trustRoots}";
          };
        });
    in
    perSystem // {
      nixosModules.default = moduleFile;
      nixosModules.enforcePrivilegedSsh = moduleFile;
    };
}
