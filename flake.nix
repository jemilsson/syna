{
  description = "syna: hardware key attestation chain verifier";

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

    # Google Android Hardware Attestation roots. The canonical source is
    # the developer.android.com page which embeds the PEMs in HTML; we
    # cannot pull a stable single-file URL from Google for these. Refresh
    # via `scripts/refresh-roots.sh` (extracts the PEM blocks from the
    # rendered HTML) and commit the result into roots-snapshot/android-key/.
    # No flake input here: flake builds read from roots-snapshot/.

    # TPM EK vendor roots, sourced from Microsoft's TrustedTpm.cab -- the
    # de-facto unified bundle Windows uses for TPM EK verification. Contains
    # roots and intermediates from AMD, Atmel, Infineon, Intel, Nationz,
    # Nuvoton, Qualcomm, STMicroelectronics, plus Microsoft's vTPM CA.
    # Microsoft-mediated trust source: we extract per-vendor PEMs at build
    # time and check the result into roots-snapshot/ for diffable auditing
    # on each refresh. Microsoft vTPM intermediates (~1800 certs, mostly
    # Hyper-V/Azure) are intentionally excluded from the bundled-by-default
    # set; supply them via `--intermediates-dir` when verifying vTPMs.
    # See docs/trust-roots.md "TPM EK roots".
    trusted-tpm-cab = {
      url = "https://download.microsoft.com/download/D/6/5/D65270B2-EAFD-43FD-B9BA-F65CA00B153E/TrustedTpm.cab";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, flake-utils, crane, fenix, ... }@inputs:
    let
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

          androidKeyRootsSrc = ./roots-snapshot/android-key;

          trustRoots = pkgs.runCommand "syna-trust-roots"
            {
              nativeBuildInputs = [ pythonEnv pkgs.openssl pkgs.coreutils pkgs.gawk pkgs.cabextract ];
            } ''
            set -euo pipefail
            mkdir -p $out/{piv,fido,tpm-ek,apple,android-key}

            # 0. Google Android Hardware Attestation roots: copied from
            # the in-tree roots-snapshot. Refresh via scripts/refresh-roots.sh.
            install -m 0444 ${androidKeyRootsSrc}/google-attestation-roots.pem \
              $out/android-key/google-attestation-roots.pem
            openssl_count=$(awk '/BEGIN CERTIFICATE/{n++}END{print n+0}' \
              $out/android-key/google-attestation-roots.pem)
            test "$openssl_count" -ge 2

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

            # 5. TPM EK vendor roots from Microsoft's TrustedTpm.cab. Extract,
            # walk per-vendor rootca/ and intermediateca/ trees, convert each
            # DER cert to PEM and concatenate per role into two bundles. We
            # exclude Microsoft's own vTPM intermediates (~1800 Hyper-V/Azure
            # batch CAs); they're in the cab but balloon the build for users
            # who don't verify Azure vTPMs.
            cab_dir=$(mktemp -d)
            cab_input=${inputs.trusted-tpm-cab}
            if [ -d "$cab_input" ]; then
              cab_file=$(find "$cab_input" -maxdepth 2 -iname '*.cab' | head -1)
            else
              cab_file=$cab_input
            fi
            test -n "$cab_file" || { echo "no cab found in $cab_input"; exit 1; }
            cabextract -q -d "$cab_dir" "$cab_file"
            : > $out/tpm-ek/roots.pem
            # Vendor and role directory casing varies between cab versions
            # (`AMD/RootCA/` on this build, `amd/rootca/` on others); match
            # case-insensitively. Microsoft is intentionally skipped: syna
            # is for hardware attestation, not Hyper-V/Azure vTPMs.
            find "$cab_dir" -maxdepth 1 -mindepth 1 -type d \
              ! -iname 'microsoft' -print0 | \
            while IFS= read -r -d "" vendor_dir; do
              find "$vendor_dir" -maxdepth 1 -mindepth 1 -type d -iname 'rootca' -print0 | \
              while IFS= read -r -d "" role_dir; do
                find "$role_dir" -maxdepth 1 -type f \
                  \( -iname '*.crt' -o -iname '*.cer' -o -iname '*.pem' \) -print0 | \
                while IFS= read -r -d "" f; do
                  openssl x509 -in "$f" -inform DER 2>/dev/null >> $out/tpm-ek/roots.pem || \
                  openssl x509 -in "$f" -inform PEM 2>/dev/null >> $out/tpm-ek/roots.pem
                done
              done
            done
            roots_n=$(awk '/BEGIN CERTIFICATE/{n++}END{print n+0}' $out/tpm-ek/roots.pem)
            echo "tpm-ek: $roots_n roots"
            # Floor (40) catches silent drops from a parsing change or upstream
            # cab regression while permitting future vendor additions.
            test "$roots_n" -ge 40

            # 6. Top-level manifest aggregating provenance.
            cat > $out/manifest.json <<'EOF'
            {
              "generated_by": "syna-trust-roots",
              "fido_mds_root_url": "https://secure.globalsign.com/cacert/root-r3.crt",
              "fido_mds3_url": "https://mds3.fidoalliance.org/",
              "yubico_piv_url": "https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem",
              "yubico_fido_u2f_url": "https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt",
              "apple_app_attestation_url": "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem",
              "trusted_tpm_cab_url": "https://download.microsoft.com/download/D/6/5/D65270B2-EAFD-43FD-B9BA-F65CA00B153E/TrustedTpm.cab",
              "android_key_attestation_url": "https://developer.android.com/privacy-and-security/security-key-attestation"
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
              || baseName == "roots-snapshot"
              || (pkgs.lib.hasInfix "/nix/darwin/" (toString path))
              || baseName == "darwin"
              || baseName == "apple-se-attest.swift"
              || (pkgs.lib.hasInfix "/tests/fixtures/" (toString path));
          };

          commonArgs = {
            inherit src;
            strictDeps = true;
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ ];
            # Feed the Nix-built trust roots to build.rs via env var.
            SYNA_TRUST_ROOTS_DIR = "${trustRoots}";
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          syna = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
          });
          synaTest = craneLib.buildPackage (commonArgs // {
            inherit cargoArtifacts;
            pname = "syna-test-stubs";
            cargoExtraArgs = "--features test-stubs";
            doCheck = false;
          });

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
              syna-clippy = craneLib.cargoClippy (commonArgs // {
                inherit cargoArtifacts;
                cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings";
              });
              syna-fmt = craneLib.cargoFmt { inherit src; };
              syna-test = craneLib.cargoTest (commonArgs // {
                inherit cargoArtifacts;
              });
            }
            // pkgs.lib.optionalAttrs (system == "x86_64-linux" || system == "aarch64-linux") {
              syna-ssh-test = synaSshTest;
              syna-agenix-test = synaAgenixTest;
            };

          devShells.default = pkgs.mkShell {
            inputsFrom = [ syna ];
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
            SYNA_TRUST_ROOTS_DIR = "${trustRoots}";
          };
        });
    in
    perSystem // {
      nixosModules._common = ./nix/modules/_common.nix;
      nixosModules.ssh = ./nix/modules/ssh.nix;
      nixosModules.agenix = ./nix/modules/agenix.nix;
      nixosModules.default = {
        imports = [
          ./nix/modules/ssh.nix
          ./nix/modules/agenix.nix
        ];
      };
    };
}
