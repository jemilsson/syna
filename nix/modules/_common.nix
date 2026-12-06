{ config, lib, pkgs, ... }:
# Shared options/types/helpers for `services.syna.ssh` and
# `services.syna.agenix`. Imported transitively by both child modules.
let
  inherit (lib) types;

  levelEnum = types.enum [ "off" "warn" "fail" ];

  profileEnum = types.enum [
    "default"
    "pq-hybrid-only"
    "cnsa-2.0"
    "fips-140-3"
    "bsi-tr-02102"
  ];

  profilePresets = {
    "default" = {
      requireFips = false;
      keyPolicy = {
        classical = { allow = true; minRsaBits = 4096; minEccBits = 384; };
        hybrid = { allow = true; minRsaBits = 4096; minEccBits = 256; };
        purePqc = { allow = false; };
        minPqcCategory = null;
        curveAllowlist = null;
      };
    };
    "pq-hybrid-only" = {
      requireFips = false;
      keyPolicy = {
        classical = { allow = false; minRsaBits = 4096; minEccBits = 384; };
        hybrid = { allow = true; minRsaBits = 4096; minEccBits = 256; };
        purePqc = { allow = false; };
        minPqcCategory = null;
        curveAllowlist = null;
      };
    };
    "cnsa-2.0" = {
      requireFips = false;
      keyPolicy = {
        classical = { allow = true; minRsaBits = 4096; minEccBits = 384; };
        hybrid = { allow = true; minRsaBits = 4096; minEccBits = 384; };
        purePqc = { allow = true; };
        minPqcCategory = 5;
        curveAllowlist = [ "P-384" "P-521" ];
      };
    };
    "fips-140-3" = {
      requireFips = true;
      keyPolicy = {
        classical = { allow = true; minRsaBits = 3072; minEccBits = 256; };
        hybrid = { allow = true; minRsaBits = 3072; minEccBits = 256; };
        purePqc = { allow = false; };
        minPqcCategory = null;
        curveAllowlist = [ "P-256" "P-384" "P-521" "Ed25519" "Ed448" ];
      };
    };
    "bsi-tr-02102" = {
      requireFips = false;
      keyPolicy = {
        classical = { allow = true; minRsaBits = 3072; minEccBits = 256; };
        hybrid = { allow = true; minRsaBits = 3072; minEccBits = 256; };
        purePqc = { allow = false; };
        minPqcCategory = 3;
        curveAllowlist = [ "P-256" "P-384" "P-521" "brainpoolP256r1" "brainpoolP384r1" ];
      };
    };
  };

  classicalKeyPolicyType = types.submodule {
    options = {
      allow = lib.mkOption {
        type = types.bool;
        default = true;
        description = "Whether purely classical (non-PQ) keys are allowed.";
      };
      minRsaBits = lib.mkOption {
        type = types.ints.positive;
        default = 4096;
        description = "Minimum RSA modulus size in bits for classical keys.";
      };
      minEccBits = lib.mkOption {
        type = types.ints.positive;
        default = 384;
        description = "Minimum ECC curve size in bits (256 = P-256/Ed25519/X25519, 384 = P-384, 521 = P-521) for classical keys.";
      };
    };
  };

  hybridKeyPolicyType = types.submodule {
    options = {
      allow = lib.mkOption {
        type = types.bool;
        default = true;
        description = "Whether PQ/classical hybrid keys are allowed.";
      };
      minRsaBits = lib.mkOption {
        type = types.ints.positive;
        default = 4096;
        description = "Minimum RSA modulus size in bits for hybrid keys.";
      };
      minEccBits = lib.mkOption {
        type = types.ints.positive;
        default = 256;
        description = "Minimum ECC curve size in bits (256 = P-256/Ed25519/X25519, 384 = P-384, 521 = P-521) for hybrid keys.";
      };
    };
  };

  purePqcKeyPolicyType = types.submodule {
    options = {
      allow = lib.mkOption {
        type = types.bool;
        default = false;
        description = "Whether pure post-quantum keys (without classical fallback) are allowed.";
      };
    };
  };

  keyPolicyType = types.submodule {
    options = {
      classical = lib.mkOption {
        type = classicalKeyPolicyType;
        default = { };
        description = "Algorithm-strength limits for purely classical keys.";
      };
      hybrid = lib.mkOption {
        type = hybridKeyPolicyType;
        default = { };
        description = "Algorithm-strength limits for PQ/classical hybrid keys.";
      };
      purePqc = lib.mkOption {
        type = purePqcKeyPolicyType;
        default = { };
        description = "Policy governing pure post-quantum keys.";
      };
      minPqcCategory = lib.mkOption {
        type = types.nullOr types.ints.positive;
        default = null;
        description = "Optional minimum NIST post-quantum security category (1, 2, 3, or 5) for hybrid and pure-PQ keys.";
      };
      curveAllowlist = lib.mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "Optional case-insensitive ECC curve allowlist enforced on classical and hybrid ECC keys.";
      };
      enforceAfter = lib.mkOption {
        type = types.nullOr (types.strMatching "[0-9]{4}-[0-9]{2}-[0-9]{2}");
        default = null;
        description = ''
          Optional UTC grace-period cutoff date (`YYYY-MM-DD`). Key-policy
          violations on or before this date warn; violations after this date
          fail. When null, violations fail immediately.
        '';
      };
    };
  };

  policyType = types.submodule ({ config, ... }:
    let
      preset = profilePresets.${config.profile};
    in
    {
      options = {
        profile = lib.mkOption {
          type = profileEnum;
          default = "default";
          description = ''
            Named compliance policy profile (`default`, `pq-hybrid-only`,
            `cnsa-2.0`, `fips-140-3`, `bsi-tr-02102`). Populates `requireFips`
            and `keyPolicy.*` defaults via `lib.mkDefault` so explicit user
            overrides always win.
          '';
        };
        requireTouch = lib.mkOption {
          type = types.bool;
          default = false;
          description = "Require hardware user-presence (touch) assertion.";
        };
        requireUserVerification = lib.mkOption {
          type = types.bool;
          default = false;
          description = "Require user verification (PIN/biometric/UV) assertion.";
        };
        minFirmware = lib.mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Minimum firmware version (`X.Y.Z`) required on hardware.";
        };
        requireFips = lib.mkOption {
          type = types.bool;
          default = false;
          description = "Require FIPS-certified hardware attestation (fails closed on non-FIPS families).";
        };
        requireGeneratedOnCard = lib.mkOption {
          type = types.bool;
          default = true;
          description = "Require keys to be generated on the hardware token.";
        };
        allowImported = lib.mkOption {
          type = types.bool;
          default = false;
          description = "Allow keys imported onto the hardware token.";
        };
        allowedAaguids = lib.mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Additional FIDO AAGUIDs (hex) permitted by policy.";
        };
        trustedRootsDir = lib.mkOption {
          type = types.nullOr types.path;
          default = null;
          description = "Optional directory of additional trusted root certificates.";
        };
        fetchIntermediates = lib.mkOption {
          type = types.bool;
          default = false;
          description = "Allow online AIA intermediate certificate fetching.";
        };
        keyPolicy = lib.mkOption {
          type = keyPolicyType;
          default = { };
          description = "Algorithm-strength and post-quantum transition policy.";
        };
      };

      config = {
        requireFips = lib.mkDefault preset.requireFips;
        keyPolicy = {
          classical = {
            allow = lib.mkDefault preset.keyPolicy.classical.allow;
            minRsaBits = lib.mkDefault preset.keyPolicy.classical.minRsaBits;
            minEccBits = lib.mkDefault preset.keyPolicy.classical.minEccBits;
          };
          hybrid = {
            allow = lib.mkDefault preset.keyPolicy.hybrid.allow;
            minRsaBits = lib.mkDefault preset.keyPolicy.hybrid.minRsaBits;
            minEccBits = lib.mkDefault preset.keyPolicy.hybrid.minEccBits;
          };
          purePqc = {
            allow = lib.mkDefault preset.keyPolicy.purePqc.allow;
          };
          minPqcCategory = lib.mkDefault preset.keyPolicy.minPqcCategory;
          curveAllowlist = lib.mkDefault preset.keyPolicy.curveAllowlist;
        };
      };
    });

  defaultPolicy = (lib.evalModules {
    modules = [{ options.p = lib.mkOption { type = policyType; default = { }; }; }];
  }).config.p;

  # Convert a `policyType` value into global CLI flags accepted by `syna`,
  # `syna age`, and `syna check-key`. Interpolating `trustedRootsDir` inside
  # `"${...}"` preserves Nix store-path context across `lib.escapeShellArgs`.
  policyToArgs = policy:
    let
      kp = policy.keyPolicy;
    in
    [
      "--profile"
      policy.profile
      (if policy.fetchIntermediates then "--fetch-intermediates" else "--no-online")
    ]
    ++ lib.optionals (policy.trustedRootsDir != null) [
      "--roots-dir"
      "${policy.trustedRootsDir}"
    ]
    ++ lib.optional policy.requireTouch "--require-touch"
    ++ lib.optional policy.requireUserVerification "--require-user-verification"
    ++ lib.optionals (policy.minFirmware != null) [ "--min-firmware" policy.minFirmware ]
    ++ lib.optional policy.requireFips "--require-fips"
    ++ [ "--require-generated-on-card=${lib.boolToString policy.requireGeneratedOnCard}" ]
    ++ lib.optional policy.allowImported "--allow-imported"
    ++ lib.concatMap (a: [ "--allowed-aaguid" a ]) policy.allowedAaguids
    ++ [
      "--classical-allow=${lib.boolToString kp.classical.allow}"
      "--classical-min-rsa-bits"
      (toString kp.classical.minRsaBits)
      "--classical-min-ecc-bits"
      (toString kp.classical.minEccBits)
      "--hybrid-allow=${lib.boolToString kp.hybrid.allow}"
      "--hybrid-min-rsa-bits"
      (toString kp.hybrid.minRsaBits)
      "--hybrid-min-ecc-bits"
      (toString kp.hybrid.minEccBits)
      "--pure-pqc-allow=${lib.boolToString kp.purePqc.allow}"
    ]
    ++ lib.optionals (kp.minPqcCategory != null) [
      "--min-pqc-category"
      (toString kp.minPqcCategory)
    ]
    ++ lib.optionals (kp.curveAllowlist != null) (
      lib.concatMap (c: [ "--allowed-curve" c ]) kp.curveAllowlist
    )
    ++ lib.optionals (kp.enforceAfter != null) [
      "--key-policy-enforce-after"
      kp.enforceAfter
    ];

  # Waiver submodule: explicit exemption for an entry that cannot carry a
  # hardware attestation. Both fields are required strings; `expires` is
  # `YYYY-MM-DD` and is enforced at runtime on boot/activation and daily timer.
  waiverType = types.submodule {
    options = {
      justification = lib.mkOption {
        type = types.str;
        description = "Operator-visible reason this entry has no attestation.";
      };
      expires = lib.mkOption {
        type = types.strMatching "[0-9]{4}-[0-9]{2}-[0-9]{2}";
        description = ''
          Expiry date in `YYYY-MM-DD`. Enforced at runtime on every boot/activation
          and daily timer when `now > expires`, forcing operators to renew or
          remove the waiver.
        '';
      };
    };
  };

  # Compute the SHA256 fingerprint of an SSH public-key string via IFD.
  # Accepts a key string, `{ opensshPkg ? pkgs.openssh, key }`, an `opensshPkg`
  # derivation (curried), or `{ opensshPkg ? pkgs.openssh }` (curried).
  # Uses `ssh-keygen -lf` from `opensshPkg` first, and falls back to hashing
  # the decoded wire blob when `ssh-keygen` rejects PQ/hybrid key types such
  # as `ssh-mldsa87-p384`. `passAsFile` keeps key material out of store names.
  computeFingerprintImpl = opensshPkg: key:
    let
      drv = pkgs.runCommand "syna-ssh-fp"
        {
          nativeBuildInputs = [ opensshPkg pkgs.python3 ];
          passAsFile = [ "key" ];
          inherit key;
        } ''
        if fp_line=$(ssh-keygen -lf "$keyPath" -E sha256 2>/dev/null); then
          fp=$(printf '%s\n' "$fp_line" | awk '{print $2; exit}')
          if [ -n "$fp" ]; then
            printf '%s' "''${fp#SHA256:}" > "$out"
            exit 0
          fi
        fi

        python3 - "$keyPath" "$out" <<'PY'
        import base64
        import hashlib
        import sys

        key_path, out_path = sys.argv[1], sys.argv[2]
        with open(key_path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()

        target = None
        for raw in lines:
            s = raw.strip()
            if s and not s.startswith("#"):
                target = s
                break
        if target is None:
            sys.exit("computeFingerprint: empty or commented SSH key")

        tokens = []
        in_quotes = False
        escaped = False
        start = None
        for idx, ch in enumerate(target):
            if in_quotes:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_quotes = False
                continue
            if ch == '"':
                if start is None:
                    start = idx
                in_quotes = True
            elif ch in (" ", "\t"):
                if start is not None:
                    tokens.append(target[start:idx])
                    start = None
            elif start is None:
                start = idx
        if in_quotes:
            sys.exit("computeFingerprint: unterminated quote in SSH key line")
        if start is not None:
            tokens.append(target[start:])

        prefixes = ("ssh-", "ecdsa-", "sk-", "rsa-sha2-", "fafnir-file-", "fafnir-vpn-")
        key_idx = next((i for i, t in enumerate(tokens) if t.startswith(prefixes)), None)
        if key_idx is None or key_idx + 1 >= len(tokens):
            sys.exit(f"computeFingerprint: could not find SSH key type + base64 blob in: {target}")

        blob = base64.b64decode(tokens[key_idx + 1].encode("ascii"), validate=True)
        if not blob:
            sys.exit("computeFingerprint: empty base64 blob")
        fp = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
        with open(out_path, "w", encoding="ascii") as out_fh:
            out_fh.write(fp)
        PY
      '';
    in
    builtins.readFile drv;

  computeFingerprint = arg:
    if builtins.isString arg then
      computeFingerprintImpl pkgs.openssh arg
    else if lib.isDerivation arg then
      computeFingerprintImpl arg
    else if builtins.isAttrs arg && arg ? key then
      computeFingerprintImpl (arg.opensshPkg or pkgs.openssh) arg.key
    else if builtins.isAttrs arg then
      computeFingerprintImpl (arg.opensshPkg or pkgs.openssh)
    else
      throw "synaCommon.computeFingerprint: expected a key string, opensshPkg derivation, or { opensshPkg ? pkgs.openssh, key }";

  # Recipient classification helpers.
  isAgeRecipient = s: lib.hasPrefix "age1" s;
  isSshRecipient = s:
    lib.hasPrefix "ssh-" s
    || lib.hasPrefix "ecdsa-" s
    || lib.hasPrefix "sk-" s;

  # Runtime waiver-expiry check helper. Defines `syna_waiver_is_expired <expires>`
  # which compares UTC today (`YYYY-MM-DD`) lexicographically against `expires`.
  checkWaiverExpirySh = ''
    syna_waiver_is_expired() {
      local expires="$1"
      local now
      now=$(date -u +%Y-%m-%d)
      [ "$now" \> "$expires" ]
    }
  '';

  # Build the verifier shell snippet for a single attested SSH-shaped entry.
  # `e` carries: { label; fingerprint; bundle; level; key?; }.
  # Prefer passing the full SSH public-key line when available so hybrid SSH
  # keys can bind their classical ECC/RSA subkey to a hardware attestation.
  mkSshVerifyCmd = { syna, testMode ? false, policy ? defaultPolicy, extraVerifierArgs ? [ ] }: e:
    let
      # Interpolate `e.bundle` via "${...}" so Nix preserves store-path
      # context across escapeShellArg; otherwise the sandbox lacks the input.
      tm = lib.optionalString testMode "--test-mode";
      policyArgs = lib.escapeShellArgs (policyToArgs policy);
      extra = lib.escapeShellArgs extraVerifierArgs;
      bundleArg = lib.escapeShellArg "${e.bundle}";
      pubkeyArg = lib.escapeShellArg (if (e ? key && e.key != null) then e.key else "SHA256:${e.fingerprint}");
    in ''
      echo "verifying ${e.label} (level=${e.level}, bundle=${e.bundle})"
      : > "$out.step.log"
      if ${syna}/bin/syna ${tm} ${policyArgs} \
          --require-pubkey-matches ${pubkeyArg} \
          ${extra} \
          ${bundleArg} >"$out.step.log" 2>&1; then
        cat "$out.step.log" >> "$out.log"
        grep '^WARN:' "$out.step.log" >> "$out.warnings" || true
      else
        cat "$out.step.log" >> "$out.log"
        if [ "${e.level}" = "fail" ]; then
          echo "FAIL: attestation verification failed for ${e.label}" >> "$out.errors"
        else
          echo "WARN: attestation verification failed for ${e.label}" >> "$out.warnings"
        fi
      fi
    '';

  # Build the verifier shell snippet for an attested age-recipient entry.
  mkAgeVerifyCmd = { syna, testMode ? false, policy ? defaultPolicy, extraVerifierArgs ? [ ] }: e:
    let
      tm = lib.optionalString testMode "--test-mode";
      policyArgs = lib.escapeShellArgs (policyToArgs policy);
      extra = lib.escapeShellArgs extraVerifierArgs;
      bundleArg = lib.escapeShellArg "${e.bundle}";
    in ''
      echo "verifying ${e.label} (level=${e.level}, bundle=${e.bundle})"
      : > "$out.step.log"
      if ${syna}/bin/syna ${tm} ${policyArgs} ${extra} \
          age --recipient ${lib.escapeShellArg e.recipient} \
              --attestation ${bundleArg} \
          >"$out.step.log" 2>&1; then
        cat "$out.step.log" >> "$out.log"
        grep '^WARN:' "$out.step.log" >> "$out.warnings" || true
      else
        cat "$out.step.log" >> "$out.log"
        if [ "${e.level}" = "fail" ]; then
          echo "FAIL: attestation verification failed for ${e.label}" >> "$out.errors"
        else
          echo "WARN: attestation verification failed for ${e.label}" >> "$out.warnings"
        fi
      fi
    '';

  # Build-time `syna check-key` helper for keyPolicy evaluation of waived keys
  # or recipients. Captures any `WARN:` lines into `$out.warnings`.
  mkCheckKeyCmd = { syna, testMode ? false, policy ? defaultPolicy, extraVerifierArgs ? [ ] }: e:
    let
      tm = lib.optionalString testMode "--test-mode";
      policyArgs = lib.escapeShellArgs (policyToArgs policy);
      extra = lib.escapeShellArgs extraVerifierArgs;
    in ''
      if [ "${e.level}" != "off" ]; then
        echo "checking keyPolicy for ${e.label} (level=${e.level})"
        : > "$out.step.log"
        if ${syna}/bin/syna ${tm} ${policyArgs} ${extra} \
            check-key ${lib.escapeShellArg e.key} \
            >"$out.step.log" 2>&1; then
          cat "$out.step.log" >> "$out.log"
          grep '^WARN:' "$out.step.log" >> "$out.warnings" || true
        else
          cat "$out.step.log" >> "$out.log"
          if [ "${e.level}" = "fail" ]; then
            echo "FAIL: keyPolicy check failed for ${e.label}" >> "$out.errors"
          else
            echo "WARN: keyPolicy check failed for ${e.label}" >> "$out.warnings"
          fi
        fi
      fi
    '';

  # Submodule-level assertion factory: `entry` must declare exactly one of
  # `attestation` or `waiver`. Used inside both ssh.userKeys and agenix
  # *Recipients submodules.
  exactlyOneOfAttestationOrWaiver = entry:
    let
      hasAtt = entry.attestation != null;
      hasWaiver = entry.waiver != null;
    in
    {
      assertion = (hasAtt || hasWaiver) && !(hasAtt && hasWaiver);
      message =
        "syna: each entry must declare exactly one of `attestation` or "
        + "`waiver` (got attestation=${if hasAtt then "set" else "null"}, "
        + "waiver=${if hasWaiver then "set" else "null"}).";
    };

in
{
  options.services.syna = {
    package = lib.mkOption {
      type = types.package;
      description = ''
        syna package providing the verifier binary. Shared across the
        `services.syna.ssh` and `services.syna.agenix` modules.
      '';
    };
  };

  # Re-exports consumed by sibling modules. Declared via `_module.args` so
  # both ssh.nix and agenix.nix can read them with `synaCommon` in their
  # arglist without depending on file-relative paths.
  config._module.args.synaCommon = {
    inherit
      levelEnum
      profileEnum
      keyPolicyType
      policyType
      policyToArgs
      waiverType
      computeFingerprint
      isAgeRecipient
      isSshRecipient
      checkWaiverExpirySh
      mkSshVerifyCmd
      mkAgeVerifyCmd
      mkCheckKeyCmd
      exactlyOneOfAttestationOrWaiver;
  };
}
