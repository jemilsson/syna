{ config, lib, pkgs, ... }:
# Shared options/types/helpers for `services.syna.ssh` and
# `services.syna.agenix`. Imported transitively by both child modules.
let
  inherit (lib) types;

  levelEnum = types.enum [ "off" "warn" "fail" ];

  policyType = types.submodule {
    options = {
      requireTouch = lib.mkOption { type = types.bool; default = false; };
      minFirmware = lib.mkOption { type = types.nullOr types.str; default = null; };
      requireGeneratedOnCard = lib.mkOption { type = types.bool; default = true; };
      allowImported = lib.mkOption { type = types.bool; default = false; };
      allowedAaguids = lib.mkOption { type = types.listOf types.str; default = [ ]; };
      trustedRootsDir = lib.mkOption { type = types.nullOr types.path; default = null; };
      fetchIntermediates = lib.mkOption { type = types.bool; default = false; };
    };
  };

  # Waiver submodule: explicit, build-time-checked exemption for an entry that
  # cannot carry a hardware attestation. Both fields are required strings;
  # `expires` is `YYYY-MM-DD` and is enforced via `expiryGuard`.
  waiverType = types.submodule {
    options = {
      justification = lib.mkOption {
        type = types.str;
        description = "Operator-visible reason this entry has no attestation.";
      };
      expires = lib.mkOption {
        type = types.strMatching "[0-9]{4}-[0-9]{2}-[0-9]{2}";
        description = ''
          Expiry date in `YYYY-MM-DD`. The build derivation contains a guard
          that fails on `now > expires`, forcing operators to renew or remove
          the waiver.
        '';
      };
    };
  };

  # Compute the SHA256 fingerprint of an SSH public-key string via IFD.
  # passAsFile keeps key material out of the store-path name.
  computeFingerprint = key:
    let
      drv = pkgs.runCommand "syna-ssh-fp"
        {
          nativeBuildInputs = [ pkgs.openssh ];
          passAsFile = [ "key" ];
          inherit key;
        } ''
        fp=$(ssh-keygen -lf "$keyPath" -E sha256 | awk '{print $2}')
        printf '%s' "''${fp#SHA256:}" > $out
      '';
    in
    builtins.readFile drv;

  # Recipient classification helpers.
  isAgeRecipient = s: lib.hasPrefix "age1" s;
  isSshRecipient = s:
    lib.hasPrefix "ssh-" s
    || lib.hasPrefix "ecdsa-" s
    || lib.hasPrefix "sk-" s;

  # Build a `runCommand` that fails the build if `now > waiver.expires`.
  # Threaded into every entry's verification work-list as a `requires` dep so
  # the system derivation pulls it in. We deliberately do this in a derivation
  # rather than at eval time so wall-clock evaluation is reproducible during
  # store substitution.
  expiryGuard = { label, expires }:
    let
      # Eval-time guard derivation. We compute "today" via `currentTime` so
      # the assertion fires deterministically per-eval; combined with the
      # build-time `runCommand` below this gives both fast-feedback (eval
      # error) and defense-in-depth (build error if eval cache is bypassed).
      todayDrv = pkgs.runCommand "syna-today" { } ''
        date -u +%Y-%m-%d > $out
      '';
      today = lib.removeSuffix "\n" (builtins.readFile todayDrv);
      expired = today > expires;
    in
    if expired
    then throw "syna: waiver for ${label} expired (expires=${expires}, today=${today})"
    else pkgs.runCommand "syna-waiver-guard-${builtins.hashString "sha256" "${label}|${expires}"}"
      {
        inherit label expires;
        nativeBuildInputs = [ pkgs.coreutils ];
      } ''
      now=$(date -u +%Y-%m-%d)
      # Lexicographic comparison on the YYYY-MM-DD form is total-ordered.
      if [ "$now" \> "$expires" ]; then
        echo "syna: waiver for $label expired (expires=$expires, now=$now)" >&2
        exit 1
      fi
      mkdir -p $out
      printf '%s\n' "$label expires=$expires (now=$now): ok" > $out/ok
    '';

  # Build the verifier shell snippet for a single attested SSH-shaped entry.
  # `e` carries: { label; fingerprint; bundle; level; }.
  mkSshVerifyCmd = { syna, testMode, extraVerifierArgs, fetchIntermediates ? false }: e:
    let
      # Interpolate `e.bundle` directly (not via toString) so Nix preserves
      # the path's string context. Without that, the bundle's store path
      # is invisible to the dependency tracker and the build sandbox does
      # not bind-mount it, leaving syna with ENOENT at verify time.
      tm = lib.optionalString testMode "--test-mode";
      online = lib.optionalString (!fetchIntermediates) "--no-online";
      extra = lib.escapeShellArgs extraVerifierArgs;
    in ''
      echo "verifying ${e.label} (level=${e.level}, bundle=${e.bundle})"
      if ! ${syna}/bin/syna ${tm} ${online} \
          --require-pubkey-matches "SHA256:${e.fingerprint}" \
          ${extra} \
          ${e.bundle} >>"$out.log" 2>&1; then
        if [ "${e.level}" = "fail" ]; then
          echo "FAIL: attestation verification failed for ${e.label}" >> "$out.errors"
        else
          echo "WARN: attestation verification failed for ${e.label}" >> "$out.warnings"
        fi
      fi
    '';

  # Build the verifier shell snippet for an attested age-recipient entry.
  mkAgeVerifyCmd = { syna, testMode, extraVerifierArgs, fetchIntermediates ? false }: e:
    let
      # Same string-context preservation as mkSshVerifyCmd: avoid toString
      # so Nix tracks the bundle path as a build input.
      tm = lib.optionalString testMode "--test-mode";
      online = lib.optionalString (!fetchIntermediates) "--no-online";
      extra = lib.escapeShellArgs extraVerifierArgs;
    in ''
      echo "verifying ${e.label} (level=${e.level}, bundle=${e.bundle})"
      if ! ${syna}/bin/syna ${tm} ${online} ${extra} \
          age --recipient ${lib.escapeShellArg e.recipient} \
              --attestation ${e.bundle} \
          >>"$out.log" 2>&1; then
        if [ "${e.level}" = "fail" ]; then
          echo "FAIL: attestation verification failed for ${e.label}" >> "$out.errors"
        else
          echo "WARN: attestation verification failed for ${e.label}" >> "$out.warnings"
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
      policyType
      waiverType
      computeFingerprint
      isAgeRecipient
      isSshRecipient
      expiryGuard
      mkSshVerifyCmd
      mkAgeVerifyCmd
      exactlyOneOfAttestationOrWaiver;
  };
}
