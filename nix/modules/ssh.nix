{ config, lib, pkgs, synaCommon, ... }:
let
  cfg = config.services.syna.ssh;
  syna = config.services.syna.package;
  opensshPkg = config.services.openssh.package or pkgs.openssh;

  inherit (synaCommon)
    levelEnum
    policyType
    policyToArgs
    waiverType
    computeFingerprint
    checkWaiverExpirySh
    mkSshVerifyCmd
    mkCheckKeyCmd
    exactlyOneOfAttestationOrWaiver;

  # ---------------------------------------------------------------------------
  # userKeys & hostKeys submodules.
  # ---------------------------------------------------------------------------
  userKeyEntryType = lib.types.submodule ({ ... }: {
    options = {
      key = lib.mkOption {
        type = lib.types.str;
        description = "Authorized SSH public-key line (no leading comment).";
      };
      attestation = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Path to the syna attestation bundle for this key.";
      };
      waiver = lib.mkOption {
        type = lib.types.nullOr waiverType;
        default = null;
        description = ''
          Explicit, expiring exemption for keys that cannot carry a hardware
          attestation (e.g. paper-printed offline recovery keys). Mutually
          exclusive with `attestation`.
        '';
      };
      requireUserVerification = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = ''
          Optional per-key override for `services.syna.ssh.policy.requireUserVerification`.
          Relaxing `true` to `false` requires a non-empty `comment`.
        '';
      };
      requireTouch = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = ''
          Optional per-key override for `services.syna.ssh.policy.requireTouch`.
          Relaxing `true` to `false` requires a non-empty `comment`.
        '';
      };
      comment = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Operator audit comment explaining this entry. Mandatory when relaxing
          `requireUserVerification` or `requireTouch` below the module policy.
        '';
      };
    };
  });

  hostKeyEntryType = lib.types.submodule ({ ... }: {
    options = {
      path = lib.mkOption {
        type = lib.types.str;
        description = "Path to the SSH host private key (e.g. `/etc/ssh/ssh_host_ed25519_key`); `<path>.pub` is verified.";
      };
      attestation = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Path to the syna attestation bundle for this SSH host key.";
      };
      waiver = lib.mkOption {
        type = lib.types.nullOr waiverType;
        default = null;
        description = ''
          Explicit, expiring exemption for an SSH host key without hardware
          attestation. Mutually exclusive with `attestation`.
        '';
      };
    };
  });

  hostKeysType = lib.types.submodule {
    options = {
      enable = lib.mkEnableOption "syna verification of SSH host keys";
      level = lib.mkOption {
        type = lib.types.nullOr levelEnum;
        default = null;
        description = "Enforcement level for host keys (off | warn | fail); defaults to `services.syna.ssh.level`.";
      };
      checkKeyPolicy = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          At runtime, check every configured `services.openssh.hostKeys` `.pub`
          file (when it exists) via `syna check-key` against `hostKeys.policy.keyPolicy`.
        '';
      };
      requireAttestation = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          When true, asserts at eval time that every path declared in
          `services.openssh.hostKeys` has a corresponding attestation or waiver
          entry in `services.syna.ssh.hostKeys.entries`.
        '';
      };
      policy = lib.mkOption {
        type = policyType;
        default = { };
        description = ''
          Verifier policy for SSH host keys. Independent of `services.syna.ssh.policy`
          so human-key settings like `requireTouch = true` do not break TPM/HSM
          host keys; `keyPolicy` inherits `services.syna.ssh.policy.keyPolicy` by
          default unless overridden here.
        '';
      };
      entries = lib.mkOption {
        type = lib.types.listOf hostKeyEntryType;
        default = [ ];
        description = "Attested or waived SSH host keys (for TPM/HSM-backed host keys).";
      };
    };
  };

  # ---------------------------------------------------------------------------
  # Privileged user discovery.
  # ---------------------------------------------------------------------------
  groupMembers = groupName:
    let g = config.users.groups.${groupName} or null;
    in if g == null then [ ] else g.members;

  groupUsers = lib.unique (lib.concatMap groupMembers cfg.requireForGroups);

  sudoRulesUsers =
    let
      collectFromRules = rules:
        lib.concatMap
          (rule:
            let
              ruleUsers = rule.users or [ ];
              ruleGroups = rule.groups or [ ];
              groupExpansion = lib.concatMap
                (gn:
                  if lib.elem gn cfg.requireForGroups
                  then groupMembers gn
                  else [ ])
                ruleGroups;
            in
            ruleUsers ++ groupExpansion)
          rules;
      sudoRules = config.security.sudo.extraRules or [ ];
      sudoRsRules =
        if (config.security ? sudo-rs)
           && (config.security.sudo-rs.enable or false)
        then config.security.sudo-rs.extraRules or [ ]
        else [ ];
    in
    collectFromRules (sudoRules ++ sudoRsRules);

  privilegedUsers = lib.unique (
    [ "root" ]
    ++ groupUsers
    ++ cfg.requireForUsers
    ++ sudoRulesUsers
  );

  effectiveLevel = user:
    if cfg.perUserLevel ? ${user} then cfg.perUserLevel.${user} else cfg.level;

  hostKeysLevel =
    if cfg.hostKeys.level != null then cfg.hostKeys.level else cfg.level;

  # ---------------------------------------------------------------------------
  # Flatten userKeys into per-entry work items.
  # Each entry: { user; key; fingerprint; attestation; waiver; level; label;
  #   requireUserVerification; requireTouch; comment;
  #   effectiveUv; effectiveTouch; effectivePolicy; overrideNote; }.
  # ---------------------------------------------------------------------------
  rawEntries =
    lib.concatLists (
      lib.mapAttrsToList
        (user: entries:
          map
            (e:
              let
                fp = computeFingerprint { inherit opensshPkg; key = e.key; };
                effectiveUv =
                  if e.requireUserVerification != null
                  then e.requireUserVerification
                  else cfg.policy.requireUserVerification;
                effectiveTouch =
                  if e.requireTouch != null
                  then e.requireTouch
                  else cfg.policy.requireTouch;
                effectivePolicy = cfg.policy // {
                  requireUserVerification = effectiveUv;
                  requireTouch = effectiveTouch;
                };
                hasOverride =
                  (e.requireUserVerification != null && e.requireUserVerification != cfg.policy.requireUserVerification)
                  || (e.requireTouch != null && e.requireTouch != cfg.policy.requireTouch);
                cleanComment =
                  if e.comment == null then ""
                  else lib.replaceStrings [ "\t" "\n" "\r" ] [ " " " " " " ] (lib.trim e.comment);
                overrideNote =
                  if hasOverride then
                    "policy_override user=${user} fingerprint=SHA256:${fp} requireUserVerification=${lib.boolToString effectiveUv} requireTouch=${lib.boolToString effectiveTouch}"
                    + lib.optionalString (cleanComment != "") " comment=${cleanComment}"
                  else "";
              in
              {
                inherit user fp effectiveUv effectiveTouch effectivePolicy overrideNote;
                inherit (e) requireUserVerification requireTouch comment;
                key = e.key;
                fingerprint = fp;
                attestation = e.attestation;
                waiver = e.waiver;
                level = effectiveLevel user;
                label = "user=${user} fingerprint=SHA256:${fp}";
              })
            entries)
        cfg.userKeys);

  allAttestedEntries = lib.filter (e: e.attestation != null) rawEntries;
  attestedEntries = lib.filter (e: e.level != "off") allAttestedEntries;
  waivedEntries = lib.filter (e: e.waiver != null) rawEntries;

  # ---------------------------------------------------------------------------
  # Build-time verification derivation.
  # ---------------------------------------------------------------------------
  mkCheckCmd = mkCheckKeyCmd {
    inherit syna;
    inherit (cfg) testMode policy extraVerifierArgs;
  };

  verifyDerivation =
    let
      cmds = lib.concatMapStringsSep "\n"
        (e:
          lib.optionalString (e.overrideNote != "") ''
            echo ${lib.escapeShellArg "NOTE: ${e.overrideNote}"} >> "$out.log"
          ''
          + mkSshVerifyCmd {
            inherit syna;
            inherit (cfg) testMode extraVerifierArgs;
            policy = e.effectivePolicy;
          } {
            inherit (e) key fingerprint level label;
            bundle = e.attestation;
          })
        attestedEntries;
      waiverCmds = lib.concatMapStringsSep "\n"
        (e: ''
          echo "WARN: unattestable_user_key_exempt user=${e.user} fingerprint=SHA256:${e.fingerprint} reason=${lib.escapeShellArg e.waiver.justification} expires=${e.waiver.expires}" >> "$out.warnings"
        '' + "\n" + mkCheckCmd {
          inherit (e) key level label;
        })
        waivedEntries;
    in
    pkgs.runCommand "syna-ssh-verify"
      ({
        nativeBuildInputs = [ syna opensshPkg ];
        passthru = {
          inherit privilegedUsers attestedEntries waivedEntries activationTsv;
        };
      } // cfg.testEnv) ''
      mkdir -p "$(dirname $out)"
      : > "$out.log"
      : > "$out.errors"
      : > "$out.warnings"
      : > "$out.step.log"
      ${cmds}
      ${waiverCmds}
      rm -f "$out.step.log"
      if [ -s "$out.errors" ]; then
        echo "==== syna-ssh: FAILURES ===="
        cat "$out.errors"
        echo "==== verifier log ===="
        cat "$out.log"
        exit 1
      fi
      if [ -s "$out.warnings" ]; then
        echo "==== syna-ssh: WARNINGS ===="
        cat "$out.warnings"
      fi
      cp "$out.log" "$out"
    '';

  # ---------------------------------------------------------------------------
  # Activation TSVs. Tab-delimited; assert no field contains tab or newline.
  # ---------------------------------------------------------------------------
  assertSafeTsv = field: value:
    if lib.hasInfix "\t" value || lib.hasInfix "\n" value
    then throw "syna.ssh: ${field} contains a literal tab or newline character: ${value}"
    else value;

  managedUsers = lib.attrNames cfg.userKeys;

  managedUsersFile = pkgs.writeText "syna-ssh-managed-users.txt"
    (lib.concatMapStrings (u: "${assertSafeTsv "user" u}\n") managedUsers);

  activationTsv = pkgs.writeText "syna-ssh-entries.tsv"
    (lib.concatMapStrings
      (e:
        # String interpolation preserves store-path context on e.attestation.
        let
          bundleStr = "${e.attestation}";
          effUvStr = if e.effectiveUv then "1" else "0";
          effTouchStr = if e.effectiveTouch then "1" else "0";
        in
        "${assertSafeTsv "user" e.user}\t${assertSafeTsv "fingerprint" e.fingerprint}\t${assertSafeTsv "bundle" bundleStr}\t${e.level}\t${effUvStr}\t${effTouchStr}\t${assertSafeTsv "key" e.key}\t${assertSafeTsv "overrideNote" e.overrideNote}\n")
      allAttestedEntries);

  waiversActivationTsv = pkgs.writeText "syna-ssh-waivers.tsv"
    (lib.concatMapStrings
      (e:
        "${assertSafeTsv "user" e.user}\t${assertSafeTsv "fingerprint" e.fingerprint}\t${assertSafeTsv "justification" e.waiver.justification}\t${e.waiver.expires}\t${e.level}\t${assertSafeTsv "key" e.key}\n")
      waivedEntries);

  opensshHostKeyPaths = map (hk: hk.path) (config.services.openssh.hostKeys or [ ]);

  hostKeyPolicyPathsFile = pkgs.writeText "syna-ssh-hostkey-paths.txt"
    (lib.concatMapStrings (p: "${assertSafeTsv "hostKey.path" p}\n") opensshHostKeyPaths);

  hostKeyEntriesTsv = pkgs.writeText "syna-ssh-hostkey-entries.tsv"
    (lib.concatMapStrings
      (e:
        let
          kind = if e.attestation != null then "attestation" else "waiver";
          bundleStr = if e.attestation != null then "${e.attestation}" else "";
          reason = if e.waiver != null then e.waiver.justification else "";
          expires = if e.waiver != null then e.waiver.expires else "";
        in
        "${assertSafeTsv "hostKey.path" e.path}\t${kind}\t${assertSafeTsv "bundle" bundleStr}\t${assertSafeTsv "justification" reason}\t${expires}\n")
      cfg.hostKeys.entries);

  policyCliArgs = lib.escapeShellArgs (policyToArgs cfg.policy);
  basePolicyCliArgs = lib.escapeShellArgs (policyToArgs (cfg.policy // {
    requireTouch = false;
    requireUserVerification = false;
  }));
  hostKeyPolicyCliArgs = lib.escapeShellArgs (policyToArgs cfg.hostKeys.policy);
  extraCliArgs = lib.escapeShellArgs cfg.extraVerifierArgs;
  testModeFlag = lib.optionalString cfg.testMode "--test-mode";

  hostKeysActivationBlock = lib.optionalString (cfg.hostKeys.enable && hostKeysLevel != "off") ''
    hk_lvl=${lib.escapeShellArg hostKeysLevel}
    ${lib.optionalString cfg.hostKeys.checkKeyPolicy ''
      while IFS= read -r hk_path || [ -n "$hk_path" ]; do
        [ -z "$hk_path" ] && continue
        pub_file="$hk_path.pub"
        [ -f "$pub_file" ] || continue
        pub_line=$(awk 'NF && $1 !~ /^#/ { print; exit }' "$pub_file")
        [ -z "$pub_line" ] && continue
        : > "$tmp_log"
        if ${syna}/bin/syna ${testModeFlag} ${hostKeyPolicyCliArgs} ${extraCliArgs} \
            check-key "$pub_line" >"$tmp_log" 2>&1; then
          while IFS= read -r wline; do
            echo "WARN: host_key=$pub_file ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
          done < <(grep '^WARN:' "$tmp_log" || true)
        else
          msg="syna-ssh: host key $pub_file failed keyPolicy: $(cat "$tmp_log")"
          if [ "$hk_lvl" = "fail" ]; then
            echo "FAIL: $msg" >&2
            overall_fail=1
          else
            echo "WARN: $msg" | tee -a "$tmp_warn" >&2
          fi
        fi
      done < ${hostKeyPolicyPathsFile}
    ''}

    while IFS=$'\t' read -r hk_path hk_kind hk_bundle hk_reason hk_expires || [ -n "$hk_path" ]; do
      [ -z "$hk_path" ] && continue
      pub_file="$hk_path.pub"
      if [ "$hk_kind" = "waiver" ]; then
        if syna_waiver_is_expired "$hk_expires"; then
          msg="syna-ssh: host key $hk_path waiver expired (expires=$hk_expires)"
          if [ "$hk_lvl" = "fail" ]; then
            echo "FAIL: $msg" >&2
            overall_fail=1
          else
            echo "WARN: $msg" | tee -a "$tmp_warn" >&2
          fi
        else
          msg="WARN: unattestable_host_key_exempt path=$hk_path reason=$hk_reason expires=$hk_expires"
          echo "$msg" | tee -a "$tmp_warn" >&2
        fi
        # Check keyPolicy for waived host keys not already covered above.
        if [ -f "$pub_file" ] && ! grep -Fxq "$hk_path" ${hostKeyPolicyPathsFile} 2>/dev/null; then
          pub_line=$(awk 'NF && $1 !~ /^#/ { print; exit }' "$pub_file")
          if [ -n "$pub_line" ]; then
            : > "$tmp_log"
            if ${syna}/bin/syna ${testModeFlag} ${hostKeyPolicyCliArgs} ${extraCliArgs} \
                check-key "$pub_line" >"$tmp_log" 2>&1; then
              while IFS= read -r wline; do
                echo "WARN: host_key=$pub_file ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
              done < <(grep '^WARN:' "$tmp_log" || true)
            else
              msg="syna-ssh: waived host key $pub_file failed keyPolicy: $(cat "$tmp_log")"
              if [ "$hk_lvl" = "fail" ]; then
                echo "FAIL: $msg" >&2
                overall_fail=1
              else
                echo "WARN: $msg" | tee -a "$tmp_warn" >&2
              fi
            fi
          fi
        fi
      elif [ "$hk_kind" = "attestation" ]; then
        if [ ! -f "$pub_file" ]; then
          msg="syna-ssh: host key $pub_file missing for attestation verification"
          if [ "$hk_lvl" = "fail" ]; then
            echo "FAIL: $msg" >&2
            overall_fail=1
          else
            echo "WARN: $msg" | tee -a "$tmp_warn" >&2
          fi
        else
          hk_fp=$(ssh-keygen -lf "$pub_file" -E sha256 2>/dev/null | awk '{print $2; exit}' | sed 's/^SHA256://')
          if [ -z "$hk_fp" ]; then
            hk_fp=$(awk 'NF && $1 !~ /^#/ {for(i=1;i<=NF;i++) if($i ~ /^(ssh-|ecdsa-|sk-|rsa-sha2-|fafnir-file-|fafnir-vpn-)/){print $(i+1); exit}}' "$pub_file" | base64 -d | openssl dgst -sha256 -binary | base64 -w0 | tr -d '=')
          fi
          hk_line=$(awk 'NF && $1 !~ /^#/ { print; exit }' "$pub_file")
          hk_match="SHA256:$hk_fp"
          [ -n "$hk_line" ] && hk_match="$hk_line"
          : > "$tmp_log"
          if ${syna}/bin/syna ${testModeFlag} ${hostKeyPolicyCliArgs} \
              --require-pubkey-matches "$hk_match" \
              ${extraCliArgs} \
              "$hk_bundle" >"$tmp_log" 2>&1; then
            while IFS= read -r wline; do
              echo "WARN: host_key=$pub_file fingerprint=SHA256:$hk_fp ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
            done < <(grep '^WARN:' "$tmp_log" || true)
          else
            msg="syna-ssh: host key $pub_file (SHA256:$hk_fp) failed attestation (bundle=$hk_bundle): $(cat "$tmp_log")"
            if [ "$hk_lvl" = "fail" ]; then
              echo "FAIL: $msg" >&2
              overall_fail=1
            else
              echo "WARN: $msg" | tee -a "$tmp_warn" >&2
            fi
          fi
        fi
      fi
    done < ${hostKeyEntriesTsv}
  '';

  activationScript = ''
    set -u
    PATH=${lib.makeBinPath [ opensshPkg pkgs.coreutils pkgs.gawk pkgs.gnugrep pkgs.gnused pkgs.openssl ]}:$PATH
    ${lib.concatStringsSep "\n"
      (lib.mapAttrsToList (k: v: "export ${k}=${lib.escapeShellArg v}") cfg.testEnv)}

    install -d -m 0755 -o root -g root /run/syna
    tmp_log=$(mktemp /run/syna/.ssh-verify.XXXXXX)
    tmp_warn=$(mktemp /run/syna/.ssh-warnings.XXXXXX)
    stage_dir=$(mktemp -d /run/syna/.authorized_keys.XXXXXX)
    chmod 600 "$tmp_log" "$tmp_warn"
    trap 'rm -rf "$tmp_log" "$tmp_warn" "$stage_dir"' EXIT

    ${checkWaiverExpirySh}

    enforcement_mode=${lib.escapeShellArg cfg.enforcementMode}
    overall_fail=0

    if [ "$enforcement_mode" = "filter-keys" ]; then
      while IFS= read -r u || [ -n "$u" ]; do
        [ -z "$u" ] && continue
        : > "$stage_dir/$u"
        chmod 0644 "$stage_dir/$u"
      done < ${managedUsersFile}
    fi

    # Verify waived keys: runtime expiry + keyPolicy check.
    while IFS=$'\t' read -r user fingerprint reason expires lvl key || [ -n "$user" ]; do
      [ -z "$user" ] && continue
      key_ok=1
      if syna_waiver_is_expired "$expires"; then
        msg="syna-ssh: user=$user fingerprint=SHA256:$fingerprint waiver expired (expires=$expires)"
        if [ "$lvl" = "fail" ]; then
          echo "FAIL: $msg" >&2
          key_ok=0
          if [ "$enforcement_mode" = "fail-unit" ]; then
            overall_fail=1
          else
            echo "WARN: revoked_expired_waiver user=$user fingerprint=SHA256:$fingerprint expires=$expires" | tee -a "$tmp_warn" >&2
          fi
        elif [ "$lvl" = "warn" ]; then
          echo "WARN: $msg" | tee -a "$tmp_warn" >&2
        fi
      else
        if [ "$lvl" != "off" ]; then
          msg="WARN: unattestable_user_key_exempt user=$user fingerprint=SHA256:$fingerprint reason=$reason expires=$expires"
          echo "$msg" | tee -a "$tmp_warn" >&2
        fi
      fi

      if [ "$lvl" != "off" ]; then
        : > "$tmp_log"
        if ${syna}/bin/syna ${testModeFlag} ${policyCliArgs} ${extraCliArgs} \
            check-key "$key" >"$tmp_log" 2>&1; then
          while IFS= read -r wline; do
            echo "WARN: user=$user fingerprint=SHA256:$fingerprint ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
          done < <(grep '^WARN:' "$tmp_log" || true)
        else
          msg="syna-ssh: user=$user fingerprint=SHA256:$fingerprint keyPolicy rejected key: $(cat "$tmp_log")"
          if [ "$lvl" = "fail" ]; then
            echo "FAIL: $msg" >&2
            key_ok=0
            if [ "$enforcement_mode" = "fail-unit" ]; then
              overall_fail=1
            else
              echo "WARN: revoked_key_policy user=$user fingerprint=SHA256:$fingerprint" | tee -a "$tmp_warn" >&2
            fi
          else
            echo "WARN: $msg" | tee -a "$tmp_warn" >&2
          fi
        fi
      fi

      if [ "$enforcement_mode" = "filter-keys" ] && [ "$key_ok" -eq 1 ]; then
        printf '%s\n' "$key" >> "$stage_dir/$user"
      fi
    done < ${waiversActivationTsv}

    # Verify attested keys.
    while IFS=$'\t' read -r user fingerprint bundle lvl eff_uv eff_touch key override_note || [ -n "$user" ]; do
      [ -z "$user" ] && continue
      if [ "$lvl" = "off" ]; then
        if [ "$enforcement_mode" = "filter-keys" ]; then
          printf '%s\n' "$key" >> "$stage_dir/$user"
        fi
        continue
      fi

      if [ -n "$override_note" ]; then
        echo "NOTE: $override_note" >&2
      fi

      entry_flags=()
      if [ "$eff_uv" = "1" ]; then
        entry_flags+=(--require-user-verification)
      fi
      if [ "$eff_touch" = "1" ]; then
        entry_flags+=(--require-touch)
      fi

      : > "$tmp_log"
      if ${syna}/bin/syna ${testModeFlag} ${basePolicyCliArgs} \
          ''${entry_flags[@]+"''${entry_flags[@]}"} \
          --require-pubkey-matches "$key" \
          ${extraCliArgs} \
          "$bundle" >"$tmp_log" 2>&1; then
        while IFS= read -r wline; do
          echo "WARN: user=$user fingerprint=SHA256:$fingerprint ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
        done < <(grep '^WARN:' "$tmp_log" || true)
        if [ "$enforcement_mode" = "filter-keys" ]; then
          printf '%s\n' "$key" >> "$stage_dir/$user"
        fi
      else
        msg="syna-ssh: user=$user verifier rejected SHA256:$fingerprint (bundle=$bundle): $(cat "$tmp_log")"
        if [ "$lvl" = "fail" ]; then
          echo "FAIL: $msg" >&2
          if [ "$enforcement_mode" = "fail-unit" ]; then
            overall_fail=1
          else
            echo "WARN: revoked_ssh_key user=$user fingerprint=SHA256:$fingerprint" | tee -a "$tmp_warn" >&2
          fi
        else
          echo "WARN: $msg" | tee -a "$tmp_warn" >&2
          if [ "$enforcement_mode" = "filter-keys" ]; then
            printf '%s\n' "$key" >> "$stage_dir/$user"
          fi
        fi
      fi
    done < ${activationTsv}

    ${hostKeysActivationBlock}

    if [ "$enforcement_mode" = "filter-keys" ]; then
      install -d -m 0755 -o root -g root /run/syna/authorized_keys.d
      while IFS= read -r u || [ -n "$u" ]; do
        [ -z "$u" ] && continue
        chown root:root "$stage_dir/$u"
        chmod 0644 "$stage_dir/$u"
        mv -f "$stage_dir/$u" "/run/syna/authorized_keys.d/$u"
      done < ${managedUsersFile}
      for existing in /run/syna/authorized_keys.d/*; do
        [ -e "$existing" ] || continue
        base=$(basename "$existing")
        if ! grep -Fxq "$base" ${managedUsersFile}; then
          rm -f "$existing"
        fi
      done
    fi

    chmod 0644 "$tmp_warn"
    mv -f "$tmp_warn" /run/syna/ssh.warnings

    if [ "$overall_fail" -ne 0 ]; then
      echo "syna-ssh: aborting activation due to attestation or policy failures" >&2
      exit 1
    fi
  '';

  # ---------------------------------------------------------------------------
  # Interactive SSH login warning snippet.
  # ---------------------------------------------------------------------------
  warnOnLoginSnippet =
    let
      groupPattern = lib.concatMapStringsSep "|" lib.escapeShellArg cfg.requireForGroups;
      groupCheck = lib.optionalString (cfg.requireForGroups != [ ]) ''
        for _syna_g in $(id -Gn 2>/dev/null); do
          case "$_syna_g" in
            ${groupPattern})
              _syna_is_priv=1
              break
              ;;
          esac
        done
      '';
    in ''
      if [ -n "''${SSH_CONNECTION:-}" ]; then
        _syna_is_priv=0
        if [ "$(id -u)" -eq 0 ]; then
          _syna_is_priv=1
        else
          ${groupCheck}
          :
        fi
        if [ "$_syna_is_priv" -eq 1 ]; then
          if [ -s /run/syna/ssh.warnings ] || [ -s /run/syna/ssh.github.warnings ] || [ -s /run/syna/agenix.warnings ]; then
            printf '\n=== syna attestation & key-policy warnings ===\n' >&2
            [ -s /run/syna/ssh.warnings ] && cat /run/syna/ssh.warnings >&2
            [ -s /run/syna/ssh.github.warnings ] && cat /run/syna/ssh.github.warnings >&2
            [ -s /run/syna/agenix.warnings ] && cat /run/syna/agenix.warnings >&2
            printf '==============================================\n\n' >&2
          fi
        elif [ -s /run/syna/ssh.warnings ] || [ -s /run/syna/ssh.github.warnings ]; then
          _syna_u="''${USER:-$(id -un 2>/dev/null || true)}"
          _syna_matched=$({ grep -F "user=''${_syna_u} " /run/syna/ssh.warnings 2>/dev/null; grep -F "user=''${_syna_u} " /run/syna/ssh.github.warnings 2>/dev/null; } || true)
          if [ -n "$_syna_matched" ]; then
            printf '\n=== syna SSH key warnings (user=%s) ===\n' "$_syna_u" >&2
            printf '%s\n' "$_syna_matched" >&2
            printf '==========================================\n\n' >&2
          fi
        fi
        unset _syna_is_priv _syna_g _syna_u _syna_matched
      fi
    '';

  # ---------------------------------------------------------------------------
  # Assertions.
  # ---------------------------------------------------------------------------
  authorizedKeysFiles = config.services.openssh.authorizedKeysFiles or [ ];
  authorizedKeysCommand = config.services.openssh.authorizedKeysCommand or "";

  storeRoot = builtins.storeDir;
  isStorePath = p: lib.hasPrefix storeRoot (toString p);

  allCheckedUsers = lib.unique (privilegedUsers ++ managedUsers);

  dangerousDirectives = [
    "authorizedkeysfile"
    "authorizedkeyscommand"
    "authorizedprincipalsfile"
    "trustedusercakeys"
  ];

  isDirectiveDisabled = v:
    v == null || v == "" || v == [ ] || lib.toLower (toString v) == "none";

  findDangerousSettings = attrs:
    let
      badNames = lib.filter
        (k:
          lib.elem (lib.toLower k) dangerousDirectives
          && !(isDirectiveDisabled attrs.${k}))
        (lib.attrNames attrs);
    in
    map (k: { key = k; value = attrs.${k}; }) badNames;

  extractDirective = line:
    let
      norm = lib.toLower (lib.replaceStrings [ "\t" ] [ " " ] line);
      firstWord = builtins.head (lib.splitString " " norm);
    in
    builtins.head (lib.splitString "=" firstWord);

  extraConfigMatchViolations =
    let
      rawLines = lib.splitString "\n" (config.services.openssh.extraConfig or "");
      cleanLines = lib.filter
        (l: l != "" && !(lib.hasPrefix "#" l))
        (map lib.trim rawLines);
      step = acc: line:
        let
          directive = extractDirective line;
          isMatch = directive == "match";
          inMatch = acc.inMatch || isMatch;
          isForbidden = acc.inMatch && lib.elem directive dangerousDirectives;
        in
        {
          inherit inMatch;
          violations = acc.violations ++ lib.optional isForbidden line;
        };
    in
    (lib.foldl' step { inMatch = false; violations = [ ]; } cleanLines).violations;

  matchBlockViolations =
    let
      blocks = config.services.openssh.matchBlocks or { };
      checkOne = blockName: blk:
        let
          directAttrs = lib.filterAttrs (k: _: k != "settings" && k != "extraConfig") blk;
          directBad = findDangerousSettings directAttrs;
          settingsBad = findDangerousSettings (blk.settings or { });
          extraLines = lib.filter
            (l: l != "" && !(lib.hasPrefix "#" l))
            (map lib.trim (lib.splitString "\n" (blk.extraConfig or "")));
          extraBad = lib.filter
            (line: lib.elem (extractDirective line) dangerousDirectives)
            extraLines;
        in
        (map (x: "services.openssh.matchBlocks.${blockName}.${x.key}") (directBad ++ settingsBad))
        ++ (map (l: "services.openssh.matchBlocks.${blockName}.extraConfig (`${l}`)") extraBad);
    in
    lib.concatLists (lib.mapAttrsToList checkOne blocks);

  settingsViolations = findDangerousSettings (config.services.openssh.settings or { });

  # Submodule-shape assertions: every entry needs exactly one of attestation/waiver.
  shapeAssertions =
    lib.concatLists (
      lib.mapAttrsToList
        (user: entries:
          lib.imap0
            (i: e:
              let r = exactlyOneOfAttestationOrWaiver e; in
              {
                assertion = r.assertion;
                message =
                  "services.syna.ssh.userKeys.${user}[${toString i}]: " + r.message;
              })
            entries)
        cfg.userKeys)
    ++ lib.optionals cfg.hostKeys.enable (
      lib.imap0
        (i: e:
          let r = exactlyOneOfAttestationOrWaiver e; in
          {
            assertion = r.assertion;
            message =
              "services.syna.ssh.hostKeys.entries[${toString i}]: " + r.message;
          })
        cfg.hostKeys.entries);

  overrideAssertions =
    lib.concatLists (
      lib.mapAttrsToList
        (user: entries:
          lib.imap0
            (i: e:
              let
                relaxesUv = cfg.policy.requireUserVerification && e.requireUserVerification == false;
                relaxesTouch = cfg.policy.requireTouch && e.requireTouch == false;
                hasComment = e.comment != null && lib.trim e.comment != "";
                relaxedFields =
                  lib.optional relaxesUv "requireUserVerification"
                  ++ lib.optional relaxesTouch "requireTouch";
              in
              {
                assertion = !(relaxesUv || relaxesTouch) || hasComment;
                message =
                  "services.syna.ssh.userKeys.${user}[${toString i}]: relaxing "
                  + lib.concatStringsSep " and " relaxedFields
                  + " below services.syna.ssh.policy requires a non-empty `comment` "
                  + "(e.g. \"user verification is done through fafnir, but cannot be attested\").";
              })
            entries)
        cfg.userKeys);

  forbidDynamicAssertions =
    lib.optionals cfg.forbidDynamicKeys (
      # Sole-writer across BOTH privilegedUsers and managedUsers: reject keys
      # injected via `keyFiles` or via foreign/undeclared `.keys`.
      (map
        (u: {
          assertion =
            let kf = config.users.users.${u}.openssh.authorizedKeys.keyFiles or [ ];
            in (config.users.users.${u} or null) == null || kf == [ ];
          message =
            "services.syna.ssh: user `${u}` has "
            + "`users.users.${u}.openssh.authorizedKeys.keyFiles` set. "
            + "Dynamic key sources cannot be statically attested. Move the "
            + "keys into `services.syna.ssh.userKeys.${u}` or set "
            + "forbidDynamicKeys = false.";
        })
        allCheckedUsers)
      ++ (map
        (u:
          let
            declared = map (e: e.key) (cfg.userKeys.${u} or [ ]);
            actual = config.users.users.${u}.openssh.authorizedKeys.keys or [ ];
            extraneous = lib.subtractLists declared actual;
          in {
            assertion = (config.users.users.${u} or null) == null || extraneous == [ ];
            message =
              "services.syna.ssh: user `${u}` has SSH key(s) in "
              + "`users.users.${u}.openssh.authorizedKeys.keys` not declared "
              + "in `services.syna.ssh.userKeys.${u}`: "
              + lib.concatMapStringsSep ", " (k: "`${k}`") extraneous
              + ". Move them under syna or set forbidDynamicKeys = false.";
          })
        allCheckedUsers)
      ++ [{
        assertion = isDirectiveDisabled authorizedKeysCommand;
        message =
          "services.syna.ssh: services.openssh.authorizedKeysCommand is set "
          + "(`${toString authorizedKeysCommand}`). This bypasses static "
          + "attestation. Disable it or set forbidDynamicKeys = false.";
      }]
      ++ (map
        (p: {
          assertion =
            let s = toString p;
            in !(lib.hasPrefix "/" s)
               || isStorePath s
               || lib.hasPrefix "/etc/ssh/" s
               || (cfg.enforcementMode == "filter-keys" && s == "/run/syna/authorized_keys.d/%u");
          message =
            "services.syna.ssh: services.openssh.authorizedKeysFiles entry "
            + "`${toString p}` is an absolute non-store, non-/etc/ssh path; "
            + "this can be mutated outside Nix. Use a relative `%h/...` "
            + "template, a /nix/store path, or /etc/ssh/...";
        })
        authorizedKeysFiles)
      ++ [{
        assertion = extraConfigMatchViolations == [ ];
        message =
          "services.syna.ssh: services.openssh.extraConfig contains forbidden "
          + "directive(s) inside a `Match` block ("
          + lib.concatStringsSep "; " extraConfigMatchViolations
          + "). Match-scoped overrides bypass syna. Remove them or set "
          + "forbidDynamicKeys = false.";
      }]
      ++ [{
        assertion = matchBlockViolations == [ ];
        message =
          "services.syna.ssh: services.openssh.matchBlocks contains forbidden "
          + "key/CA override(s): "
          + lib.concatStringsSep ", " matchBlockViolations
          + ". Remove them or set forbidDynamicKeys = false.";
      }]
      ++ (map
        (x: {
          assertion = false;
          message =
            "services.syna.ssh: services.openssh.settings.${x.key} is set to "
            + "`${toString x.value}`. This bypasses syna authorized_keys "
            + "attestation. Set it to `none` (or null) or set "
            + "forbidDynamicKeys = false.";
        })
        settingsViolations)
    );

  hostKeyDeclaredPaths = map (e: e.path) cfg.hostKeys.entries;
  duplicateHostKeyPaths =
    let
      counts = lib.foldl'
        (acc: p: acc // { ${p} = (acc.${p} or 0) + 1; })
        { }
        hostKeyDeclaredPaths;
    in
    lib.filter (p: counts.${p} > 1) (lib.attrNames counts);
  missingHostKeyEntries =
    lib.filter (p: !(lib.elem p hostKeyDeclaredPaths)) opensshHostKeyPaths;

  hostKeysAssertions =
    lib.optionals cfg.hostKeys.enable (
      [{
        assertion = duplicateHostKeyPaths == [ ];
        message =
          "services.syna.ssh.hostKeys.entries declares duplicate host key path(s): "
          + lib.concatStringsSep ", " duplicateHostKeyPaths;
      }]
      ++ lib.optionals cfg.hostKeys.requireAttestation [{
        assertion = missingHostKeyEntries == [ ];
        message =
          "services.syna.ssh.hostKeys.requireAttestation is enabled, but "
          + "services.openssh.hostKeys path(s) have no entry in "
          + "services.syna.ssh.hostKeys.entries: "
          + lib.concatStringsSep ", " missingHostKeyEntries;
      }]
    );

  # ---------------------------------------------------------------------------
  # Generated policy JSON for `syna check-github`.
  #
  # Mirror of the fields `run_check_github` reads: the SSH section's
  # `githubUsers` mapping, the `userKeys` entries (key line plus
  # attestation/waiver presence), and `warningsFile`. The JSON is built
  # at eval time from the same options the activation script uses, so
  # build-time verification derivations stay offline: nothing fetches
  # here, only the daily timer service below runs the fetch at runtime.
  # ---------------------------------------------------------------------------
  githubPolicyJson =
    let
      toJson = v: builtins.toJSON v;
      userKeysJson = lib.mapAttrs
        (user: entries:
          map
            (e: {
              key = e.key;
            } // lib.optionalAttrs (e.attestation != null) {
              attestation = toString e.attestation;
            } // lib.optionalAttrs (e.waiver != null) {
              waiver = e.waiver;
            })
            entries)
        cfg.userKeys;
    in
    pkgs.writeText "syna-policy.json" (toJson {
      ssh = {
        enable = cfg.enable;
        # Separate from the enforce-written ssh.warnings so neither writer
        # clobbers the other; the warnOnLogin snippet shows both files.
        warningsFile = "/run/syna/ssh.github.warnings";
        githubUsers = cfg.githubUsers;
        userKeys = userKeysJson;
      };
    });

  githubCheckScript = ''
    set -eu
    install -d -m 0755 -o root -g root /run/syna
    ${syna}/bin/syna check-github --config ${githubPolicyJson} --write-warnings
  '';

  servicePath = [
    opensshPkg
    pkgs.coreutils
    pkgs.gawk
    pkgs.gnugrep
    pkgs.gnused
    pkgs.getent
    pkgs.openssl
  ];

in
{
  imports = [ ./_common.nix ];

  options.services.syna.ssh = {
    enable = lib.mkEnableOption "syna privileged SSH key attestation enforcement";

    level = lib.mkOption {
      type = levelEnum;
      default = "fail";
      description = "Global enforcement level (off | warn | fail).";
    };

    perUserLevel = lib.mkOption {
      type = lib.types.attrsOf levelEnum;
      default = { };
      description = "Per-user override of the global level.";
    };

    enforcementMode = lib.mkOption {
      type = lib.types.enum [ "filter-keys" "fail-unit" ];
      default = "filter-keys";
      description = ''
        How verification failures are enforced at runtime:
        - `"filter-keys"` (default): `syna-ssh-verify.service` populates
          `/run/syna/authorized_keys.d/%u` only with keys that pass
          attestation/non-expired-waiver and `keyPolicy`, logging revocations
          without stopping `sshd.service` for compliant users.
        - `"fail-unit"`: `syna-ssh-verify.service` fails and blocks `sshd.service`
          when `level == "fail"`.
      '';
    };

    warnOnLogin = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Print relevant `/run/syna/*.warnings` entries during interactive SSH
        shell startup.
      '';
    };

    requireForGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "wheel" ];
      description = "Group names whose members are treated as privileged.";
    };

    requireForUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional usernames treated as privileged.";
    };

    userKeys = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf userKeyEntryType);
      default = { };
      example = lib.literalExpression ''
        {
          alice = [
            { key = "ssh-ed25519 AAAA... yubi"; attestation = ./alice-yubi.syna; }
            { key = "ssh-ed25519 AAAA... recovery";
              waiver = { justification = "offline recovery"; expires = "2026-08-01"; }; }
          ];
          root = [ ];
        }
      '';
      description = ''
        Authoritative per-user authorized_keys list. Each entry pairs a key
        line with either an attestation bundle path or a (justified, expiring)
        waiver. The module installs every entry's `key` into
        `users.users.<u>.openssh.authorizedKeys.keys`.
      '';
    };

    hostKeys = lib.mkOption {
      type = hostKeysType;
      default = { };
      description = "Opt-in SSH host key policy and attestation verification.";
    };

    githubUsers = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = { alice = "alice-gh"; bob = "bob-gh"; };
      description = ''
        Per-user GitHub login mapping (SSH user -> GitHub login) fed into
        the generated policy JSON as `ssh.githubUsers`. The daily
        `syna-ssh-github-check` timer (see `githubCheck.enable`) fetches
        `https://github.com/<login>.keys` for each mapped user and warns
        about published keys that are untracked in, or unproven by,
        `userKeys`. `enforce` and build-time checks never read this and
        stay offline.
      '';
    };

    githubCheck = lib.mkOption {
      type = lib.types.submodule {
        options = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = ''
              Run `syna check-github` daily (after `network-online.target`)
              against the generated policy JSON, writing GitHub key
              warnings to `/run/syna/ssh.github.warnings` so `warnOnLogin`
              shows them next to `/run/syna/ssh.warnings`. Requires
              `githubUsers` to be non-empty to warn about anything; an
              empty mapping still runs and writes an empty warnings file.
            '';
          };
        };
      };
      default = { };
      description = "Opt-in daily GitHub-published key checks.";
    };

    policy = lib.mkOption {
      type = policyType;
      default = { };
      description = "Verifier policy flags forwarded to every invocation.";
    };

    extraVerifierArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra CLI arguments appended to every verifier invocation.";
    };

    forbidDynamicKeys = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        When true, refuses configurations that introduce keys outside of
        `services.syna.ssh.userKeys.<u>`. Rejects `keyFiles`, undeclared
        `authorizedKeys.keys` on any privileged or managed user,
        `authorizedKeysCommand`, mutable `authorizedKeysFiles`, Match-scoped
        `AuthorizedKeysFile`/`AuthorizedKeysCommand`/`AuthorizedPrincipalsFile`/
        `TrustedUserCAKeys` in `extraConfig` or `matchBlocks`, and global
        `settings` overrides for those directives.
      '';
    };

    testMode = lib.mkOption {
      type = lib.types.bool;
      default = false;
      internal = true;
      description = "Internal: pass --test-mode to the verifier.";
    };

    testEnv = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      internal = true;
      description = "Internal: extra env vars exported around verifier calls.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = shapeAssertions ++ overrideAssertions ++ forbidDynamicAssertions ++ hostKeysAssertions;

    # Require user verification (PIN/biometric/UV) for SSH user keys by default;
    # hostKeys.policy remains independent (false by default).
    services.syna.ssh.policy.requireUserVerification = lib.mkDefault true;

    # Inherit profile and keyPolicy from ssh.policy for hostKeys unless overridden,
    # while keeping requireTouch/requireUserVerification independent (false by default).
    services.syna.ssh.hostKeys.policy.profile = lib.mkDefault cfg.policy.profile;
    services.syna.ssh.hostKeys.policy.keyPolicy =
      lib.mkIf (cfg.hostKeys.policy.profile == cfg.policy.profile) {
        classical = {
          allow = lib.mkOverride 900 cfg.policy.keyPolicy.classical.allow;
          minRsaBits = lib.mkOverride 900 cfg.policy.keyPolicy.classical.minRsaBits;
          minEccBits = lib.mkOverride 900 cfg.policy.keyPolicy.classical.minEccBits;
        };
        hybrid = {
          allow = lib.mkOverride 900 cfg.policy.keyPolicy.hybrid.allow;
          minRsaBits = lib.mkOverride 900 cfg.policy.keyPolicy.hybrid.minRsaBits;
          minEccBits = lib.mkOverride 900 cfg.policy.keyPolicy.hybrid.minEccBits;
        };
        purePqc = {
          allow = lib.mkOverride 900 cfg.policy.keyPolicy.purePqc.allow;
        };
        minPqcCategory = lib.mkOverride 900 cfg.policy.keyPolicy.minPqcCategory;
        curveAllowlist = lib.mkOverride 900 cfg.policy.keyPolicy.curveAllowlist;
        enforceAfter = lib.mkOverride 900 cfg.policy.keyPolicy.enforceAfter;
      };

    warnings =
      (map
        (e:
          "syna-ssh: unattestable_user_key_exempt user=${e.user} "
          + "fingerprint=SHA256:${e.fingerprint} reason=${e.waiver.justification} "
          + "expires=${e.waiver.expires}")
        waivedEntries)
      ++ lib.optionals cfg.hostKeys.enable (
        map
          (e:
            "syna-ssh: unattestable_host_key_exempt path=${e.path} "
            + "reason=${e.waiver.justification} expires=${e.waiver.expires}")
          (lib.filter (e: e.waiver != null) cfg.hostKeys.entries));

    # Install authorized_keys for every managed user. We do not mkForce:
    # foreign contributions are caught by the forbidDynamic assertion above
    # and produce a named error, instead of being silently dropped.
    users.users = lib.mapAttrs
      (user: entries: {
        openssh.authorizedKeys.keys = map (e: e.key) entries;
      })
      cfg.userKeys;

    # Lock sshd to either /etc/ssh/authorized_keys.d/%u (fail-unit mode) or
    # /run/syna/authorized_keys.d/%u (filter-keys mode) so sshd cannot read
    # user-home `~/.ssh/authorized_keys`.
    services.openssh.authorizedKeysFiles = lib.mkIf cfg.forbidDynamicKeys (
      lib.mkForce (
        if cfg.enforcementMode == "filter-keys"
        then [ "/run/syna/authorized_keys.d/%u" ]
        else [ "/etc/ssh/authorized_keys.d/%u" ]
      )
    );

    system.checks = [ verifyDerivation ];

    systemd.services.syna-ssh-verify = {
      description = "Verify hardware attestation and keyPolicy for SSH keys";
      wantedBy = [ "multi-user.target" ];
      requiredBy = lib.optionals (
        (cfg.enforcementMode == "fail-unit" && cfg.level == "fail")
        || (cfg.hostKeys.enable && hostKeysLevel == "fail")
      ) [
        "sshd.service"
      ];
      after = [ "users.target" "local-fs.target" ]
        ++ lib.optional cfg.hostKeys.enable "sshd-keygen.service";
      before = [
        "sshd.service"
        "multi-user.target"
        "agenix.service"
        "agenix-new-generation.service"
        "ragenix.service"
      ];
      unitConfig.DefaultDependencies = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      path = servicePath;
      script = activationScript;
    };

    systemd.services.syna-ssh-verify-daily = {
      description = "Daily re-verification of SSH key attestation, waivers, and keyPolicy";
      after = [ "users.target" "local-fs.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = false;
      };
      path = servicePath;
      script = activationScript;
    };

    systemd.timers.syna-ssh-verify = {
      description = "Daily timer for syna SSH attestation and waiver expiry checks";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "daily";
        Persistent = true;
        Unit = "syna-ssh-verify-daily.service";
      };
    };

    systemd.services.syna-ssh-github-check = lib.mkIf cfg.githubCheck.enable {
      description = "Warn about GitHub-published SSH keys untracked or unproven in syna config";
      after = [ "network-online.target" "syna-ssh-verify.service" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = false;
      };
      path = servicePath;
      script = githubCheckScript;
    };

    systemd.timers.syna-ssh-github-check = lib.mkIf cfg.githubCheck.enable {
      description = "Daily timer for syna GitHub-published SSH key checks";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "daily";
        Persistent = true;
        Unit = "syna-ssh-github-check.service";
      };
    };

    environment.interactiveShellInit = lib.mkIf cfg.warnOnLogin warnOnLoginSnippet;
  };
}
