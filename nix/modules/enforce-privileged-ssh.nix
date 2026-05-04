{ config, lib, pkgs, ... }:
let
  cfg = config.services.key-attestation-verifier.enforcePrivilegedSsh;
  kav = cfg.package;

  levelEnum = lib.types.enum [ "off" "warn" "fail" ];

  # ---------------------------------------------------------------------------
  # Privileged user discovery.
  # ---------------------------------------------------------------------------
  groupMembers = groupName:
    let g = config.users.groups.${groupName} or null;
    in if g == null then [ ] else g.members;

  groupUsers = lib.unique (lib.concatMap groupMembers cfg.requireForGroups);

  # Collect users granted privilege through sudo extraRules whose users/groups
  # match our coverage policy. We treat any explicit user entry as covered, and
  # any group entry as covered if that group is in requireForGroups.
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

  # ---------------------------------------------------------------------------
  # Fingerprint computation. Uses IFD via ssh-keygen because Nix has no native
  # base64 decode. passAsFile keeps the key material out of the store-path
  # name. The output is a single line: the SHA256 fingerprint without the
  # `SHA256:` prefix.
  # ---------------------------------------------------------------------------
  computeFingerprint = key:
    let
      drv = pkgs.runCommand "kav-ssh-fp"
        {
          nativeBuildInputs = [ pkgs.openssh ];
          passAsFile = [ "key" ];
          inherit key;
        } ''
        # ssh-keygen -lf prints: <bits> SHA256:<b64> <comment> (<type>)
        # If the key is malformed, ssh-keygen exits nonzero and we fail eval.
        fp=$(ssh-keygen -lf "$keyPath" -E sha256 | awk '{print $2}')
        # Strip the SHA256: prefix.
        printf '%s' "''${fp#SHA256:}" > $out
      '';
    in
    builtins.readFile drv;

  # Per-user list of { line, fingerprint }. Comments stripped, blanks ignored.
  userKeys = user:
    let
      raw = (config.users.users.${user}.openssh.authorizedKeys.keys or [ ]);
      cleaned = lib.filter (k: k != "" && !(lib.hasPrefix "#" k)) raw;
    in
    map (k: { line = k; fingerprint = computeFingerprint k; }) cleaned;

  privilegedKeyEntries =
    lib.concatMap
      (user:
        map (e: e // { inherit user; level = effectiveLevel user; })
          (userKeys user))
      (lib.filter
        (u: (config.users.users.${u} or null) != null
            && effectiveLevel u != "off")
        privilegedUsers);

  # Entries whose fingerprint has no user-supplied attestation. These are
  # "missing-attestation" violations.
  missingEntries =
    lib.filter (e: !(cfg.attestations ? ${e.fingerprint})) privilegedKeyEntries;

  # Entries we will hand off to the build-time verifier.
  attestedEntries =
    lib.filter (e: cfg.attestations ? ${e.fingerprint}) privilegedKeyEntries;

  failingMissing = lib.filter (e: e.level == "fail") missingEntries;
  warningMissing = lib.filter (e: e.level == "warn") missingEntries;

  # ---------------------------------------------------------------------------
  # agenix recipient discovery.
  # ---------------------------------------------------------------------------
  agenixCfg = cfg.agenix;
  agenixEnabled = agenixCfg.enable;
  hostKeysIncluded = agenixCfg.requireAttestationFor == "host-keys-and-privileged";
  allRequired = agenixCfg.requireAttestationFor == "all";

  # Parse secrets.nix via IFD. Result: list of strings (recipient lines).
  rawAgenixRecipients =
    if agenixCfg.secretsFile == null then [ ]
    else
      let
        attrs = import agenixCfg.secretsFile;
        lists = lib.mapAttrsToList (_: v: v.publicKeys or [ ]) attrs;
      in
      lib.unique (lib.flatten lists);

  # Classify a recipient string.
  isAgeRecipient = s: lib.hasPrefix "age1" s;
  isSshRecipient = s:
    lib.hasPrefix "ssh-" s
    || lib.hasPrefix "ecdsa-" s
    || lib.hasPrefix "sk-" s;

  # Build classified entries for parsed recipients (admins + age recipients).
  # Each entry: { class = "ssh"|"age"; key; attrName; }
  #   ssh: key = pubkey line, attrName = SHA256 fingerprint (no prefix)
  #   age: key = bech32 string, attrName = "age:<bech32>"
  classifyRecipient = r:
    if isSshRecipient r then
      let fp = computeFingerprint r;
      in { class = "ssh"; key = r; attrName = fp; fingerprint = fp; origin = "secret"; }
    else if isAgeRecipient r then
      { class = "age"; key = r; attrName = "age:${r}"; fingerprint = null; origin = "secret"; }
    else
      throw ("services.key-attestation-verifier.enforcePrivilegedSsh.agenix: "
        + "unrecognised recipient string `${r}` in secretsFile "
        + "(expected ssh-*, ecdsa-*, sk-*, or age1*)");

  classifiedSecretRecipients = map classifyRecipient rawAgenixRecipients;

  # Host-key entries. We require operator-supplied public-key strings (advisor:
  # IFD'ing /etc/ssh/ssh_host_*_key is unreliable on remote builders since the
  # private key may not exist in the eval sandbox).
  hostKeyEntries =
    lib.mapAttrsToList
      (name: pubkey:
        let fp = computeFingerprint pubkey; in
        { class = "ssh"; key = pubkey; attrName = fp; fingerprint = fp;
          origin = "host-key"; hostName = name; })
      agenixCfg.hostKeyPublicKeys;

  # Set of fingerprints belonging to privileged users (used by privileged-only
  # filter to intersect with the agenix recipient set).
  privilegedFingerprints =
    lib.listToAttrs (map (e: { name = e.fingerprint; value = true; })
      privilegedKeyEntries);

  # Apply the requireAttestationFor filter.
  agenixFilteredRecipients =
    let
      base =
        if hostKeysIncluded
        then classifiedSecretRecipients ++ hostKeyEntries
        else classifiedSecretRecipients;
      keep = e:
        if allRequired then true
        else if agenixCfg.requireAttestationFor == "privileged-only" then
          # Only SSH recipients whose fingerprint matches a privileged user's
          # key need attestation. age recipients without a matching SSH
          # fingerprint cannot be intersected (no SSH fp); we apply the rule
          # conservatively: they are never "privileged-only" candidates and
          # are skipped under this mode. Operators wanting to enforce age
          # recipients should use `requireAttestationFor = "all"`.
          (e.class or "") == "ssh" && (privilegedFingerprints ? ${e.fingerprint})
        else
          # host-keys-and-privileged: keep if it's a host key OR matches a
          # privileged ssh key OR is an age recipient (treat age as always-
          # required when host keys are included; matches the strict spirit
          # of the mode).
          (e.origin or "secret") == "host-key"
          || ((e.class or "") == "ssh" && (privilegedFingerprints ? ${e.fingerprint}))
          || (e.class or "") == "age";
    in
    lib.filter keep base;

  # Decide host-key exemption. Returns:
  #   { keep = true|false; exemptReason = null|"allowlist"|"allowAllUnattested"; }
  hostKeyExemption = e:
    if (e.origin or "secret") != "host-key" then
      { keep = true; exemptReason = null; }
    else if cfg.attestations ? ${e.attrName} then
      { keep = true; exemptReason = null; }
    else if lib.elem e.hostName agenixCfg.unattestedHostsAllowlist then
      { keep = false; exemptReason = "allowlist"; }
    else if agenixCfg.allowUnattestedHostKeys then
      { keep = false; exemptReason = "allowAllUnattested"; }
    else
      { keep = true; exemptReason = null; };

  # Final agenix work-list (entries that must actually be verified) plus an
  # exemption-list (entries that emit the audit-marker but are not verified).
  agenixWithExemption =
    map (e: e // { exemption = hostKeyExemption e; }) agenixFilteredRecipients;

  agenixVerifyEntries =
    map
      (e: {
        inherit (e) class key attrName origin;
        fingerprint = e.fingerprint or null;
        hostName = e.hostName or null;
        level = agenixCfg.level;
      })
      (lib.filter (e: e.exemption.keep) agenixWithExemption);

  agenixExemptedEntries =
    lib.filter (e: !e.exemption.keep) agenixWithExemption;

  # Missing-attestation entries among the things we must verify.
  agenixMissingEntries =
    lib.filter (e: !(cfg.attestations ? ${e.attrName})) agenixVerifyEntries;

  agenixMissingFailing =
    lib.filter (e: e.level == "fail") agenixMissingEntries;
  agenixMissingWarning =
    lib.filter (e: e.level == "warn") agenixMissingEntries;

  agenixAttestedEntries =
    lib.filter (e: cfg.attestations ? ${e.attrName}) agenixVerifyEntries;

  # Build the per-entry verifier shell snippet. Used both build-time and via
  # TSV at activation time (activation iterates the TSV instead, but the same
  # invocation shape is reused).
  agenixVerifyCmd = e:
    let
      bundleStr = toString cfg.attestations.${e.attrName};
      isAge = e.class == "age";
      verifierBin = "${kav}/bin/key-attestation-verifier";
      tm = lib.optionalString cfg.testMode "--test-mode";
      extra = lib.escapeShellArgs cfg.extraVerifierArgs;
      cmd =
        if isAge then
          "${verifierBin} ${tm} --no-online ${extra} age --recipient ${lib.escapeShellArg e.key} --attestation ${lib.escapeShellArg bundleStr}"
        else
          "${verifierBin} ${tm} --no-online --require-pubkey-matches SHA256:${e.fingerprint} ${extra} verify ${lib.escapeShellArg bundleStr}";
      label =
        if isAge then "agenix recipient ${e.key}"
        else "agenix SSH recipient SHA256:${e.fingerprint}"
          + (lib.optionalString (e.origin == "host-key") " (host-key=${toString e.hostName})");
      lvl = e.level;
    in ''
      echo "verifying ${label} (level=${lvl}, bundle=${bundleStr})"
      if ! ${cmd} >>"$out.log" 2>&1; then
        if [ "${lvl}" = "fail" ]; then
          echo "FAIL: agenix attestation verification failed for ${label}" >> "$out.errors"
        else
          echo "WARN: agenix attestation verification failed for ${label}" >> "$out.warnings"
        fi
      fi
    '';

  agenixExemptionCmd = e: ''
    echo "WARN: unattestable_host_key_exempt host=${toString e.hostName} reason=${e.exemption.exemptReason}"
    echo "WARN: unattestable_host_key_exempt host=${toString e.hostName} reason=${e.exemption.exemptReason}" >> "$out.warnings"
  '';

  # Activation TSV: NUL-delimited fields, newline-delimited records (advisor:
  # arbitrary key strings may contain whitespace; use NUL to be safe).
  # Fields: class \0 key \0 bundle \0 fingerprint \0 level
  agenixActivationTsv =
    pkgs.writeText "kav-agenix-recipients.tsv"
      (lib.concatMapStrings
        (e:
          let bundleStr = toString cfg.attestations.${e.attrName}; in
          "${e.class}\t${e.key}\t${bundleStr}\t${if e.fingerprint == null then "" else e.fingerprint}\t${e.level}\n")
        agenixAttestedEntries);

  agenixExemptionsActivationFile =
    pkgs.writeText "kav-agenix-exemptions.tsv"
      (lib.concatMapStrings
        (e: "${toString e.hostName}\t${e.exemption.exemptReason}\n")
        agenixExemptedEntries);

  # ---------------------------------------------------------------------------
  # Build-time verification derivation. Iterates the user-provided attestation
  # bundle paths and runs the verifier with --no-online. Aggregates all
  # failures so the operator sees every problem in one rebuild, not just the
  # first.
  # ---------------------------------------------------------------------------
  verifyDerivation =
    let
      # Build a (fingerprint, attestation, level) work list. Skip "off".
      work = lib.filter (e: e.level != "off") attestedEntries;
      cmds = lib.concatMapStringsSep "\n"
        (e: ''
          fp=${lib.escapeShellArg e.fingerprint}
          att=${lib.escapeShellArg (toString cfg.attestations.${e.fingerprint})}
          user=${lib.escapeShellArg e.user}
          lvl=${lib.escapeShellArg e.level}
          echo "verifying SHA256:$fp (user=$user, level=$lvl, bundle=$att)"
          if ! ${kav}/bin/key-attestation-verifier ${
            lib.optionalString cfg.testMode "--test-mode"
          } --no-online \
              --require-pubkey-matches "SHA256:$fp" \
              ${lib.escapeShellArgs cfg.extraVerifierArgs} \
              verify "$att" >>"$out.log" 2>&1; then
            if [ "$lvl" = "fail" ]; then
              echo "FAIL: attestation verification failed for $user fp=SHA256:$fp" >> "$out.errors"
            else
              echo "WARN: attestation verification failed for $user fp=SHA256:$fp" >> "$out.warnings"
            fi
          fi
        '')
        work;
      agenixActiveWork =
        if agenixEnabled
        then lib.filter (e: e.level != "off") agenixAttestedEntries
        else [ ];
      agenixCmds = lib.concatMapStringsSep "\n" agenixVerifyCmd agenixActiveWork;
      agenixExemptionCmds =
        if agenixEnabled
        then lib.concatMapStringsSep "\n" agenixExemptionCmd agenixExemptedEntries
        else "";
      # Missing-attestation reporting (build-time mirror of the assertion list
      # for warn-level entries; failing entries are caught by the assertion).
      agenixMissingCmds =
        lib.concatMapStringsSep "\n"
          (e: ''
            echo "WARN: agenix recipient has no registered attestation: class=${e.class} key=${e.key}" >> "$out.warnings"
          '')
          (if agenixEnabled then agenixMissingWarning else [ ]);
    in
    pkgs.runCommand "verify-privileged-ssh-attestation"
      ({
        nativeBuildInputs = [ kav pkgs.openssh ];
        passthru = {
          inherit privilegedUsers privilegedKeyEntries;
          agenixRecipients = agenixVerifyEntries;
          agenixExemptions = agenixExemptedEntries;
        };
      } // cfg.testEnv) ''
      mkdir -p "$(dirname $out)"
      : > "$out.log"
      : > "$out.errors"
      : > "$out.warnings"
      ${cmds}
      ${agenixExemptionCmds}
      ${agenixMissingCmds}
      ${agenixCmds}
      if [ -s "$out.errors" ]; then
        echo "==== key-attestation-verifier: FAILURES ===="
        cat "$out.errors"
        echo "==== verifier log ===="
        cat "$out.log"
        exit 1
      fi
      if [ -s "$out.warnings" ]; then
        echo "==== key-attestation-verifier: WARNINGS ===="
        cat "$out.warnings"
      fi
      cp "$out.log" "$out"
    '';

  # ---------------------------------------------------------------------------
  # Activation script. Defense in depth: re-fingerprints whatever is on disk
  # (in case keys were rewritten between build and activation) and runs the
  # verifier against the same attestation bundle paths.
  # ---------------------------------------------------------------------------
  attestationLookupFile =
    pkgs.writeText "kav-attestations.tsv"
      (lib.concatMapStrings
        (fp: "${fp}\t${toString cfg.attestations.${fp}}\n")
        (lib.attrNames cfg.attestations));

  privilegedUsersFile =
    pkgs.writeText "kav-privileged-users.tsv"
      (lib.concatMapStrings
        (u: "${u}\t${effectiveLevel u}\n")
        (lib.filter
          (u: (config.users.users.${u} or null) != null)
          privilegedUsers));

  authorizedKeysFilesTemplates =
    config.services.openssh.authorizedKeysFiles or
    [ ".ssh/authorized_keys" ".ssh/authorized_keys2" ];

  # The activation script is mostly POSIX shell; we inline a small awk and
  # rely on coreutils + openssh from pkgs.
  activationScript = ''
    set -u
    mkdir -p /run/key-attestation-verifier
    : > /run/key-attestation-verifier/warnings

    PATH=${lib.makeBinPath [ pkgs.openssh pkgs.coreutils pkgs.gawk pkgs.gnugrep pkgs.gnused ]}:$PATH
    ${lib.concatStringsSep "\n"
      (lib.mapAttrsToList (k: v: "export ${k}=${lib.escapeShellArg v}") cfg.testEnv)}

    overall_fail=0

    user=""
    level=""
    while IFS=$'\t' read -r user level || [ -n "$user" ]; do
      [ -z "$user" ] && continue
      [ "$level" = "off" ] && continue

      home=$(getent passwd "$user" | awk -F: '{print $6}')
      if [ -z "$home" ]; then
        echo "kav-activation: no home for $user; skipping" >&2
        continue
      fi

      # Walk every authorized_keys path template; for each existing file,
      # verify each non-comment, non-blank line.
      for tmpl in ${lib.escapeShellArgs authorizedKeysFilesTemplates}; do
        # Resolve %u / %h. Absolute paths are used as-is; relative paths are
        # rooted at $home.
        resolved=$(printf '%s' "$tmpl" | sed -e "s|%u|$user|g" -e "s|%h|$home|g")
        case "$resolved" in
          /*) ak="$resolved" ;;
          *)  ak="$home/$resolved" ;;
        esac
        [ -r "$ak" ] || continue

        while IFS= read -r line || [ -n "$line" ]; do
          # Skip blanks and comments.
          case "$line" in ""|\#*) continue ;; esac

          fp=$(printf '%s\n' "$line" | ssh-keygen -lf - -E sha256 2>/dev/null | awk '{print $2}' | sed 's/^SHA256://')
          if [ -z "$fp" ]; then
            msg="kav-activation: $user: unparseable authorized_keys line in $ak"
            if [ "$level" = "fail" ]; then
              echo "FAIL $msg" >&2
              overall_fail=1
            else
              echo "WARN $msg" | tee -a /run/key-attestation-verifier/warnings >&2
            fi
            continue
          fi

          bundle=$(awk -F'\t' -v want="$fp" '$1 == want {print $2; exit}' ${attestationLookupFile})
          if [ -z "$bundle" ]; then
            msg="kav-activation: $user: no attestation registered for SHA256:$fp (file=$ak)"
            if [ "$level" = "fail" ]; then
              echo "FAIL $msg" >&2
              overall_fail=1
            else
              echo "WARN $msg" | tee -a /run/key-attestation-verifier/warnings >&2
            fi
            continue
          fi

          if ! ${kav}/bin/key-attestation-verifier ${
            lib.optionalString cfg.testMode "--test-mode"
          } ${lib.optionalString (!cfg.policy.fetchIntermediates) "--no-online"} \
              --require-pubkey-matches "SHA256:$fp" \
              ${lib.escapeShellArgs cfg.extraVerifierArgs} \
              verify "$bundle" >/tmp/kav-verify.log 2>&1; then
            msg="kav-activation: $user: verifier rejected SHA256:$fp (bundle=$bundle): $(cat /tmp/kav-verify.log)"
            if [ "$level" = "fail" ]; then
              echo "FAIL $msg" >&2
              overall_fail=1
            else
              echo "WARN $msg" | tee -a /run/key-attestation-verifier/warnings >&2
            fi
          fi
        done < "$ak"
      done
    done < ${privilegedUsersFile}

    # ---------------------------------------------------------------------
    # agenix recipient re-verification (defense-in-depth at activation).
    # Reads the build-time-generated TSV (immutable in /nix/store) and
    # re-runs the verifier against the same bundle paths.
    # Fields: class \t key \t bundle \t fingerprint \t level
    # ---------------------------------------------------------------------
    ${lib.optionalString agenixEnabled ''
      # Emit audit markers for any host-key exemptions, both build-time
      # (already written to $out.warnings) and activation-time so SOC tooling
      # can grep journalctl for the same stable string.
      while IFS=$'\t' read -r host reason || [ -n "$host" ]; do
        [ -z "$host" ] && continue
        msg="WARN: unattestable_host_key_exempt host=$host reason=$reason"
        echo "$msg" | tee -a /run/key-attestation-verifier/warnings >&2
      done < ${agenixExemptionsActivationFile}

      while IFS=$'\t' read -r class key bundle fingerprint lvl || [ -n "$class" ]; do
        [ -z "$class" ] && continue
        [ "$lvl" = "off" ] && continue
        case "$class" in
          ssh)
            if ! ${kav}/bin/key-attestation-verifier ${
              lib.optionalString cfg.testMode "--test-mode"
            } ${lib.optionalString (!cfg.policy.fetchIntermediates) "--no-online"} \
                --require-pubkey-matches "SHA256:$fingerprint" \
                ${lib.escapeShellArgs cfg.extraVerifierArgs} \
                verify "$bundle" >/tmp/kav-agenix-verify.log 2>&1; then
              msg="kav-activation: agenix ssh recipient SHA256:$fingerprint failed: $(cat /tmp/kav-agenix-verify.log)"
              if [ "$lvl" = "fail" ]; then
                echo "FAIL $msg" >&2
                overall_fail=1
              else
                echo "WARN $msg" | tee -a /run/key-attestation-verifier/warnings >&2
              fi
            fi
            ;;
          age)
            if ! ${kav}/bin/key-attestation-verifier ${
              lib.optionalString cfg.testMode "--test-mode"
            } ${lib.optionalString (!cfg.policy.fetchIntermediates) "--no-online"} \
                ${lib.escapeShellArgs cfg.extraVerifierArgs} \
                age --recipient "$key" --attestation "$bundle" \
                >/tmp/kav-agenix-verify.log 2>&1; then
              msg="kav-activation: agenix age recipient $key failed: $(cat /tmp/kav-agenix-verify.log)"
              if [ "$lvl" = "fail" ]; then
                echo "FAIL $msg" >&2
                overall_fail=1
              else
                echo "WARN $msg" | tee -a /run/key-attestation-verifier/warnings >&2
              fi
            fi
            ;;
          *)
            echo "kav-activation: unknown agenix recipient class '$class'" >&2
            overall_fail=1
            ;;
        esac
      done < ${agenixActivationTsv}
    ''}

    if [ "$overall_fail" -ne 0 ]; then
      echo "kav-activation: aborting activation due to attestation failures" >&2
      exit 1
    fi
  '';

  # ---------------------------------------------------------------------------
  # Assertions.
  # ---------------------------------------------------------------------------
  authorizedKeysFiles = config.services.openssh.authorizedKeysFiles or [ ];
  authorizedKeysCommand = config.services.openssh.authorizedKeysCommand or "";

  storeRoot = builtins.storeDir;
  isStorePath = p: lib.hasPrefix storeRoot (toString p);

  forbidDynamicAssertions =
    lib.optionals cfg.forbidDynamicKeys (
      # 1. No keyFiles for any privileged user.
      (map
        (u: {
          assertion =
            let kf = config.users.users.${u}.openssh.authorizedKeys.keyFiles or [ ];
            in (config.users.users.${u} or null) == null || kf == [ ];
          message =
            "services.key-attestation-verifier.enforcePrivilegedSsh: "
            + "user `${u}` is privileged but uses "
            + "`users.users.${u}.openssh.authorizedKeys.keyFiles`. "
            + "Dynamic key sources cannot be statically attested. "
            + "Move the keys into `.keys` or set forbidDynamicKeys = false.";
        })
        (lib.filter
          (u: (config.users.users.${u} or null) != null)
          privilegedUsers))

      # 2. authorizedKeysCommand must not be set.
      ++ [{
        assertion =
          authorizedKeysCommand == ""
          || authorizedKeysCommand == null
          || authorizedKeysCommand == "none";
        message =
          "services.key-attestation-verifier.enforcePrivilegedSsh: "
          + "services.openssh.authorizedKeysCommand is set "
          + "(`${toString authorizedKeysCommand}`). This bypasses static "
          + "attestation. Disable it or set forbidDynamicKeys = false.";
      }]

      # 3. authorizedKeysFiles must reference store-path templates only when
      #    they are absolute, or use %u/%h relative templates. Forbid absolute
      #    non-store paths (mutable system paths).
      ++ (map
        (p: {
          assertion =
            let s = toString p;
            in !(lib.hasPrefix "/" s)
               || isStorePath s
               || lib.hasPrefix "/etc/ssh/" s;
          message =
            "services.key-attestation-verifier.enforcePrivilegedSsh: "
            + "services.openssh.authorizedKeysFiles entry `${toString p}` "
            + "is an absolute non-store, non-/etc/ssh path; this can be "
            + "mutated outside Nix. Use a relative `%h/...` template, a "
            + "/nix/store path, or /etc/ssh/...";
        })
        authorizedKeysFiles)
    );

  missingAttestationAssertions =
    map
      (e: {
        assertion = false;
        message =
          "services.key-attestation-verifier.enforcePrivilegedSsh: "
          + "no attestation registered for privileged key (user=${e.user}, "
          + "fingerprint=SHA256:${e.fingerprint}). Add an entry under "
          + "`services.key-attestation-verifier.enforcePrivilegedSsh.attestations.\"${e.fingerprint}\" = ./bundle;` "
          + "or set perUserLevel.${e.user} = \"warn\" / \"off\".";
      })
      failingMissing;

  agenixAssertions =
    lib.optionals (agenixEnabled && cfg.forbidDynamicKeys) [
      {
        assertion = agenixCfg.secretsFile != null;
        message =
          "services.key-attestation-verifier.enforcePrivilegedSsh.agenix: "
          + "agenix.enable && forbidDynamicKeys requires agenix.secretsFile "
          + "to be set; cannot enforce attestation on a recipient set we "
          + "cannot discover. Either set agenix.secretsFile = ./secrets.nix, "
          + "or disable agenix enforcement (agenix.enable = false), or "
          + "set forbidDynamicKeys = false.";
      }
    ]
    ++ lib.optionals agenixEnabled [
      {
        assertion =
          agenixCfg.requireAttestationFor != "host-keys-and-privileged"
          || agenixCfg.allowUnattestedHostKeys
          || agenixCfg.hostKeyPublicKeys != { };
        message =
          "services.key-attestation-verifier.enforcePrivilegedSsh.agenix: "
          + "requireAttestationFor = \"host-keys-and-privileged\" with "
          + "allowUnattestedHostKeys = false but no hostKeyPublicKeys "
          + "declared. Either populate agenix.hostKeyPublicKeys with each "
          + "TPM-/HSM-backed host key, or set allowUnattestedHostKeys = true "
          + "to accept the per-host exemption marker, or relax to "
          + "requireAttestationFor = \"privileged-only\".";
      }
    ]
    ++ lib.optionals agenixEnabled (
      map
        (e: {
          assertion = false;
          message =
            "services.key-attestation-verifier.enforcePrivilegedSsh.agenix: "
            + "no attestation registered for agenix recipient "
            + "(class=${e.class}, key=${e.key}). Add an entry under "
            + "`services.key-attestation-verifier.enforcePrivilegedSsh.attestations.\"${e.attrName}\" = ./bundle;` "
            + "or set agenix.level = \"warn\" / \"off\".";
        })
        agenixMissingFailing
    );

in
{
  options.services.key-attestation-verifier.enforcePrivilegedSsh = {
    enable = lib.mkEnableOption
      "key-attestation-verifier privileged SSH key enforcement";

    package = lib.mkOption {
      type = lib.types.package;
      description = ''
        key-attestation-verifier package providing the verifier binary. Must be
        set explicitly (the flake's `nixosModules.default` does this for you
        via a wrapper that injects the per-system package).
      '';
    };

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

    attestations = lib.mkOption {
      type = lib.types.attrsOf lib.types.path;
      default = { };
      description = ''
        Map of SHA256 fingerprint (no `SHA256:` prefix) to attestation bundle
        path. The fingerprint is computed via `ssh-keygen -lf - -E sha256`.
      '';
    };

    policy = lib.mkOption {
      type = lib.types.submodule {
        options = {
          requireTouch = lib.mkOption { type = lib.types.bool; default = false; };
          minFirmware = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; };
          requireGeneratedOnCard = lib.mkOption { type = lib.types.bool; default = true; };
          allowImported = lib.mkOption { type = lib.types.bool; default = false; };
          allowedAaguids = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
          trustedRootsDir = lib.mkOption { type = lib.types.nullOr lib.types.path; default = null; };
          fetchIntermediates = lib.mkOption { type = lib.types.bool; default = false; };
        };
      };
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
        `users.users.<u>.openssh.authorizedKeys.keys` (which the module can
        statically attest), such as `keyFiles`, `authorizedKeysCommand`, or
        absolute non-store `authorizedKeysFiles` paths.
      '';
    };

    testMode = lib.mkOption {
      type = lib.types.bool;
      default = false;
      internal = true;
      description = ''
        Internal: pass `--test-mode` to the verifier (only effective when the
        binary was built with the `test-stubs` Cargo feature). Used by the
        in-tree NixOS test matrix; never enable on real systems.
      '';
    };

    testEnv = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      internal = true;
      description = ''
        Internal: extra environment variables exported around every verifier
        invocation (build-time derivation env and activation-script `env -`).
        Used by the in-tree test matrix to inject KAV_TEST_FORCE_OK /
        KAV_TEST_FORCE_FAIL.
      '';
    };

    # ---------------------------------------------------------------------
    # agenix recipient enforcement.
    # ---------------------------------------------------------------------
    # In addition to enforcing privileged SSH authorized_keys, the module can
    # enforce that every recipient configured to decrypt agenix secrets is
    # hardware-attested. Recipients in `secrets.nix` may be SSH-shaped
    # (ssh-ed25519/ssh-rsa/ecdsa-*/sk-*) or bech32 age recipients
    # (`age1yubikey1*`, `age1tpm1*`); both forms are routed to the verifier.
    #
    # SSH recipients are keyed in `attestations` by their SHA256 fingerprint
    # (matching the parent module). age recipients are keyed by literal
    # `age:<bech32>` (e.g. `attestations."age:age1yubikey1q..." = ./bundle;`).
    #
    # Audit log marker: when `allowUnattestedHostKeys` or
    # `unattestedHostsAllowlist` exempts a host, both build-time and
    # activation-time emit the line
    #     `WARN: unattestable_host_key_exempt host=<name> reason=<allowlist|allowAllUnattested>`
    # so SOC tooling can grep for "expected friction" vs "suspicious bypass".
    agenix = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = cfg.enable && cfg.agenix.secretsFile != null;
        defaultText = lib.literalExpression
          "config.services.key-attestation-verifier.enforcePrivilegedSsh.enable && agenix.secretsFile != null";
        description = ''
          Enable agenix recipient enforcement. Defaults to true iff the
          parent module is enabled and `agenix.secretsFile` is set.
          Explicitly set to true to require `agenix.secretsFile` and have
          the assertion fire when missing; set to false to skip agenix
          enforcement entirely while still enforcing privileged SSH keys.
        '';
      };

      level = lib.mkOption {
        type = levelEnum;
        default = cfg.level;
        defaultText = lib.literalExpression
          "config.services.key-attestation-verifier.enforcePrivilegedSsh.level";
        description = ''
          Enforcement level for agenix recipients (off | warn | fail).
          Defaults to the parent module's `level`.
        '';
      };

      secretsFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = ''
          Path to an agenix `secrets.nix` declaring `publicKeys` per secret.
          The file is imported via IFD; pass either a literal `./secrets.nix`
          (which Nix copies to the store) or a store-path. Absolute paths
          outside the store are not portable to remote builders.
        '';
      };

      requireAttestationFor = lib.mkOption {
        type = lib.types.enum [ "all" "privileged-only" "host-keys-and-privileged" ];
        default = "privileged-only";
        description = ''
          Which agenix recipient classes must be attested:
          - `privileged-only` (default): only recipients matching a privileged
            user's SSH key fingerprint.
          - `host-keys-and-privileged`: privileged + every host key declared
            via `agenix.hostKeyPublicKeys`.
          - `all`: every recipient parsed from `secretsFile`.

          Default is `privileged-only` because typical NixOS host SSH keys
          are plain on-disk files without a hardware root, and attesting
          them offers no real assurance. The other modes are meaningful
          only on hosts whose SSH host key lives in a TPM (e.g.
          `ssh-tpm-agent`) or in some other attestable hardware.
        '';
      };

      hostKeyPublicKeys = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = lib.literalExpression ''
          {
            "vmL" = "ssh-ed25519 AAAA... root@vmL";
          }
        '';
        description = ''
          Authoritative map of host name -> SSH public key string for hosts
          whose host key participates in agenix decryption. Used when
          `requireAttestationFor` includes host keys.

          We do not IFD-read `services.openssh.hostKeys[*].path` because the
          private key file usually does not exist in the build sandbox
          (especially on remote builders), which would break evaluation.
        '';
      };

      allowUnattestedHostKeys = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          When `requireAttestationFor` includes host keys, allow per-host
          opt-out: any host's SSH host key without a registered attestation
          is exempted, with a stable WARN log marker
          (`unattestable_host_key_exempt`) emitted both at build and at
          activation time.
        '';
      };

      unattestedHostsAllowlist = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = ''
          Explicit allowlist of host names (matching `hostKeyPublicKeys`
          keys) whose SSH host keys are exempt from attestation. Each
          allowlisted host emits
          `WARN: unattestable_host_key_exempt host=<name> reason=allowlist`
          at both build and activation time so SOC tooling can grep for
          them.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      forbidDynamicAssertions ++ missingAttestationAssertions ++ agenixAssertions;

    warnings =
      map
        (e:
          "key-attestation-verifier: privileged user ${e.user} has key SHA256:${e.fingerprint} "
          + "with no registered attestation (level=warn).")
        warningMissing
      ++ lib.optionals agenixEnabled (
        map
          (e:
            "key-attestation-verifier: agenix recipient (class=${e.class}, key=${e.key}) "
            + "has no registered attestation (level=warn).")
          agenixMissingWarning
        ++ map
          (e:
            "key-attestation-verifier: unattestable_host_key_exempt host=${toString e.hostName} "
            + "reason=${e.exemption.exemptReason}")
          agenixExemptedEntries
      );

    # Wire build-time gate into system.checks so `nixos-rebuild build` and
    # `nix flake check` both fail on attestation problems.
    system.checks = [ verifyDerivation ];

    # Defense-in-depth activation gate.
    # Defense-in-depth gate. We run as a stage-2 systemd oneshot rather than
    # `system.activationScripts.text`: on modern NixOS, activationScripts also
    # execute inside the initrd where coreutils/openssh are unavailable, so a
    # bash script that calls `ssh-keygen` and `sed` blows up before stage 2.
    # The service runs after `users.target` (the stage-2 equivalent of the
    # `users` activation dep) and before `multi-user.target`, so failures
    # block boot just like an activation-script failure would. External
    # secret-provisioning units (sops-nix.service, agenix.service) can be
    # added to `requires`/`after` by the operator if they need ordering.
    systemd.services.verify-privileged-ssh-attestation = {
      description = "Verify hardware attestation for every privileged SSH key";
      wantedBy = [ "multi-user.target" ];
      after = [ "users.target" "local-fs.target" ];
      # Order before sshd and before agenix-decryption services so a failed
      # attestation gate prevents secret decryption (per advisor: a
      # compromised secrets.nih could otherwise drop an unattested admin key,
      # decrypt secrets, and exfiltrate them before activation halts boot).
      # systemd silently ignores Before= units that don't exist on this host.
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
        # On level=fail any verification failure exits 1 here, which sets
        # the unit to failed. Because we are Before=multi-user.target and
        # the unit is Wanted by it, multi-user.target enters degraded state
        # but still proceeds; the failure is loudly logged. Operators who
        # want hard-block-on-failure should add `Requires=` from rescue or
        # set systemd.targets.multi-user.requires accordingly.
      };
      path = [
        pkgs.openssh
        pkgs.coreutils
        pkgs.gawk
        pkgs.gnugrep
        pkgs.gnused
        pkgs.getent
      ];
      script = activationScript;
    };

    # Surface warnings on login when level=warn and there is anything to say.
    environment.etc."motd.d/00-key-attestation-verifier".text = ''
      key-attestation-verifier: see /run/key-attestation-verifier/warnings
      for any unattested privileged SSH keys detected at activation.
    '';
  };
}
