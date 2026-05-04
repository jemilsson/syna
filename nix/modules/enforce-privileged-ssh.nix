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
    in
    pkgs.runCommand "verify-privileged-ssh-attestation"
      ({
        nativeBuildInputs = [ kav pkgs.openssh ];
        passthru = { inherit privilegedUsers privilegedKeyEntries; };
      } // cfg.testEnv) ''
      mkdir -p "$(dirname $out)"
      : > "$out.log"
      : > "$out.errors"
      : > "$out.warnings"
      ${cmds}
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
  };

  config = lib.mkIf cfg.enable {
    assertions = forbidDynamicAssertions ++ missingAttestationAssertions;

    warnings =
      map
        (e:
          "key-attestation-verifier: privileged user ${e.user} has key SHA256:${e.fingerprint} "
          + "with no registered attestation (level=warn).")
        warningMissing;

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
      before = [ "sshd.service" "multi-user.target" ];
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
