{ config, lib, pkgs, synaCommon, ... }:
let
  cfg = config.services.syna.ssh;
  syna = config.services.syna.package;

  inherit (synaCommon)
    levelEnum
    policyType
    waiverType
    computeFingerprint
    expiryGuard
    mkSshVerifyCmd
    exactlyOneOfAttestationOrWaiver;

  # ---------------------------------------------------------------------------
  # userKeys submodule. Each entry: { key; attestation?; waiver?; }. Submodule
  # asserts exactly-one-of attestation/waiver.
  # ---------------------------------------------------------------------------
  userKeyEntryType = lib.types.submodule ({ config, ... }: {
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
    };
  });

  # ---------------------------------------------------------------------------
  # Privileged user discovery (unchanged from the legacy module).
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

  # ---------------------------------------------------------------------------
  # Flatten userKeys into per-entry work items.
  # Each entry: { user; key; fingerprint; attestation; waiver; level; label; }.
  # ---------------------------------------------------------------------------
  rawEntries =
    lib.concatLists (
      lib.mapAttrsToList
        (user: entries:
          map
            (e:
              let fp = computeFingerprint e.key; in
              {
                inherit user fp;
                key = e.key;
                fingerprint = fp;
                attestation = e.attestation;
                waiver = e.waiver;
                level = effectiveLevel user;
                label = "user=${user} fingerprint=SHA256:${fp}";
              })
            entries)
        cfg.userKeys);

  # Entries to verify (have an attestation, level != off).
  attestedEntries =
    lib.filter (e: e.attestation != null && e.level != "off") rawEntries;

  # Entries that are waived (audit-marker only, no verification).
  waivedEntries = lib.filter (e: e.waiver != null) rawEntries;

  # Per-waiver expiry-guard derivations. Pulled into the verify derivation
  # via `requires` so the system build fails on expiry.
  waiverGuards = map
    (e: expiryGuard {
      label = "ssh ${e.label}";
      expires = e.waiver.expires;
    })
    waivedEntries;

  # ---------------------------------------------------------------------------
  # Build-time verification derivation.
  # ---------------------------------------------------------------------------
  mkVerifyCmd = mkSshVerifyCmd {
    inherit syna;
    inherit (cfg) testMode extraVerifierArgs;
    fetchIntermediates = cfg.policy.fetchIntermediates;
  };

  verifyDerivation =
    let
      cmds = lib.concatMapStringsSep "\n"
        (e: mkVerifyCmd {
          inherit (e) fingerprint level;
          bundle = e.attestation;
          label = e.label;
        })
        attestedEntries;
      waiverCmds = lib.concatMapStringsSep "\n"
        (e: ''
          echo "WARN: unattestable_user_key_exempt user=${e.user} fingerprint=SHA256:${e.fingerprint} reason=${lib.escapeShellArg e.waiver.justification} expires=${e.waiver.expires}" >> "$out.warnings"
        '')
        waivedEntries;
    in
    pkgs.runCommand "syna-ssh-verify"
      ({
        nativeBuildInputs = [ syna pkgs.openssh ];
        # Pull each waiver expiry-guard derivation so build fails on expiry.
        guards = waiverGuards;
        passthru = {
          inherit privilegedUsers attestedEntries waivedEntries;
        };
      } // cfg.testEnv) ''
      mkdir -p "$(dirname $out)"
      : > "$out.log"
      : > "$out.errors"
      : > "$out.warnings"
      # Touch each guard so its build is not optimized away.
      for g in $guards; do test -e "$g/ok"; done
      ${cmds}
      ${waiverCmds}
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
  # Activation: TSV of (user, fingerprint, bundle, level), one row per
  # attested entry. Tab-delimited; we assert no field contains a tab.
  # ---------------------------------------------------------------------------
  assertNoTab = field: value:
    if lib.hasInfix "\t" value
    then throw "syna.ssh: ${field} contains a literal tab character: ${value}"
    else value;

  activationTsv = pkgs.writeText "syna-ssh-entries.tsv"
    (lib.concatMapStrings
      (e:
        let bundleStr = toString e.attestation; in
        "${assertNoTab "user" e.user}\t${assertNoTab "fingerprint" e.fingerprint}\t${assertNoTab "bundle" bundleStr}\t${e.level}\n")
      attestedEntries);

  waiversActivationTsv = pkgs.writeText "syna-ssh-waivers.tsv"
    (lib.concatMapStrings
      (e:
        "${assertNoTab "user" e.user}\t${assertNoTab "fingerprint" e.fingerprint}\t${assertNoTab "justification" e.waiver.justification}\t${e.waiver.expires}\n")
      waivedEntries);

  activationScript = ''
    set -u
    mkdir -p /run/syna
    : > /run/syna/warnings

    PATH=${lib.makeBinPath [ pkgs.openssh pkgs.coreutils pkgs.gawk pkgs.gnugrep pkgs.gnused ]}:$PATH
    ${lib.concatStringsSep "\n"
      (lib.mapAttrsToList (k: v: "export ${k}=${lib.escapeShellArg v}") cfg.testEnv)}

    overall_fail=0

    # Emit waiver audit markers.
    while IFS=$'\t' read -r user fingerprint reason expires || [ -n "$user" ]; do
      [ -z "$user" ] && continue
      msg="WARN: unattestable_user_key_exempt user=$user fingerprint=SHA256:$fingerprint reason=$reason expires=$expires"
      echo "$msg" | tee -a /run/syna/warnings >&2
    done < ${waiversActivationTsv}

    while IFS=$'\t' read -r user fingerprint bundle lvl || [ -n "$user" ]; do
      [ -z "$user" ] && continue
      [ "$lvl" = "off" ] && continue

      if ! ${syna}/bin/syna ${
        lib.optionalString cfg.testMode "--test-mode"
      } ${lib.optionalString (!cfg.policy.fetchIntermediates) "--no-online"} \
          --require-pubkey-matches "SHA256:$fingerprint" \
          ${lib.escapeShellArgs cfg.extraVerifierArgs} \
          verify "$bundle" >/tmp/syna-ssh-verify.log 2>&1; then
        msg="syna-ssh: $user: verifier rejected SHA256:$fingerprint (bundle=$bundle): $(cat /tmp/syna-ssh-verify.log)"
        if [ "$lvl" = "fail" ]; then
          echo "FAIL $msg" >&2
          overall_fail=1
        else
          echo "WARN $msg" | tee -a /run/syna/warnings >&2
        fi
      fi
    done < ${activationTsv}

    if [ "$overall_fail" -ne 0 ]; then
      echo "syna-ssh: aborting activation due to attestation failures" >&2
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

  # The set of users for whom this module manages keys (used for forbidDynamicKeys
  # + sole-writer semantics).
  managedUsers = lib.attrNames cfg.userKeys;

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
        cfg.userKeys);

  forbidDynamicAssertions =
    lib.optionals cfg.forbidDynamicKeys (
      # Sole-writer: for any user this module manages, reject keys injected
      # via `keyFiles` or via foreign contributions to `.keys`. We do NOT
      # mkForce the list (mkForce silently drops foreign definitions);
      # instead we let the merge happen and then assert the merged value
      # equals what we declared, naming the offender.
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
        managedUsers)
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
        managedUsers)
      ++ [{
        assertion =
          authorizedKeysCommand == ""
          || authorizedKeysCommand == null
          || authorizedKeysCommand == "none";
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
               || lib.hasPrefix "/etc/ssh/" s;
          message =
            "services.syna.ssh: services.openssh.authorizedKeysFiles entry "
            + "`${toString p}` is an absolute non-store, non-/etc/ssh path; "
            + "this can be mutated outside Nix. Use a relative `%h/...` "
            + "template, a /nix/store path, or /etc/ssh/...";
        })
        authorizedKeysFiles)
      ++ [
        # Match-User blocks can re-enable AuthorizedKeysFile for specific
        # users, silently bypassing the global lockdown. We cannot parse
        # sshd_config structurally from Nix, and the rendered extraConfig
        # already contains the (legitimate) AuthorizedKeysFile line we
        # forced ourselves. Heuristic: reject only when extraConfig
        # contains BOTH a `Match ` directive AND an AuthorizedKeysFile
        # mention, which is the bypass shape we care about.
        {
          assertion =
            let
              s = lib.toLower (config.services.openssh.extraConfig or "");
            in
              !(lib.hasInfix "match " s && lib.hasInfix "authorizedkeysfile" s);
          message =
            "services.syna.ssh: services.openssh.extraConfig contains a "
            + "`Match` block alongside an `AuthorizedKeysFile` directive. "
            + "Match-scoped overrides re-enable home-dir key reading and "
            + "bypass syna. Remove the override or set "
            + "forbidDynamicKeys = false.";
        }
        # CA-based auth (AuthorizedPrincipalsFile / TrustedUserCAKeys)
        # authenticates without consulting authorized_keys, so syna's gate
        # never runs. Reject when set to a real value; treat null and the
        # openssh "none" sentinel (case-insensitive) as disabled.
        (let
          isDisabled = v: v == null || lib.toLower (toString v) == "none";
          principalsFile =
            config.services.openssh.settings.AuthorizedPrincipalsFile or
            (config.services.openssh.settings.authorizedPrincipalsFile or null);
        in {
          assertion = isDisabled principalsFile;
          message =
            "services.syna.ssh: services.openssh.settings.AuthorizedPrincipalsFile "
            + "is set to `${toString principalsFile}`. CA-principal authentication "
            + "bypasses authorized_keys and therefore syna. Set it to `none` "
            + "or set forbidDynamicKeys = false.";
        })
        (let
          isDisabled = v: v == null || lib.toLower (toString v) == "none";
          caKeys =
            config.services.openssh.settings.TrustedUserCAKeys or
            (config.services.openssh.settings.trustedUserCAKeys or null);
        in {
          assertion = isDisabled caKeys;
          message =
            "services.syna.ssh: services.openssh.settings.TrustedUserCAKeys "
            + "is set to `${toString caKeys}`. SSH CA authentication bypasses "
            + "authorized_keys and therefore syna. Set it to `none` or set "
            + "forbidDynamicKeys = false.";
        })
      ]
    );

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
        `services.syna.ssh.userKeys.<u>`. Specifically: `keyFiles` must be
        empty, `services.openssh.authorizedKeysCommand` must be unset,
        `services.openssh.authorizedKeysFiles` must not point at mutable
        absolute paths, and `users.users.<u>.openssh.authorizedKeys.keys`
        must contain only entries declared via `userKeys`. Also forces
        `services.openssh.authorizedKeysFiles` to
        `[ "/etc/ssh/authorized_keys.d/%u" ]` so sshd cannot read
        user-home `~/.ssh/authorized_keys`. Rejects
        `services.openssh.extraConfig` mentioning `AuthorizedKeysFile`
        (would let a `Match User` block re-enable home-dir auth) and
        rejects `AuthorizedPrincipalsFile` / `TrustedUserCAKeys` since
        CA-based auth bypasses `authorized_keys` entirely.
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
    assertions = shapeAssertions ++ forbidDynamicAssertions;

    warnings = map
      (e:
        "syna-ssh: unattestable_user_key_exempt user=${e.user} "
        + "fingerprint=SHA256:${e.fingerprint} reason=${e.waiver.justification} "
        + "expires=${e.waiver.expires}")
      waivedEntries;

    # Install authorized_keys for every managed user. We do not mkForce:
    # foreign contributions are caught by the forbidDynamic assertion above
    # and produce a named error, instead of being silently dropped.
    users.users = lib.mapAttrs
      (user: entries: {
        openssh.authorizedKeys.keys = map (e: e.key) entries;
      })
      cfg.userKeys;

    # Lock sshd to the NixOS-managed authorized_keys.d/%u path so it cannot
    # read user-home `~/.ssh/authorized_keys` (the default template).
    # Without this, a privileged user could drop a key into their home and
    # bypass syna entirely; the build-time assertions only see what is
    # declared in Nix, not what exists on the live filesystem.
    services.openssh.authorizedKeysFiles =
      lib.mkIf cfg.forbidDynamicKeys
        (lib.mkForce [ "/etc/ssh/authorized_keys.d/%u" ]);

    system.checks = [ verifyDerivation ];

    systemd.services.syna-ssh-verify = {
      description = "Verify hardware attestation for every privileged SSH key";
      wantedBy = [ "multi-user.target" ];
      after = [ "users.target" "local-fs.target" ];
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

    environment.etc."motd.d/00-syna".text = ''
      syna: see /run/syna/warnings for any unattested privileged SSH keys
      detected at activation.
    '';
  };
}
