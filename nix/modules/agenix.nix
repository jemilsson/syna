{ config, lib, pkgs, options, synaCommon, ... }:
let
  cfg = config.services.syna.agenix;
  syna = config.services.syna.package;
  opensshPkg = config.services.openssh.package or pkgs.openssh;

  inherit (synaCommon)
    levelEnum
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

  # Submodule for an agenix recipient entry. `recipient` is required.
  # `name` is required only on `hostRecipients` (used in audit markers); on
  # `userRecipients` we leave it nullable.
  mkRecipientType = { requireName }: lib.types.submodule ({ ... }: {
    options = {
      name = lib.mkOption {
        type = if requireName then lib.types.str else lib.types.nullOr lib.types.str;
        default = null;
        description =
          if requireName
          then "Operator-visible host name (used in audit markers)."
          else "Optional operator-visible name.";
      };
      recipient = lib.mkOption {
        type = lib.types.str;
        description = "Recipient string: ssh-*, ecdsa-*, sk-*, or age1*.";
      };
      attestation = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Path to the syna attestation bundle for this recipient.";
      };
      waiver = lib.mkOption {
        type = lib.types.nullOr waiverType;
        default = null;
        description = "Expiring exemption when no hardware attestation is possible.";
      };
    };
  });

  userRecipientType = mkRecipientType { requireName = false; };
  hostRecipientType = mkRecipientType { requireName = true; };

  # ---------------------------------------------------------------------------
  # Classify each entry into ssh/age and compute work items.
  # Each work item: { class; recipient; attestation?; waiver?; level; label;
  #                   fingerprint?; klass = "user"|"host"; name?; }
  # ---------------------------------------------------------------------------
  classifyEntry = klass: idx: e:
    let
      isSsh = isSshRecipient e.recipient;
      isAge = isAgeRecipient e.recipient;
      _ =
        if !(isSsh || isAge)
        then throw "services.syna.agenix: unrecognised recipient `${e.recipient}` (expected ssh-*, ecdsa-*, sk-*, or age1*)"
        else null;
      fingerprint = if isSsh then computeFingerprint { inherit opensshPkg; key = e.recipient; } else null;
      labelBase =
        if isSsh
        then "${klass} agenix SSH recipient SHA256:${fingerprint}"
        else "${klass} agenix age recipient ${e.recipient}";
      label = labelBase + (lib.optionalString (e.name != null) " name=${e.name}");
    in
    {
      inherit klass label fingerprint idx;
      class = if isSsh then "ssh" else "age";
      name = e.name;
      recipient = e.recipient;
      attestation = e.attestation;
      waiver = e.waiver;
      level = cfg.level;
    };

  userWork = lib.imap0 (i: e: classifyEntry "user" i e) cfg.userRecipients;
  hostWork = lib.imap0 (i: e: classifyEntry "host" i e) cfg.hostRecipients;
  allWork = userWork ++ hostWork;

  attestedWork = lib.filter (e: e.attestation != null && e.level != "off") allWork;
  waivedWork = lib.filter (e: e.waiver != null) allWork;

  # ---------------------------------------------------------------------------
  # secrets.nix cross-check (IFD).
  # ---------------------------------------------------------------------------
  parsedSecretsRecipients =
    if cfg.secretsFile == null then [ ]
    else
      let
        attrs = import cfg.secretsFile;
        lists = lib.mapAttrsToList (_: v: v.publicKeys or [ ]) attrs;
      in
      lib.unique (lib.flatten lists);

  declaredRecipients = map (e: e.recipient) allWork;

  # Any recipient that appears in more than one entry across user+host.
  duplicateRecipients =
    let
      counts = lib.foldl'
        (acc: r: acc // { ${r} = (acc.${r} or 0) + 1; })
        { }
        declaredRecipients;
    in
    lib.filter (r: counts.${r} > 1) (lib.attrNames counts);

  # secretsFile <-> declared bidirectional mismatch.
  missingFromDeclared =
    if cfg.secretsFile == null then [ ]
    else lib.filter (r: !(lib.elem r declaredRecipients)) parsedSecretsRecipients;

  missingFromSecrets =
    if cfg.secretsFile == null then [ ]
    else lib.filter (r: !(lib.elem r parsedSecretsRecipients)) declaredRecipients;

  # ---------------------------------------------------------------------------
  # Verifier shell snippets (build-time).
  # ---------------------------------------------------------------------------
  sshCmd = mkSshVerifyCmd {
    inherit syna;
    inherit (cfg) testMode policy extraVerifierArgs;
  };
  ageCmd = mkAgeVerifyCmd {
    inherit syna;
    inherit (cfg) testMode policy extraVerifierArgs;
  };
  checkKeyCmd = mkCheckKeyCmd {
    inherit syna;
    inherit (cfg) testMode policy extraVerifierArgs;
  };

  verifyOne = e:
    if e.class == "ssh"
    then sshCmd {
      inherit (e) fingerprint level label;
      key = e.recipient;
      bundle = e.attestation;
    }
    else ageCmd {
      inherit (e) recipient level label;
      bundle = e.attestation;
    };

  verifyDerivation =
    let
      cmds = lib.concatMapStringsSep "\n" verifyOne attestedWork;
      waiverCmds = lib.concatMapStringsSep "\n"
        (e: ''
          echo "WARN: unattestable_age_recipient_exempt class=${e.klass}${lib.optionalString (e.name != null) " name=${e.name}"} recipient=${lib.escapeShellArg e.recipient} reason=${lib.escapeShellArg e.waiver.justification} expires=${e.waiver.expires}" >> "$out.warnings"
        '' + "\n" + checkKeyCmd {
          inherit (e) label level;
          key = e.recipient;
        })
        waivedWork;
    in
    pkgs.runCommand "syna-agenix-verify"
      ({
        nativeBuildInputs = [ syna opensshPkg ];
        passthru = {
          inherit attestedWork waivedWork;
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
        echo "==== syna-agenix: FAILURES ===="
        cat "$out.errors"
        echo "==== verifier log ===="
        cat "$out.log"
        exit 1
      fi
      if [ -s "$out.warnings" ]; then
        echo "==== syna-agenix: WARNINGS ===="
        cat "$out.warnings"
      fi
      cp "$out.log" "$out"
    '';

  # ---------------------------------------------------------------------------
  # Activation TSVs. Tab-delimited; assert no field contains tab or newline.
  # ---------------------------------------------------------------------------
  assertSafeTsv = field: value:
    if lib.hasInfix "\t" value || lib.hasInfix "\n" value
    then throw "syna.agenix: ${field} contains a literal tab or newline character: ${value}"
    else value;

  activationTsv = pkgs.writeText "syna-agenix-entries.tsv"
    (lib.concatMapStrings
      (e:
        let
          # String interpolation preserves store-path context on e.attestation.
          bundleStr = "${e.attestation}";
          name = if e.name == null then "" else e.name;
          fp = if e.fingerprint == null then "" else e.fingerprint;
        in
        "${e.class}\t${e.klass}\t${assertSafeTsv "name" name}\t${assertSafeTsv "recipient" e.recipient}\t${assertSafeTsv "bundle" bundleStr}\t${fp}\t${e.level}\n")
      attestedWork);

  waiversActivationTsv = pkgs.writeText "syna-agenix-waivers.tsv"
    (lib.concatMapStrings
      (e:
        let name = if e.name == null then "" else e.name; in
        "${e.klass}\t${assertSafeTsv "name" name}\t${assertSafeTsv "recipient" e.recipient}\t${assertSafeTsv "justification" e.waiver.justification}\t${e.waiver.expires}\t${e.level}\n")
      waivedWork);

  policyCliArgs = lib.escapeShellArgs (policyToArgs cfg.policy);
  extraCliArgs = lib.escapeShellArgs cfg.extraVerifierArgs;
  testModeFlag = lib.optionalString cfg.testMode "--test-mode";

  activationScript = ''
    set -u
    PATH=${lib.makeBinPath [ opensshPkg pkgs.coreutils pkgs.gawk pkgs.gnugrep pkgs.gnused ]}:$PATH
    ${lib.concatStringsSep "\n"
      (lib.mapAttrsToList (k: v: "export ${k}=${lib.escapeShellArg v}") cfg.testEnv)}

    install -d -m 0755 -o root -g root /run/syna
    tmp_log=$(mktemp /run/syna/.agenix-verify.XXXXXX)
    tmp_warn=$(mktemp /run/syna/.agenix-warnings.XXXXXX)
    chmod 600 "$tmp_log" "$tmp_warn"
    trap 'rm -f "$tmp_log" "$tmp_warn"' EXIT

    ${checkWaiverExpirySh}

    overall_fail=0

    while IFS=$'\t' read -r klass name recipient reason expires lvl || [ -n "$klass" ]; do
      [ -z "$klass" ] && continue
      ctx="class=$klass"
      [ -n "$name" ] && ctx="$ctx name=$name"

      if syna_waiver_is_expired "$expires"; then
        msg="syna-agenix: $ctx recipient=$recipient waiver expired (expires=$expires)"
        if [ "$lvl" = "fail" ]; then
          echo "FAIL: $msg" >&2
          overall_fail=1
        elif [ "$lvl" = "warn" ]; then
          echo "WARN: $msg" | tee -a "$tmp_warn" >&2
        fi
      else
        if [ "$lvl" != "off" ]; then
          msg="WARN: unattestable_age_recipient_exempt $ctx recipient=$recipient reason=$reason expires=$expires"
          echo "$msg" | tee -a "$tmp_warn" >&2
        fi
      fi

      if [ "$lvl" != "off" ]; then
        : > "$tmp_log"
        if ${syna}/bin/syna ${testModeFlag} ${policyCliArgs} ${extraCliArgs} \
            check-key "$recipient" >"$tmp_log" 2>&1; then
          while IFS= read -r wline; do
            echo "WARN: agenix $ctx recipient=$recipient ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
          done < <(grep '^WARN:' "$tmp_log" || true)
        else
          msg="syna-agenix: $ctx recipient=$recipient keyPolicy failed: $(cat "$tmp_log")"
          if [ "$lvl" = "fail" ]; then
            echo "FAIL: $msg" >&2
            overall_fail=1
          else
            echo "WARN: $msg" | tee -a "$tmp_warn" >&2
          fi
        fi
      fi
    done < ${waiversActivationTsv}

    while IFS=$'\t' read -r class klass name recipient bundle fingerprint lvl || [ -n "$class" ]; do
      [ -z "$class" ] && continue
      [ "$lvl" = "off" ] && continue
      label="$klass agenix $class recipient"
      [ -n "$name" ] && label="$label name=$name"
      : > "$tmp_log"
      case "$class" in
        ssh)
          if ${syna}/bin/syna ${testModeFlag} ${policyCliArgs} \
              --require-pubkey-matches "$recipient" \
              ${extraCliArgs} \
              "$bundle" >"$tmp_log" 2>&1; then
            while IFS= read -r wline; do
              echo "WARN: agenix $label SHA256:$fingerprint ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
            done < <(grep '^WARN:' "$tmp_log" || true)
          else
            msg="syna-agenix: $label SHA256:$fingerprint failed: $(cat "$tmp_log")"
            if [ "$lvl" = "fail" ]; then
              echo "FAIL: $msg" >&2
              overall_fail=1
            else
              echo "WARN: $msg" | tee -a "$tmp_warn" >&2
            fi
          fi
          ;;
        age)
          if ${syna}/bin/syna ${testModeFlag} ${policyCliArgs} \
              ${extraCliArgs} \
              age --recipient "$recipient" --attestation "$bundle" \
              >"$tmp_log" 2>&1; then
            while IFS= read -r wline; do
              echo "WARN: agenix $label $recipient ''${wline#WARN: }" | tee -a "$tmp_warn" >&2
            done < <(grep '^WARN:' "$tmp_log" || true)
          else
            msg="syna-agenix: $label $recipient failed: $(cat "$tmp_log")"
            if [ "$lvl" = "fail" ]; then
              echo "FAIL: $msg" >&2
              overall_fail=1
            else
              echo "WARN: $msg" | tee -a "$tmp_warn" >&2
            fi
          fi
          ;;
        *)
          echo "syna-agenix: unknown recipient class '$class'" >&2
          overall_fail=1
          ;;
      esac
    done < ${activationTsv}

    chmod 0644 "$tmp_warn"
    mv -f "$tmp_warn" /run/syna/agenix.warnings

    if [ "$overall_fail" -ne 0 ]; then
      echo "syna-agenix: aborting activation due to attestation or policy failures" >&2
      exit 1
    fi
  '';

  activateScriptBin = pkgs.writeShellScript "syna-agenix-verify-activate" activationScript;

  servicePath = [
    opensshPkg
    pkgs.coreutils
    pkgs.gawk
    pkgs.gnugrep
    pkgs.gnused
  ];

  # ---------------------------------------------------------------------------
  # Assertions.
  # ---------------------------------------------------------------------------
  shapeAssertions =
    (lib.imap0
      (i: e:
        let r = exactlyOneOfAttestationOrWaiver e; in
        {
          assertion = r.assertion;
          message = "services.syna.agenix.userRecipients[${toString i}]: " + r.message;
        })
      cfg.userRecipients)
    ++ (lib.imap0
      (i: e:
        let r = exactlyOneOfAttestationOrWaiver e; in
        {
          assertion = r.assertion;
          message = "services.syna.agenix.hostRecipients[${toString i}]: " + r.message;
        })
      cfg.hostRecipients);

  duplicateAssertion = {
    assertion = duplicateRecipients == [ ];
    message =
      "services.syna.agenix: recipient(s) declared more than once across "
      + "userRecipients/hostRecipients: "
      + lib.concatStringsSep ", " duplicateRecipients;
  };

  secretsCrossCheckAssertions =
    lib.optionals (cfg.secretsFile != null) [
      {
        assertion = missingFromDeclared == [ ];
        message =
          "services.syna.agenix: secretsFile lists recipient(s) not declared "
          + "in userRecipients or hostRecipients: "
          + lib.concatStringsSep ", " missingFromDeclared;
      }
      {
        assertion = missingFromSecrets == [ ];
        message =
          "services.syna.agenix: userRecipients/hostRecipients contains "
          + "recipient(s) not present in any publicKeys list of secretsFile: "
          + lib.concatStringsSep ", " missingFromSecrets;
      }
    ];

in
{
  imports = [ ./_common.nix ];

  options.services.syna.agenix = {
    enable = lib.mkEnableOption "syna agenix recipient attestation enforcement";

    level = lib.mkOption {
      type = levelEnum;
      default = "fail";
      description = "Enforcement level (off | warn | fail).";
    };

    secretsFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Optional `secrets.nix`. When set, the module asserts that every
        recipient parsed from any `publicKeys` list maps to exactly one entry
        in `userRecipients` or `hostRecipients`, and vice versa.
      '';
    };

    userRecipients = lib.mkOption {
      type = lib.types.listOf userRecipientType;
      default = [ ];
      description = ''
        User-class recipients (humans). Each entry pairs a recipient string
        with either an attestation bundle or a waiver.
      '';
    };

    hostRecipients = lib.mkOption {
      type = lib.types.listOf hostRecipientType;
      default = [ ];
      description = ''
        Host-class recipients (machines, e.g. TPM-backed age recipients). Each
        entry pairs a recipient string with a `name` (used in audit markers)
        and either an attestation bundle or a waiver.
      '';
    };

    policy = lib.mkOption {
      type = policyType;
      default = { };
      description = "Verifier policy flags (including `keyPolicy`) forwarded to every invocation.";
    };

    extraVerifierArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra CLI arguments appended to every verifier invocation.";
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
    assertions =
      shapeAssertions
      ++ [ duplicateAssertion ]
      ++ secretsCrossCheckAssertions;

    warnings = map
      (e:
        "syna-agenix: unattestable_age_recipient_exempt class=${e.klass}"
        + (lib.optionalString (e.name != null) " name=${e.name}")
        + " recipient=${e.recipient} reason=${e.waiver.justification} "
        + "expires=${e.waiver.expires}")
      waivedWork;

    system.checks = [ verifyDerivation ];

    systemd.services.syna-agenix-verify = {
      description = "Verify hardware attestation and keyPolicy for every agenix recipient";
      wantedBy = [ "multi-user.target" ];
      requiredBy = lib.optionals (cfg.level == "fail") [
        "agenix.service"
        "agenix-new-generation.service"
        "ragenix.service"
      ];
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
      path = servicePath;
      script = activationScript;
    };

    systemd.services.syna-agenix-verify-daily = {
      description = "Daily re-verification of agenix recipient attestation, waivers, and keyPolicy";
      after = [ "users.target" "local-fs.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = false;
      };
      path = servicePath;
      script = activationScript;
    };

    systemd.timers.syna-agenix-verify = {
      description = "Daily timer for syna agenix attestation and waiver expiry checks";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "daily";
        Persistent = true;
        Unit = "syna-agenix-verify-daily.service";
      };
    };

    system.activationScripts = lib.mkIf (cfg.level == "fail") (
      {
        syna-agenix-verify = lib.stringAfter [ "specialfs" ] ''
          ${activateScriptBin} || exit 1
        '';
      }
      // lib.optionalAttrs (options ? age) {
        agenix = lib.mkIf ((config.age.secrets or { }) != { }) {
          deps = [ "syna-agenix-verify" ];
        };
      }
    );
  };
}
