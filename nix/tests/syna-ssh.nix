{ pkgs
, lib ? pkgs.lib
, synaTestPackage
, sshModule
, commonModule
, nixosTest ? (pkgs.testers.nixosTest or pkgs.nixosTest)
, ...
}:

let
  alicePubkey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACOWNCUgLfpMoQ5eHGA4OhOYWTIBb+hLA0EPIBbTnbd alice@test";
  bobPubkey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHhOKyre3nhUjQ0bcklu1CaItr4n6BhDt9cX+yw2IkSZ bob@test";

  dummyBundle = pkgs.writeText "syna-dummy-attestation" "DUMMY-ATTESTATION-CONTENT";

  fpOf = key: lib.removeSuffix "\n" (builtins.readFile (
    pkgs.runCommand "fp" {
      nativeBuildInputs = [ pkgs.openssh ];
      passAsFile = [ "key" ];
      inherit key;
    } ''
      ssh-keygen -lf "$keyPath" -E sha256 | awk '{print $2}' | sed 's/^SHA256://' > $out
    ''
  ));

  aliceFp = fpOf alicePubkey;

  moduleSetup = {
    imports = [ commonModule sshModule ];
    services.syna.package = lib.mkDefault synaTestPackage;
    services.syna.ssh.testMode = lib.mkDefault true;
  };

  baseSystem = {
    services.openssh.enable = true;
  };

  ##########################################################################
  # vmA: positive path. Force-OK env, level=fail, alice attested.
  ##########################################################################
  vmA = nixosTest {
    name = "syna-ssh-vmA-positive";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
      };
      services.syna.ssh = {
        enable = true;
        level = "fail";
        userKeys.alice = [
          { key = alicePubkey; attestation = dummyBundle; }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.succeed("test ! -s /run/syna/ssh.warnings")
    '';
  };

  ##########################################################################
  # vmC: waiver path. alice has one waived key; expect an
  # `unattestable_user_key_exempt` warning in /run/syna/ssh.warnings.
  ##########################################################################
  vmC = nixosTest {
    name = "syna-ssh-vmC-waiver";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
      };
      services.syna.ssh = {
        enable = true;
        level = "warn";
        userKeys.alice = [
          {
            key = alicePubkey;
            waiver = {
              justification = "offline recovery key";
              expires = "2099-01-01";
            };
          }
        ];
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("syna-ssh-verify.service")
      machine.succeed(
        "grep -q 'unattestable_user_key_exempt' /run/syna/ssh.warnings"
      )
      machine.succeed(
        "grep -q 'user=alice' /run/syna/ssh.warnings"
      )
    '';
  };

  ##########################################################################
  # vmE: post-activation tamper. First boot succeeds; then re-run the
  # verifier with FORCE_FAIL and expect nonzero exit.
  ##########################################################################
  vmE = nixosTest {
    name = "syna-ssh-vmE-post-activation-tamper";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
      };
      services.syna.ssh = {
        enable = true;
        level = "fail";
        userKeys.alice = [
          { key = alicePubkey; attestation = dummyBundle; }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.fail(
        "SYNA_TEST_FORCE_FAIL=1 ${synaTestPackage}/bin/syna "
        "--test-mode --no-online "
        "--require-pubkey-matches SHA256:${aliceFp} "
        "${dummyBundle}"
      )
    '';
  };

  ##########################################################################
  # vmG: per-user override. level=fail global, perUserLevel.bob=warn. bob
  # has a waiver entry; alice is attested. Expect bob waiver warning, no
  # boot failure.
  ##########################################################################
  vmG = nixosTest {
    name = "syna-ssh-vmG-per-user-override";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
      };
      users.users.bob = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
      };
      services.syna.ssh = {
        enable = true;
        level = "fail";
        perUserLevel.bob = "warn";
        userKeys.alice = [
          { key = alicePubkey; attestation = dummyBundle; }
        ];
        userKeys.bob = [
          {
            key = bobPubkey;
            waiver = {
              justification = "transitional";
              expires = "2099-01-01";
            };
          }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.succeed("grep -q 'user=bob' /run/syna/ssh.warnings")
    '';
  };

  ##########################################################################
  # vmExpired: runtime waiver expiry enforcement. Evaluates and builds cleanly,
  # then fails syna-ssh-verify.service at boot with "expired" and blocks sshd.
  ##########################################################################
  vmExpired = nixosTest {
    name = "syna-ssh-vmExpired-runtime";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      users.users.alice = {
        isNormalUser = true;
        extraGroups = [ "wheel" ];
      };
      services.syna.ssh = {
        enable = true;
        level = "fail";
        enforcementMode = "fail-unit";
        # Allow classical 256-bit Ed25519 so build-time keyPolicy passes and
        # runtime waiver expiry is isolated and verified on boot.
        policy.keyPolicy.classical.minEccBits = 256;
        userKeys.alice = [
          {
            key = alicePubkey;
            waiver = { justification = "expired"; expires = "2020-01-01"; };
          }
        ];
      };
    };
    testScript = ''
      machine.wait_for_unit("local-fs.target")
      machine.wait_until_succeeds("systemctl is-failed syna-ssh-verify.service")
      machine.succeed("journalctl -u syna-ssh-verify.service | grep -qi 'expired'")
      machine.fail("systemctl is-active sshd.service")
    '';
  };

  ##########################################################################
  # Eval-time assertions & option defaults. Use lib.evalModules with stubbed
  # NixOS option set.
  ##########################################################################
  evalModuleFor = extraConfig:
    lib.evalModules {
      modules = [
        (pkgs.path + "/nixos/modules/misc/assertions.nix")
        ({ ... }: {
          options = {
            users.users = lib.mkOption {
              type = lib.types.attrsOf (lib.types.submodule ({ ... }: {
                options = {
                  isNormalUser = lib.mkOption { type = lib.types.bool; default = false; };
                  extraGroups = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
                  openssh.authorizedKeys.keys = lib.mkOption {
                    type = lib.types.listOf lib.types.str; default = [ ];
                  };
                  openssh.authorizedKeys.keyFiles = lib.mkOption {
                    type = lib.types.listOf lib.types.path; default = [ ];
                  };
                };
              }));
              default = { };
            };
            users.groups = lib.mkOption {
              type = lib.types.attrsOf (lib.types.submodule ({ ... }: {
                options.members = lib.mkOption {
                  type = lib.types.listOf lib.types.str; default = [ ];
                };
              }));
              default = { };
            };
            security.sudo.extraRules = lib.mkOption {
              type = lib.types.listOf lib.types.attrs; default = [ ];
            };
            services.openssh.enable = lib.mkOption { type = lib.types.bool; default = false; };
            services.openssh.package = lib.mkOption { type = lib.types.package; default = pkgs.openssh; };
            services.openssh.authorizedKeysFiles = lib.mkOption {
              type = lib.types.listOf lib.types.str; default = [ ];
            };
            services.openssh.authorizedKeysCommand = lib.mkOption {
              type = lib.types.str; default = "";
            };
            services.openssh.extraConfig = lib.mkOption {
              type = lib.types.str; default = "";
            };
            services.openssh.settings = lib.mkOption {
              type = lib.types.attrsOf (lib.types.nullOr lib.types.str);
              default = { };
            };
            services.openssh.matchBlocks = lib.mkOption {
              type = lib.types.attrs; default = { };
            };
            services.openssh.hostKeys = lib.mkOption {
              type = lib.types.listOf lib.types.attrs; default = [ ];
            };
            system.checks = lib.mkOption {
              type = lib.types.listOf lib.types.package; default = [ ];
            };
            system.activationScripts = lib.mkOption {
              type = lib.types.attrs; default = { };
            };
            systemd.services = lib.mkOption { type = lib.types.attrs; default = { }; };
            systemd.timers = lib.mkOption { type = lib.types.attrs; default = { }; };
            environment.etc = lib.mkOption { type = lib.types.attrs; default = { }; };
            environment.interactiveShellInit = lib.mkOption {
              type = lib.types.lines; default = "";
            };
          };
        })
        commonModule
        sshModule
        ({ ... }: {
          _module.args = { inherit pkgs; };
          services.syna.package = synaTestPackage;
          services.syna.ssh.testMode = true;
        })
        extraConfig
      ];
    };

  evalAssertionsFor = extraConfig:
    let
      eval = evalModuleFor extraConfig;
      failed = lib.filter (a: !a.assertion) eval.config.assertions;
    in
    map (a: a.message) failed;

  bothSetAssertions = evalAssertionsFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      userKeys.alice = [
        {
          key = alicePubkey;
          attestation = dummyBundle;
          waiver = { justification = "x"; expires = "2099-01-01"; };
        }
      ];
      forbidDynamicKeys = false;
    };
  });

  neitherSetAssertions = evalAssertionsFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      userKeys.alice = [
        { key = alicePubkey; }
      ];
      forbidDynamicKeys = false;
    };
  });

  foreignKeyAssertions = evalAssertionsFor ({ ... }: {
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      openssh.authorizedKeys.keys = [ bobPubkey ];
    };
    users.groups.wheel.members = [ "alice" ];
    services.syna.ssh = {
      enable = true;
      level = "fail";
      userKeys.alice = [
        { key = alicePubkey; attestation = dummyBundle; }
      ];
    };
  });

  vmForeignKey = pkgs.runCommand "syna-ssh-vmForeignKey-eval"
    { assertionsJson = builtins.toJSON foreignKeyAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "not declared in" \
      || { echo "FAIL: expected foreign-key assertion"; exit 1; }
    echo "$assertionsJson" | grep -q "alice" \
      || { echo "FAIL: expected mention of alice"; exit 1; }
    touch $out
  '';

  omittedPrivilegedUserAssertions = evalAssertionsFor ({ ... }: {
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
    users.users.charlie = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      openssh.authorizedKeys.keys = [ bobPubkey ];
    };
    users.groups.wheel.members = [ "alice" "charlie" ];
    services.syna.ssh = {
      enable = true;
      level = "fail";
      userKeys.alice = [
        { key = alicePubkey; attestation = dummyBundle; }
      ];
    };
  });

  vmOmittedPrivileged = pkgs.runCommand "syna-ssh-vmOmittedPrivileged-eval"
    { assertionsJson = builtins.toJSON omittedPrivilegedUserAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "charlie" \
      || { echo "FAIL: expected assertion naming omitted privileged user charlie"; exit 1; }
    echo "$assertionsJson" | grep -q "not declared in" \
      || { echo "FAIL: expected undeclared-key assertion"; exit 1; }
    touch $out
  '';

  harmlessMatchBlockAssertions = evalAssertionsFor ({ ... }: {
    services.openssh.enable = true;
    services.openssh.extraConfig = ''
      AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u
      Match User deploy
        AllowTcpForwarding no
    '';
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
    users.groups.wheel.members = [ "alice" ];
    services.syna.ssh = {
      enable = true;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  });

  vmHarmlessMatch = pkgs.runCommand "syna-ssh-vmHarmlessMatch-eval"
    { assertionsJson = builtins.toJSON harmlessMatchBlockAssertions; } ''
    echo "captured: $assertionsJson"
    if [ "$assertionsJson" != "[]" ]; then
      echo "FAIL: expected no assertion failures for harmless Match block"
      exit 1
    fi
    touch $out
  '';

  matchBlockAssertions = evalAssertionsFor ({ ... }: {
    services.openssh.enable = true;
    services.openssh.extraConfig = ''
      Match User alice
        AuthorizedKeysFile %h/.ssh/authorized_keys
    '';
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
    users.groups.wheel.members = [ "alice" ];
    services.syna.ssh = {
      enable = true;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  });

  opensshMatchBlocksAssertions = evalAssertionsFor ({ ... }: {
    services.openssh.enable = true;
    services.openssh.matchBlocks.alice.AuthorizedKeysFile = "%h/.ssh/authorized_keys";
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
    users.groups.wheel.members = [ "alice" ];
    services.syna.ssh = {
      enable = true;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  });

  caBypassAssertions = evalAssertionsFor ({ ... }: {
    services.openssh.enable = true;
    services.openssh.settings.TrustedUserCAKeys = "/etc/ssh/ca.pub";
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
    users.groups.wheel.members = [ "alice" ];
    services.syna.ssh = {
      enable = true;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  });

  vmMatchBlock = pkgs.runCommand "syna-ssh-vmMatchBlock-eval"
    { assertionsJson = builtins.toJSON matchBlockAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "AuthorizedKeysFile" \
      || { echo "FAIL: expected Match-block assertion"; exit 1; }
    touch $out
  '';

  vmOpensshMatchBlocks = pkgs.runCommand "syna-ssh-vmOpensshMatchBlocks-eval"
    { assertionsJson = builtins.toJSON opensshMatchBlocksAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "matchBlocks.alice.AuthorizedKeysFile" \
      || { echo "FAIL: expected services.openssh.matchBlocks assertion"; exit 1; }
    touch $out
  '';

  vmCaBypass = pkgs.runCommand "syna-ssh-vmCaBypass-eval"
    { assertionsJson = builtins.toJSON caBypassAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "TrustedUserCAKeys" \
      || { echo "FAIL: expected TrustedUserCAKeys assertion"; exit 1; }
    touch $out
  '';

  vmBothSet = pkgs.runCommand "syna-ssh-vmBothSet-eval"
    { assertionsJson = builtins.toJSON bothSetAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "exactly one of" \
      || { echo "FAIL: expected shape assertion"; exit 1; }
    touch $out
  '';

  vmNeitherSet = pkgs.runCommand "syna-ssh-vmNeitherSet-eval"
    { assertionsJson = builtins.toJSON neitherSetAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "exactly one of" \
      || { echo "FAIL: expected shape assertion"; exit 1; }
    touch $out
  '';

  keyPolicyDefaultsEval = (evalModuleFor ({ ... }: {
    services.syna.ssh.enable = true;
  })).config.services.syna.ssh.policy.keyPolicy;

  keyPolicyDefaultsOk =
    keyPolicyDefaultsEval.classical == { allow = true; minRsaBits = 4096; minEccBits = 384; }
    && keyPolicyDefaultsEval.hybrid == { allow = true; minRsaBits = 4096; minEccBits = 256; }
    && keyPolicyDefaultsEval.purePqc == { allow = false; }
    && keyPolicyDefaultsEval.enforceAfter == null;

  vmKeyPolicyDefaults = pkgs.runCommand "syna-ssh-vmKeyPolicyDefaults-eval"
    { kpJson = builtins.toJSON keyPolicyDefaultsEval; } ''
    echo "keyPolicy defaults: $kpJson"
    ${if keyPolicyDefaultsOk
      then ''echo "ok: keyPolicy defaults match contract"''
      else ''echo "FAIL: keyPolicy defaults mismatch"; exit 1''}
    touch $out
  '';

  hostKeysRequireAttestationAssertions = evalAssertionsFor ({ ... }: {
    services.openssh.enable = true;
    services.openssh.hostKeys = [
      { path = "/etc/ssh/ssh_host_rsa_key"; type = "rsa"; bits = 4096; }
      { path = "/etc/ssh/ssh_host_mldsa44_ed25519_key"; type = "mldsa44-ed25519"; }
    ];
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      hostKeys = {
        enable = true;
        requireAttestation = true;
        entries = [
          { path = "/etc/ssh/ssh_host_rsa_key"; attestation = dummyBundle; }
        ];
      };
    };
  });

  hostKeysPolicyEval = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      policy = {
        requireTouch = true;
        requireUserVerification = true;
        keyPolicy.enforceAfter = "2027-03-31";
      };
      hostKeys = {
        enable = true;
      };
    };
  })).config.services.syna.ssh.hostKeys.policy;

  hostKeysPolicyOk =
    hostKeysPolicyEval.requireTouch == false
    && hostKeysPolicyEval.requireUserVerification == false
    && hostKeysPolicyEval.keyPolicy.enforceAfter == "2027-03-31";

  vmHostKeysEval = pkgs.runCommand "syna-ssh-vmHostKeys-eval"
    {
      assertionsJson = builtins.toJSON hostKeysRequireAttestationAssertions;
      hkPolicyJson = builtins.toJSON hostKeysPolicyEval;
    } ''
    echo "captured hostKeys assertions: $assertionsJson"
    echo "$assertionsJson" | grep -q "ssh_host_mldsa44_ed25519_key" \
      || { echo "FAIL: expected missing host key assertion"; exit 1; }
    echo "hostKeys policy: $hkPolicyJson"
    ${if hostKeysPolicyOk
      then ''echo "ok: hostKeys.policy isolates touch/UV and inherits keyPolicy"''
      else ''echo "FAIL: hostKeys.policy mismatch"; exit 1''}
    touch $out
  '';

  fipsProfileEval = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      policy.profile = "fips-140-3";
    };
  })).config.services.syna.ssh.policy;

  fipsProfileOverrideEval = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      policy = {
        profile = "fips-140-3";
        keyPolicy = {
          enforceAfter = "2027-03-31";
          classical.minRsaBits = 4096;
        };
      };
    };
  })).config.services.syna.ssh;

  fipsProfileOk =
    fipsProfileEval.requireFips == true
    && fipsProfileEval.keyPolicy.classical.minRsaBits == 3072
    && fipsProfileEval.keyPolicy.classical.minEccBits == 256
    && fipsProfileEval.keyPolicy.hybrid.minRsaBits == 3072
    && fipsProfileEval.keyPolicy.hybrid.minEccBits == 256
    && fipsProfileEval.keyPolicy.purePqc.allow == false
    && fipsProfileEval.keyPolicy.curveAllowlist == [ "P-256" "P-384" "P-521" "Ed25519" "Ed448" ]
    && fipsProfileOverrideEval.policy.requireFips == true
    && fipsProfileOverrideEval.policy.keyPolicy.enforceAfter == "2027-03-31"
    && fipsProfileOverrideEval.policy.keyPolicy.classical.minRsaBits == 4096
    && fipsProfileOverrideEval.policy.keyPolicy.classical.minEccBits == 256
    && fipsProfileOverrideEval.hostKeys.policy.profile == "fips-140-3"
    && fipsProfileOverrideEval.hostKeys.policy.keyPolicy.classical.minRsaBits == 4096
    && fipsProfileOverrideEval.hostKeys.policy.keyPolicy.enforceAfter == "2027-03-31";

  vmProfileEval = pkgs.runCommand "syna-ssh-vmProfile-eval"
    {
      fipsJson = builtins.toJSON fipsProfileEval;
      overrideJson = builtins.toJSON fipsProfileOverrideEval.policy;
    } ''
    echo "fips profile: $fipsJson"
    echo "fips profile + override: $overrideJson"
    ${if fipsProfileOk
      then ''echo "ok: policy.profile fips-140-3 and explicit overrides resolve cleanly"''
      else ''echo "FAIL: policy.profile evaluation mismatch"; exit 1''}
    touch $out
  '';

  uvDefaultsCfg = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      hostKeys.enable = true;
    };
  })).config.services.syna.ssh;

  uvExplicitFalseCfg = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      policy.requireUserVerification = false;
    };
  })).config.services.syna.ssh;

  uvDefaultsOk =
    uvDefaultsCfg.policy.requireUserVerification == true
    && uvDefaultsCfg.hostKeys.policy.requireUserVerification == false
    && uvExplicitFalseCfg.policy.requireUserVerification == false;

  vmUvDefaultsEval = pkgs.runCommand "syna-ssh-vmUvDefaults-eval"
    {
      defaultUv = builtins.toJSON uvDefaultsCfg.policy.requireUserVerification;
      hostKeyUv = builtins.toJSON uvDefaultsCfg.hostKeys.policy.requireUserVerification;
      overrideUv = builtins.toJSON uvExplicitFalseCfg.policy.requireUserVerification;
    } ''
    echo "defaultUv=$defaultUv hostKeyUv=$hostKeyUv overrideUv=$overrideUv"
    ${if uvDefaultsOk
      then ''echo "ok: SSH user keys default requireUserVerification=true while hostKeys remains false and explicit false overrides"''
      else ''echo "FAIL: UV defaults mismatch"; exit 1''}
    touch $out
  '';

  uvRelaxNoCommentAssertions = evalAssertionsFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      userKeys.alice = [
        {
          key = alicePubkey;
          attestation = dummyBundle;
          requireUserVerification = false;
        }
      ];
    };
  });

  uvRelaxBlankCommentAssertions = evalAssertionsFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      userKeys.alice = [
        {
          key = alicePubkey;
          attestation = dummyBundle;
          requireUserVerification = false;
          comment = "   ";
        }
      ];
    };
  });

  touchRelaxNoCommentAssertions = evalAssertionsFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      policy.requireTouch = true;
      userKeys.alice = [
        {
          key = alicePubkey;
          attestation = dummyBundle;
          requireTouch = false;
        }
      ];
    };
  });

  uvRelaxWithCommentEval = evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      userKeys.alice = [
        {
          key = alicePubkey;
          attestation = dummyBundle;
          requireUserVerification = false;
          comment = "user verification is done through fafnir, but cannot be attested";
        }
      ];
    };
  });

  uvRelaxWithCommentAssertions =
    map (a: a.message) (lib.filter (a: !a.assertion) uvRelaxWithCommentEval.config.assertions);

  uvTightenNoCommentAssertions = evalAssertionsFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      policy.requireUserVerification = false;
      userKeys.alice = [
        {
          key = alicePubkey;
          attestation = dummyBundle;
          requireUserVerification = true;
        }
      ];
    };
  });

  uvOverrideActivationTsv =
    (builtins.head uvRelaxWithCommentEval.config.system.checks).passthru.activationTsv;

  vmUvOverrideEval = pkgs.runCommand "syna-ssh-vmUvOverride-eval"
    {
      noCommentJson = builtins.toJSON uvRelaxNoCommentAssertions;
      blankCommentJson = builtins.toJSON uvRelaxBlankCommentAssertions;
      touchNoCommentJson = builtins.toJSON touchRelaxNoCommentAssertions;
      withCommentJson = builtins.toJSON uvRelaxWithCommentAssertions;
      tightenJson = builtins.toJSON uvTightenNoCommentAssertions;
      tsv = uvOverrideActivationTsv;
    } ''
    echo "noComment: $noCommentJson"
    echo "$noCommentJson" | grep -q "services.syna.ssh.userKeys.alice\[0\]" \
      || { echo "FAIL: expected entry path in assertion"; exit 1; }
    echo "$noCommentJson" | grep -q "requireUserVerification" \
      || { echo "FAIL: expected requireUserVerification in assertion"; exit 1; }
    echo "$noCommentJson" | grep -q "comment" \
      || { echo "FAIL: expected comment requirement in assertion"; exit 1; }

    echo "blankComment: $blankCommentJson"
    echo "$blankCommentJson" | grep -q "requireUserVerification" \
      || { echo "FAIL: expected blank comment assertion"; exit 1; }

    echo "touchNoComment: $touchNoCommentJson"
    echo "$touchNoCommentJson" | grep -q "requireTouch" \
      || { echo "FAIL: expected requireTouch in assertion"; exit 1; }
    echo "$touchNoCommentJson" | grep -q "comment" \
      || { echo "FAIL: expected comment in touch assertion"; exit 1; }

    echo "withComment: $withCommentJson"
    if [ "$withCommentJson" != "[]" ]; then
      echo "FAIL: expected no assertion failures when comment is provided"
      exit 1
    fi

    echo "tighten: $tightenJson"
    if [ "$tightenJson" != "[]" ]; then
      echo "FAIL: expected tightening (false -> true) without comment to pass"
      exit 1
    fi

    echo "activationTsv:"
    cat "$tsv"
    grep -q $'\t0\t0\t' "$tsv" \
      || { echo "FAIL: expected eff_uv=0 eff_touch=0 in activationTsv"; exit 1; }
    grep -q "user verification is done through fafnir, but cannot be attested" "$tsv" \
      || { echo "FAIL: expected comment in activationTsv"; exit 1; }
    touch $out
  '';

  githubCheckCfg = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      githubUsers.alice = "alice-gh";
      githubCheck.enable = true;
      userKeys.alice = [
        { key = alicePubkey; attestation = dummyBundle; }
        {
          key = bobPubkey;
          waiver = { justification = "offline"; expires = "2099-01-01"; };
        }
      ];
    };
  })).config.services.syna.ssh;

  githubCheckDisabledCfg = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  })).config;

  githubCheckOk =
    githubCheckCfg.githubUsers.alice == "alice-gh"
    && githubCheckCfg.githubCheck.enable == true
    && githubCheckDisabledCfg.services.syna.ssh.githubCheck.enable == false
    && githubCheckDisabledCfg.services.syna.ssh.githubUsers == { };

  vmGithubCheckEval = pkgs.runCommand "syna-ssh-vmGithubCheck-eval"
    {
      usersJson = builtins.toJSON githubCheckCfg.githubUsers;
      checkJson = builtins.toJSON githubCheckCfg.githubCheck;
      disabledJson = builtins.toJSON githubCheckDisabledCfg.services.syna.ssh.githubUsers;
      inherit githubCheckOk;
    } ''
    echo "githubUsers: $usersJson"
    echo "githubCheck: $checkJson"
    echo "disabled githubUsers: $disabledJson"
    ${if githubCheckOk
      then ''echo "ok: githubUsers feeds the policy JSON and githubCheck defaults off"''
      else ''echo "FAIL: githubUsers/githubCheck eval mismatch"; exit 1''}
    touch $out
  '';

  failingOpenssh = pkgs.writeShellScriptBin "ssh-keygen" "exit 255";
  mldsaB64 = "AAAAEHNzaC1tbGRzYTg3LXAzODQAAAAEVEVTVA==";
  mldsaKey = "ssh-mldsa87-p384 ${mldsaB64} pq@test";

  pqOpensshPkgEval = evalModuleFor ({ ... }: {
    services.openssh.package = failingOpenssh;
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      userKeys.alice = [
        { key = mldsaKey; attestation = dummyBundle; }
      ];
    };
  });

  vmPqOpensshPkg = pkgs.runCommand "syna-ssh-vmPqOpensshPkg-eval"
    {
      nativeBuildInputs = [ pkgs.coreutils pkgs.openssl ];
      tsv = (builtins.head pqOpensshPkgEval.config.system.checks).passthru.activationTsv;
      servicePath = builtins.concatStringsSep ":" pqOpensshPkgEval.config.systemd.services.syna-ssh-verify.path;
      inherit mldsaB64;
    } ''
    set -euo pipefail
    expected_fp=$(printf '%s' "$mldsaB64" | base64 -d | openssl dgst -sha256 -binary | base64 -w0 | tr -d '=')
    grep -q $'\t'"$expected_fp"$'\t' "$tsv" \
      || { echo "FAIL: expected PQ fingerprint $expected_fp in activationTsv"; cat "$tsv"; exit 1; }
    printf '%s' "$servicePath" | grep -q "${failingOpenssh}" \
      || { echo "FAIL: expected custom services.openssh.package in syna-ssh-verify.path"; exit 1; }
    touch "$out"
  '';

  warnOnLoginEnabledSnippet = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      warnOnLogin = true;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  })).config.environment.interactiveShellInit;

  warnOnLoginDisabledSnippet = (evalModuleFor ({ ... }: {
    services.syna.ssh = {
      enable = true;
      forbidDynamicKeys = false;
      warnOnLogin = false;
      userKeys.alice = [ { key = alicePubkey; attestation = dummyBundle; } ];
    };
  })).config.environment.interactiveShellInit;

  vmWarnOnLogin = pkgs.runCommand "syna-ssh-vmWarnOnLogin"
    {
      nativeBuildInputs = [ pkgs.coreutils pkgs.gnused pkgs.gnugrep pkgs.dash pkgs.bash pkgs.zsh ];
      passAsFile = [ "enabledSnippet" "disabledSnippet" ];
      enabledSnippet = warnOnLoginEnabledSnippet;
      disabledSnippet = warnOnLoginDisabledSnippet;
      contribScript = ../../contrib/profile.d/syna-warnings.sh;
    } ''
    set -euo pipefail

    if [ -s "$disabledSnippetPath" ]; then
      echo "FAIL: warnOnLogin=false must produce empty interactiveShellInit" >&2
      cat "$disabledSnippetPath" >&2
      exit 1
    fi

    work=$(mktemp -d)
    mkdir -p "$work/run" "$work/bin"

    cat > "$work/run/ssh.warnings" <<'EOF'
WARN: unattestable_user_key_exempt user=alice fingerprint=SHA256:ALICE1 reason=waiver expires=2027-03-31
user=alice waiver expired (expires=2026-01-01; reason=old)
WARN: unattestable_user_key_exempt user=bob fingerprint=SHA256:BOB1 reason=waiver expires=2027-03-31
WARN: unattestable_user_key_exempt user=al fingerprint=SHA256:AL1 reason=waiver expires=2027-03-31
WARN: unattestable_user_key_exempt user=alice2 fingerprint=SHA256:ALICE2 reason=waiver expires=2027-03-31
WARN: fake_user=alice fingerprint=SHA256:FAKE1
WARN: unattestable_user_key_exempt user=root fingerprint=SHA256:ROOT1 reason=waiver expires=2027-03-31
WARN: host_key=/etc/ssh/ssh_host_ed25519_key key_policy_violation
EOF

    cat > "$work/run/ssh.github.warnings" <<'EOF'
WARN: github_unproven user=alice login=alice-gh key_type=ssh-rsa fingerprint=SHA256:ALICEGH
WARN: github_unproven user=bob login=bob-gh key_type=ssh-rsa fingerprint=SHA256:BOBGH
EOF

    cat > "$work/run/agenix.warnings" <<'EOF'
WARN: unattestable_age_recipient_exempt class=user name=alice-age recipient=age1... reason=waiver expires=2027-03-31
EOF

    cat > "$work/bin/id" <<'EOF'
#!/bin/sh
case "$1" in
  -u) printf '%s\n' "$FAKE_UID" ;;
  -un) printf '%s\n' "$FAKE_USER" ;;
  -Gn) printf '%s\n' "$FAKE_GROUPS" ;;
  *) exit 1 ;;
esac
EOF
    chmod +x "$work/bin/id"

    sed "s|/run/syna|$work/run|g" "$enabledSnippetPath" > "$work/module-snippet.sh"
    sed "s|/run/syna|$work/run|g" "$contribScript" > "$work/contrib-snippet.sh"

    run_case() {
      shell_bin="$1"
      script="$2"
      uid="$3"
      user="$4"
      groups="$5"
      ssh_conn="$6"
      env -i PATH="$work/bin:$PATH" \
        FAKE_UID="$uid" FAKE_USER="$user" FAKE_GROUPS="$groups" \
        USER="$user" SSH_CONNECTION="$ssh_conn" \
        "$shell_bin" -c '. "$1"; set | grep "^_syna_" && exit 99 || exit 0' _ "$script" \
        >"$work/stdout" 2>"$work/stderr"
      if [ -s "$work/stdout" ]; then
        echo "FAIL ($shell_bin $script $user): unexpected stdout:" >&2
        cat "$work/stdout" >&2
        exit 1
      fi
    }

    for shell_bin in bash dash zsh; do
      for script in "$work/module-snippet.sh" "$work/contrib-snippet.sh"; do
        # AC1 & AC3: wheel user alice sees only alice lines (ssh + github), no bob/al/alice2/fake/root/host/agenix.
        run_case "$shell_bin" "$script" 1000 alice "users wheel" "1.2.3.4 1234 5.6.7.8 22"
        grep -q "SHA256:ALICE1" "$work/stderr" || { echo "FAIL: alice missing ssh warning ($shell_bin $script)"; cat "$work/stderr"; exit 1; }
        grep -q "user=alice waiver expired" "$work/stderr" || { echo "FAIL: alice missing start-of-line warning ($shell_bin $script)"; cat "$work/stderr"; exit 1; }
        grep -q "SHA256:ALICEGH" "$work/stderr" || { echo "FAIL: alice missing github warning ($shell_bin $script)"; cat "$work/stderr"; exit 1; }
        for forbidden in "SHA256:BOB1" "SHA256:BOBGH" "SHA256:AL1" "SHA256:ALICE2" "SHA256:FAKE1" "SHA256:ROOT1" "host_key=" "agenix" "alice-age"; do
          if grep -q "$forbidden" "$work/stderr"; then
            echo "FAIL: alice saw forbidden token $forbidden ($shell_bin $script)" >&2
            cat "$work/stderr" >&2
            exit 1
          fi
        done

        # AC2: root sees only root warnings, never alice/bob/host/agenix.
        run_case "$shell_bin" "$script" 0 root "root wheel" "1.2.3.4 1234 5.6.7.8 22"
        grep -q "SHA256:ROOT1" "$work/stderr" || { echo "FAIL: root missing root warning ($shell_bin $script)"; cat "$work/stderr"; exit 1; }
        for forbidden in "SHA256:ALICE1" "SHA256:BOB1" "host_key=" "alice-age"; do
          if grep -q "$forbidden" "$work/stderr"; then
            echo "FAIL: root saw forbidden token $forbidden ($shell_bin $script)" >&2
            cat "$work/stderr" >&2
            exit 1
          fi
        done

        # AC3: prefix user 'al' sees only al, not alice.
        run_case "$shell_bin" "$script" 1001 al "users" "1.2.3.4 1234 5.6.7.8 22"
        grep -q "SHA256:AL1" "$work/stderr" || { echo "FAIL: al missing al warning ($shell_bin $script)"; cat "$work/stderr"; exit 1; }
        if grep -q "SHA256:ALICE1" "$work/stderr"; then
          echo "FAIL: al saw alice warning ($shell_bin $script)" >&2
          cat "$work/stderr" >&2
          exit 1
        fi

        # AC4: clean user carol sees nothing.
        run_case "$shell_bin" "$script" 1002 carol "users wheel" "1.2.3.4 1234 5.6.7.8 22"
        if [ -s "$work/stderr" ]; then
          echo "FAIL: clean user carol saw output ($shell_bin $script)" >&2
          cat "$work/stderr" >&2
          exit 1
        fi

        # AC4: non-SSH session sees nothing even for alice.
        run_case "$shell_bin" "$script" 1000 alice "users wheel" ""
        if [ -s "$work/stderr" ]; then
          echo "FAIL: non-SSH session saw output ($shell_bin $script)" >&2
          cat "$work/stderr" >&2
          exit 1
        fi
      done
    done

    touch "$out"
  '';

in
pkgs.runCommand "syna-ssh-tests"
  {
    inherit
      vmA vmC vmE vmG vmExpired
      vmBothSet vmNeitherSet vmForeignKey vmOmittedPrivileged
      vmHarmlessMatch vmMatchBlock vmOpensshMatchBlocks vmCaBypass
      vmKeyPolicyDefaults vmHostKeysEval vmProfileEval
      vmUvDefaultsEval vmUvOverrideEval vmPqOpensshPkg vmGithubCheckEval
      vmWarnOnLogin;
    passthru = {
      inherit
        vmA vmC vmE vmG vmExpired
        vmBothSet vmNeitherSet vmForeignKey vmOmittedPrivileged
        vmHarmlessMatch vmMatchBlock vmOpensshMatchBlocks vmCaBypass
        vmKeyPolicyDefaults vmHostKeysEval vmProfileEval
        vmUvDefaultsEval vmUvOverrideEval vmPqOpensshPkg vmGithubCheckEval
        vmWarnOnLogin;
    };
  } ''
  mkdir -p $out
  for v in vmA vmC vmE vmG vmExpired \
           vmBothSet vmNeitherSet vmForeignKey vmOmittedPrivileged \
           vmHarmlessMatch vmMatchBlock vmOpensshMatchBlocks vmCaBypass \
           vmKeyPolicyDefaults vmHostKeysEval vmProfileEval \
           vmUvDefaultsEval vmUvOverrideEval vmPqOpensshPkg vmGithubCheckEval \
           vmWarnOnLogin; do
    eval "p=\$$v"
    ln -s "$p" "$out/$v"
  done
''
