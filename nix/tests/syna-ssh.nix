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
  bobFp = fpOf bobPubkey;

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
      machine.succeed("test ! -s /run/syna/warnings")
    '';
  };

  ##########################################################################
  # vmC (replacement): waiver path. alice has one waivered key; expect a
  # `unattestable_user_key_exempt` warning in /run/syna/warnings.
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
        "grep -q 'unattestable_user_key_exempt' /run/syna/warnings"
      )
      machine.succeed(
        "grep -q 'user=alice' /run/syna/warnings"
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
        "verify ${dummyBundle}"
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
      machine.succeed("grep -q 'user=bob' /run/syna/warnings")
    '';
  };

  ##########################################################################
  # Eval-failure cases. Use lib.evalModules with stubbed NixOS option set.
  ##########################################################################
  evalAssertionsFor = extraConfig:
    let
      eval = lib.evalModules {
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
              system.checks = lib.mkOption {
                type = lib.types.listOf lib.types.package; default = [ ];
              };
              systemd.services = lib.mkOption { type = lib.types.attrs; default = { }; };
              environment.etc = lib.mkOption { type = lib.types.attrs; default = { }; };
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

  # vmExpired: a waiver with expires in the past. The expiry-guard throws at
  # eval time. We use builtins.tryEval to catch the throw and assert.
  vmExpiredOuter = builtins.tryEval (
    let e = lib.evalModules {
      modules = [
        (pkgs.path + "/nixos/modules/misc/assertions.nix")
        ({ ... }: {
          options = {
            users.users = lib.mkOption { type = lib.types.attrs; default = { }; };
            users.groups = lib.mkOption { type = lib.types.attrs; default = { }; };
            security.sudo.extraRules = lib.mkOption { type = lib.types.listOf lib.types.attrs; default = [ ]; };
            services.openssh.enable = lib.mkOption { type = lib.types.bool; default = false; };
            services.openssh.authorizedKeysFiles = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
            services.openssh.authorizedKeysCommand = lib.mkOption { type = lib.types.str; default = ""; };
            system.checks = lib.mkOption { type = lib.types.listOf lib.types.package; default = [ ]; };
            systemd.services = lib.mkOption { type = lib.types.attrs; default = { }; };
            environment.etc = lib.mkOption { type = lib.types.attrs; default = { }; };
          };
        })
        commonModule
        sshModule
        ({ ... }: {
          _module.args = { inherit pkgs; };
          services.syna.package = synaTestPackage;
          services.syna.ssh = {
            enable = true;
            testMode = true;
            forbidDynamicKeys = false;
            userKeys.alice = [
              {
                key = alicePubkey;
                waiver = { justification = "expired"; expires = "2020-01-01"; };
              }
            ];
          };
        })
      ];
    };
    in builtins.deepSeq e.config.system.checks "ok"
  );

  vmExpired = pkgs.runCommand "syna-ssh-vmExpired-eval" { } ''
    # vmExpiredOuter.success must be false (throw was caught).
    ${if vmExpiredOuter.success
      then ''echo "FAIL: expected expiry guard to throw, but eval succeeded"; exit 1''
      else ''echo "ok: expiry guard threw as expected"''}
    touch $out
  '';

in
pkgs.runCommand "syna-ssh-tests"
  {
    inherit vmA vmC vmE vmG vmBothSet vmNeitherSet vmExpired vmForeignKey vmMatchBlock vmCaBypass;
    passthru = {
      inherit vmA vmC vmE vmG vmBothSet vmNeitherSet vmExpired vmForeignKey vmMatchBlock vmCaBypass;
    };
  } ''
  mkdir -p $out
  for v in vmA vmC vmE vmG vmBothSet vmNeitherSet vmExpired vmForeignKey vmMatchBlock vmCaBypass; do
    eval "p=\$$v"
    ln -s "$p" "$out/$v"
  done
''
