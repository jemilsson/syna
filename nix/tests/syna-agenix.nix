{ pkgs
, lib ? pkgs.lib
, synaTestPackage
, sshModule
, agenixModule
, commonModule
, nixosTest ? (pkgs.testers.nixosTest or pkgs.nixosTest)
, ...
}:

let
  alicePubkey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACOWNCUgLfpMoQ5eHGA4OhOYWTIBb+hLA0EPIBbTnbd alice@test";
  carolPubkey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPnFvYAxkpnVXlEh3lGgXc6FaMKoLLxA0AKlGmZjA48S carol@test";
  tpmHostPubkey =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH4l1G1nqL0AjF3iypbKkYVO6lPmTH7r6Vv7gPvD6mNk tpm-host@test";
  ageRecipient =
    "age1yubikey1qfvk56yz73t4tw4kdrcetl7p7eg4thxe66vmwyk2gxegucnghnsswpv2vyu";

  dummyBundle = pkgs.writeText "syna-dummy-attestation" "DUMMY-ATTESTATION-CONTENT";

  mkSecretsFile = recipients:
    pkgs.writeText "secrets.nix" ''
      {
        "secret1.age".publicKeys = [
          ${lib.concatMapStrings (r: "\"${r}\"\n  ") recipients}
        ];
      }
    '';

  moduleSetup = {
    imports = [ commonModule sshModule agenixModule ];
    services.syna.package = lib.mkDefault synaTestPackage;
    services.syna.ssh.testMode = lib.mkDefault true;
    services.syna.agenix.testMode = lib.mkDefault true;
  };

  baseSystem = {
    services.openssh.enable = true;
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
    };
  };

  # vmH: agenix positive path. alice attested as a userRecipient.
  vmH = nixosTest {
    name = "syna-agenix-vmH-positive";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      services.syna.ssh = {
        enable = true;
        level = "fail";
        userKeys.alice = [
          { key = alicePubkey; attestation = dummyBundle; }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
      services.syna.agenix = {
        enable = true;
        level = "fail";
        secretsFile = mkSecretsFile [ alicePubkey ];
        userRecipients = [
          { recipient = alicePubkey; attestation = dummyBundle; }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("syna-agenix-verify.service")
    '';
  };

  # vmL: hostRecipient with attestation. TPM-backed age recipient.
  vmL = nixosTest {
    name = "syna-agenix-vmL-host-recipient";
    nodes.machine = lib.recursiveUpdate baseSystem {
      imports = [ moduleSetup ];
      services.syna.ssh = {
        enable = true;
        level = "fail";
        userKeys.alice = [
          { key = alicePubkey; attestation = dummyBundle; }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
      services.syna.agenix = {
        enable = true;
        level = "fail";
        secretsFile = mkSecretsFile [ alicePubkey ageRecipient ];
        userRecipients = [
          { recipient = alicePubkey; attestation = dummyBundle; }
        ];
        hostRecipients = [
          { name = "vmL"; recipient = ageRecipient; attestation = dummyBundle; }
        ];
        testEnv.SYNA_TEST_FORCE_OK = "1";
      };
    };
    testScript = ''
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("syna-agenix-verify.service")
    '';
  };

  # ---------------------------------------------------------------------------
  # Eval-failure cases.
  # ---------------------------------------------------------------------------
  evalAssertionsFor = extraConfig:
    let
      eval = lib.evalModules {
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
          agenixModule
          ({ ... }: {
            _module.args = { inherit pkgs; };
            services.syna.package = synaTestPackage;
            services.syna.agenix.testMode = true;
          })
          extraConfig
        ];
      };
      failed = lib.filter (a: !a.assertion) eval.config.assertions;
    in
    map (a: a.message) failed;

  # vmSecretsMismatch: secretsFile lists carol who is not in any recipient list.
  secretsMismatchAssertions = evalAssertionsFor ({ ... }: {
    services.syna.agenix = {
      enable = true;
      secretsFile = mkSecretsFile [ alicePubkey carolPubkey ];
      userRecipients = [
        { recipient = alicePubkey; attestation = dummyBundle; }
      ];
    };
  });

  vmSecretsMismatch = pkgs.runCommand "syna-agenix-vmSecretsMismatch-eval"
    { assertionsJson = builtins.toJSON secretsMismatchAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "secretsFile lists recipient" \
      || { echo "FAIL: expected secretsFile mismatch assertion"; exit 1; }
    touch $out
  '';

  # vmDuplicateClassification: same recipient in both userRecipients and hostRecipients.
  duplicateAssertions = evalAssertionsFor ({ ... }: {
    services.syna.agenix = {
      enable = true;
      userRecipients = [
        { recipient = alicePubkey; attestation = dummyBundle; }
      ];
      hostRecipients = [
        { name = "h1"; recipient = alicePubkey; attestation = dummyBundle; }
      ];
    };
  });

  vmDuplicateClassification = pkgs.runCommand "syna-agenix-vmDup-eval"
    { assertionsJson = builtins.toJSON duplicateAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "declared more than once" \
      || { echo "FAIL: expected duplicate classification assertion"; exit 1; }
    touch $out
  '';

  # vmAgenixBothSet: an entry with both attestation and waiver.
  agenixBothSetAssertions = evalAssertionsFor ({ ... }: {
    services.syna.agenix = {
      enable = true;
      userRecipients = [
        {
          recipient = alicePubkey;
          attestation = dummyBundle;
          waiver = { justification = "x"; expires = "2099-01-01"; };
        }
      ];
    };
  });

  vmAgenixBothSet = pkgs.runCommand "syna-agenix-vmBothSet-eval"
    { assertionsJson = builtins.toJSON agenixBothSetAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "exactly one of" \
      || { echo "FAIL: expected shape assertion"; exit 1; }
    touch $out
  '';

  # vmAgenixNeitherSet: an entry with neither attestation nor waiver.
  agenixNeitherSetAssertions = evalAssertionsFor ({ ... }: {
    services.syna.agenix = {
      enable = true;
      userRecipients = [ { recipient = alicePubkey; } ];
    };
  });

  vmAgenixNeitherSet = pkgs.runCommand "syna-agenix-vmNeitherSet-eval"
    { assertionsJson = builtins.toJSON agenixNeitherSetAssertions; } ''
    echo "captured: $assertionsJson"
    echo "$assertionsJson" | grep -q "exactly one of" \
      || { echo "FAIL: expected shape assertion"; exit 1; }
    touch $out
  '';

in
pkgs.runCommand "syna-agenix-tests"
  {
    inherit vmH vmL vmSecretsMismatch vmDuplicateClassification
            vmAgenixBothSet vmAgenixNeitherSet;
    passthru = {
      inherit vmH vmL vmSecretsMismatch vmDuplicateClassification
              vmAgenixBothSet vmAgenixNeitherSet;
    };
  } ''
  mkdir -p $out
  for v in vmH vmL vmSecretsMismatch vmDuplicateClassification \
           vmAgenixBothSet vmAgenixNeitherSet; do
    eval "p=\$$v"
    ln -s "$p" "$out/$v"
  done
''
