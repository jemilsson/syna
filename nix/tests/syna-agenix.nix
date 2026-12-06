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
      machine.succeed("test ! -s /run/syna/ssh.warnings")
      machine.succeed("test ! -s /run/syna/agenix.warnings")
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
      machine.succeed("test ! -s /run/syna/ssh.warnings")
      machine.succeed("test ! -s /run/syna/agenix.warnings")
    '';
  };

  # ---------------------------------------------------------------------------
  # Eval-failure & configuration checks.
  # ---------------------------------------------------------------------------
  evalModuleFor = extraConfig:
    lib.evalModules {
      modules = [
        (pkgs.path + "/nixos/modules/misc/assertions.nix")
        ({ ... }: {
          options = {
            users.users = lib.mkOption { type = lib.types.attrs; default = { }; };
            users.groups = lib.mkOption { type = lib.types.attrs; default = { }; };
            security.sudo.extraRules = lib.mkOption { type = lib.types.listOf lib.types.attrs; default = [ ]; };
            services.openssh.enable = lib.mkOption { type = lib.types.bool; default = false; };
            services.openssh.package = lib.mkOption { type = lib.types.package; default = pkgs.openssh; };
            services.openssh.authorizedKeysFiles = lib.mkOption { type = lib.types.listOf lib.types.str; default = [ ]; };
            services.openssh.authorizedKeysCommand = lib.mkOption { type = lib.types.str; default = ""; };
            services.openssh.extraConfig = lib.mkOption { type = lib.types.str; default = ""; };
            services.openssh.settings = lib.mkOption {
              type = lib.types.attrsOf (lib.types.nullOr lib.types.str);
              default = { };
            };
            services.openssh.matchBlocks = lib.mkOption { type = lib.types.attrs; default = { }; };
            services.openssh.hostKeys = lib.mkOption {
              type = lib.types.listOf lib.types.attrs; default = [ ];
            };
            system.checks = lib.mkOption { type = lib.types.listOf lib.types.package; default = [ ]; };
            system.activationScripts = lib.mkOption { type = lib.types.attrs; default = { }; };
            systemd.services = lib.mkOption { type = lib.types.attrs; default = { }; };
            systemd.timers = lib.mkOption { type = lib.types.attrs; default = { }; };
            environment.etc = lib.mkOption { type = lib.types.attrs; default = { }; };
            environment.interactiveShellInit = lib.mkOption { type = lib.types.lines; default = ""; };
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

  evalAssertionsFor = extraConfig:
    let
      eval = evalModuleFor extraConfig;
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

  # vmAgenixHardeningEval: verify policy.keyPolicy defaults, timer, and activationScript.
  agenixHardeningEval = evalModuleFor ({ ... }: {
    services.syna.agenix = {
      enable = true;
      level = "fail";
      userRecipients = [ { recipient = alicePubkey; attestation = dummyBundle; } ];
    };
  });

  agenixHardeningOk =
    let
      kp = agenixHardeningEval.config.services.syna.agenix.policy.keyPolicy;
      svc = agenixHardeningEval.config.systemd.services.syna-agenix-verify;
    in
    kp.classical == { allow = true; minRsaBits = 4096; minEccBits = 384; }
    && kp.hybrid == { allow = true; minRsaBits = 4096; minEccBits = 256; }
    && kp.purePqc == { allow = false; }
    && kp.enforceAfter == null
    && (agenixHardeningEval.config.systemd.timers ? syna-agenix-verify)
    && (agenixHardeningEval.config.system.activationScripts ? syna-agenix-verify)
    && lib.elem "agenix.service" svc.requiredBy;

  vmAgenixHardeningEval = pkgs.runCommand "syna-agenix-hardening-eval" { } ''
    ${if agenixHardeningOk
      then ''echo "ok: agenix policy defaults, timer, requiredBy, and activationScript present"''
      else ''echo "FAIL: agenix hardening eval mismatch"; exit 1''}
    touch $out
  '';

  failingOpenssh = pkgs.writeShellScriptBin "ssh-keygen" "exit 255";
  mldsaB64 = "AAAAEHNzaC1tbGRzYTg3LXAzODQAAAAEVEVTVA==";
  mldsaKey = "ssh-mldsa87-p384 ${mldsaB64} pq@test";

  agenixPqOpensshPkgEval = evalModuleFor ({ ... }: {
    services.openssh.package = failingOpenssh;
    services.syna.agenix = {
      enable = true;
      level = "fail";
      userRecipients = [
        { recipient = mldsaKey; attestation = dummyBundle; }
      ];
    };
  });

  vmAgenixPqOpensshPkg = pkgs.runCommand "syna-agenix-vmPqOpensshPkg-eval"
    {
      nativeBuildInputs = [ pkgs.coreutils pkgs.openssl ];
      attestedJson = builtins.toJSON (builtins.head agenixPqOpensshPkgEval.config.system.checks).passthru.attestedWork;
      servicePath = builtins.concatStringsSep ":" agenixPqOpensshPkgEval.config.systemd.services.syna-agenix-verify.path;
      inherit mldsaB64;
    } ''
    set -euo pipefail
    expected_fp=$(printf '%s' "$mldsaB64" | base64 -d | openssl dgst -sha256 -binary | base64 -w0 | tr -d '=')
    printf '%s' "$attestedJson" | grep -q "$expected_fp" \
      || { echo "FAIL: expected PQ fingerprint $expected_fp in attestedWork"; exit 1; }
    printf '%s' "$servicePath" | grep -q "${failingOpenssh}" \
      || { echo "FAIL: expected custom services.openssh.package in syna-agenix-verify.path"; exit 1; }
    touch "$out"
  '';

in
pkgs.runCommand "syna-agenix-tests"
  {
    inherit vmH vmL vmSecretsMismatch vmDuplicateClassification
            vmAgenixBothSet vmAgenixNeitherSet vmAgenixHardeningEval
            vmAgenixPqOpensshPkg;
    passthru = {
      inherit vmH vmL vmSecretsMismatch vmDuplicateClassification
              vmAgenixBothSet vmAgenixNeitherSet vmAgenixHardeningEval
              vmAgenixPqOpensshPkg;
    };
  } ''
  mkdir -p $out
  for v in vmH vmL vmSecretsMismatch vmDuplicateClassification \
           vmAgenixBothSet vmAgenixNeitherSet vmAgenixHardeningEval \
           vmAgenixPqOpensshPkg; do
    eval "p=\$$v"
    ln -s "$p" "$out/$v"
  done
''
