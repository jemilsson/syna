{ config, lib, pkgs, ... }:
let
  cfg = config.services.key-attestation-verifier.enforcePrivilegedSsh;
in {
  options.services.key-attestation-verifier.enforcePrivilegedSsh = {
    enable = lib.mkEnableOption "privileged SSH key attestation enforcement (stub)";
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = false;
      message = "services.key-attestation-verifier.enforcePrivilegedSsh: module body not yet implemented (Stage B/C).";
    }];
  };
}
