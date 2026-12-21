# NixOS module for the approval client helpers (#22).
#
# The privilege helper runs as root through doas.
# doas gates invocation of the helper only.
# The helper itself asks a human to approve one
# command. Neither doas nor sudo can express a
# dynamically approved command. doas is the smaller
# config: one permit rule, no persist. Cached auth
# is the opposite of per-command approval.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.bao-approval-helper;
in
{
  options.services.bao-approval-helper = {
    enable = lib.mkEnableOption "OpenBao approval client helpers";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The bao-approval-helper package.";
    };

    configFile = lib.mkOption {
      type = lib.types.path;
      default = "/etc/bao-approval-helper/config.json";
      description = ''
        Root-owned helper config file. It names the
        enrollment token file. It holds no secret.
      '';
    };

    agentUser = lib.mkOption {
      type = lib.types.str;
      description = "User that may invoke the privilege helper through doas.";
    };

    doas = {
      enable = lib.mkEnableOption "doas gate for the privilege helper" // {
        default = true;
      };
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    # No setuid wrapper. A setuid binary would let any
    # local user forge DOAS_USER and defeat the helper
    # allowlist. doas runs the helper as root instead.
    # The enrollment token file stays root-only.
    # One rule. No persist. The helper checks the
    # invoking user against its own allowlist too.
    security.doas = lib.mkIf cfg.doas.enable {
      enable = true;
      extraRules = [
        {
          users = [ cfg.agentUser ];
          runAs = "root";
          cmd = "${cfg.package}/bin/bao-approval-helper";
          noPass = true;
          keepEnv = false;
        }
      ];
    };
  };
}
