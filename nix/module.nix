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
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Source for the priv helper config. The module
        installs it at the fixed path
        /etc/bao-approval-helper/config.json with mode
        0400 and root ownership. The helper refuses any
        other config path as root. The config names the
        root-only enrollment token file. It holds no
        secret value itself.
      '';
    };

    agentConfigFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Source for the agent helper config. The module
        installs it at /etc/bao-approval-helper/agent.json.
        kubectl and ssh read it as the agent user. It
        names a separate enrollment token file. That
        token is agent-readable and must carry only the
        kubectl and ssh scopes. Server-side roles enforce
        the limits for that identity.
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
    assertions = [
      {
        assertion = !cfg.doas.enable || cfg.configFile != null;
        message = "bao-approval-helper: configFile is required when the doas priv gate is enabled";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    # Fixed paths only. The priv config is root-only.
    # The agent config holds no secret and is readable.
    environment.etc = lib.mkMerge [
      (lib.mkIf (cfg.configFile != null) {
        "bao-approval-helper/config.json" = {
          source = cfg.configFile;
          mode = "0400";
          user = "root";
          group = "root";
        };
      })
      (lib.mkIf (cfg.agentConfigFile != null) {
        "bao-approval-helper/agent.json" = {
          source = cfg.agentConfigFile;
          mode = "0444";
          user = "root";
          group = "root";
        };
      })
    ];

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
