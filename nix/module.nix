self:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.rootgate;
  defaultPkg = (self.packages.${pkgs.stdenv.hostPlatform.system}.default or null);
  agentExecArgs =
    [
      "${cfg.package}/bin/rootgate-agent"
      "--guard-ms"
      (toString cfg.guardMs)
    ]
    ++ lib.optionals (cfg.themeFile != null) [
      "--theme"
      (toString cfg.themeFile)
    ]
    ++ cfg.extraArgs;
in
{
  options.services.rootgate = {
    enable = lib.mkEnableOption "rootgate stylizable Polkit UAC authentication agent";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = defaultPkg;
      description = "The rootgate package providing rootgate-agent and pam_rootgate.so.";
    };

    passwordlessConsent = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Install pam_rootgate.so ahead of pam_unix in /etc/pam.d/polkit-1 so clicking
        Allow in the rootgate Wayland overlay grants Polkit elevation without typing a password.
        If disabled (or if verification fails), PAM falls back to standard password auth.
      '';
    };

    sudoConsent = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Install pam_rootgate.so (socket mode) ahead of pam_unix in /etc/pam.d/sudo so running
        `sudo` pops up the stylizable rootgate Allow/Deny overlay instead of asking for a password.
        Automatically falls back to normal terminal password auth over SSH or TTY when rootgate-agent
        is not running.
      '';
    };

    sudoGlobalTimestamp = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Configure sudo with `Defaults timestamp_type=global` so approving one sudo command
        covers subsequent sudo commands across terminals/subshells for `sudoTimestampTimeout`
        minutes (`sudo -k` still clears it immediately).
      '';
    };

    sudoTimestampTimeout = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 5;
      description = "Minutes that an approved sudo timestamp remains valid when sudoGlobalTimestamp is enabled.";
    };

    allowedGroup = lib.mkOption {
      type = lib.types.strMatching "^[a-zA-Z0-9._-]+$";
      default = "wheel";
      description = "Unix group permitted to use passwordless Allow/Deny consent.";
    };

    guardMs = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 300;
      description = "Milliseconds before the Allow button becomes clickable (anti-accidental keypress guard).";
    };

    themeFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Optional path to a custom GTK4 CSS theme file. When null, rootgate-agent loads
        ~/.config/rootgate/theme.css if present, otherwise its bundled default theme.
      '';
    };

    debug = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable non-secret debug logging in pam_rootgate (logged to journald).";
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional CLI arguments passed to rootgate-agent.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.package != null;
        message = "services.rootgate.package must be set when using the Blood port flake without a nixpkgs Blood package";
      }
    ];

    security.polkit.enable = true;

    environment.systemPackages = [ cfg.package ];

    security.pam.services.polkit-1.rules.auth.rootgate = lib.mkIf cfg.passwordlessConsent {
      # Run directly before NixOS's default pam_unix rule (order 11700).
      order = 11500;
      control = "sufficient";
      modulePath = "${cfg.package}/lib/security/pam_rootgate.so";
      args =
        [
          "mode=conv"
          "agent_exe=${cfg.package}/libexec/rootgate-agent"
          "group=${cfg.allowedGroup}"
          "service=polkit-1"
          "cgroup_suffix=/rootgate-agent.service"
        ]
        ++ lib.optional cfg.debug "debug";
    };

    security.pam.services.sudo.rules.auth.rootgate = lib.mkIf cfg.sudoConsent {
      # Run directly before NixOS's default pam_unix rule (order 11700).
      # Allow -> done, explicit Deny -> PAM_MAXTRIES/die (stops sudo immediately with no retry loop),
      # unavailable/SSH/TTY -> ignore (clean fallback to pam_unix password auth).
      order = 11500;
      control = "[success=done maxtries=die default=ignore]";
      modulePath = "${cfg.package}/lib/security/pam_rootgate.so";
      args =
        [
          "mode=socket"
          "agent_exe=${cfg.package}/libexec/rootgate-agent"
          "group=${cfg.allowedGroup}"
          "service=sudo"
          "cgroup_suffix=/rootgate-agent.service"
        ]
        ++ lib.optional cfg.debug "debug";
    };

    security.sudo.extraConfig = lib.mkIf (cfg.sudoConsent && cfg.sudoGlobalTimestamp) (
      lib.mkAfter ''
        Defaults timestamp_type=global, timestamp_timeout=${toString cfg.sudoTimestampTimeout}
      ''
    );

    systemd.user.services.rootgate-agent = {
      description = "rootgate stylizable Polkit UAC authentication agent";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];

      serviceConfig = {
        Type = "simple";
        ExecStart = lib.escapeShellArgs agentExecArgs;
        Environment = [ "GDK_BACKEND=wayland" ];
        UnsetEnvironment = [
          "GTK_PATH"
          "GTK_MODULES"
          "GTK4_MODULES"
          "LD_PRELOAD"
          "LD_AUDIT"
          "DBUS_SYSTEM_BUS_ADDRESS"
        ];
        Restart = "on-failure";
        RestartSec = 1;
      };
    };
  };
}
