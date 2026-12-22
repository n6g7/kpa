# The audit box: NixOS on EC2.
#
# OpenTofu sends this as the instance's user data, wrapped as
# `(<this file>) { agentKey = "…"; stateVersion = "…"; }` behind a `###`
# channel line, and the AMI's amazon-init applies it as configuration.nix at
# first boot. It then turns amazon-init off, so the box is configured in place
# from there on (/etc/nixos/configuration.nix) and a reboot doesn't put the
# user data back.
#
# What the audit needs from it:
# - one login, `audit`, for the agent: its SSH key only, through Session
#   Manager (no port is open), with sudo, since the whole box is the audit's;
# - a desktop: `audit` is logged in at boot to a headless sway (a real
#   compositor with data-control, under a real logind session and user service
#   manager), so the requester-on-the-desktop and clipboard checks run for real;
# - another uid, `other`, for checks across the uid boundary;
# - user namespaces for `audit` (subordinate ids), and the tracing tools.
{ agentKey, stateVersion }:
{
  config,
  lib,
  pkgs,
  modulesPath,
  ...
}:
let
  desktop = pkgs.writeShellScript "kpa-audit-desktop" ''
    export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=sway
    export WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1
    exec ${config.programs.sway.package}/bin/sway
  '';
in
{
  imports = [ "${modulesPath}/virtualisation/amazon-image.nix" ];

  system.stateVersion = stateVersion;
  virtualisation.amazon-init.enable = false;

  networking.hostName = "kpa-audit";
  time.timeZone = "UTC";
  documentation.nixos.enable = false;
  boot.tmp.cleanOnBoot = true;

  nix.settings = {
    experimental-features = [
      "nix-command"
      "flakes"
    ];
    auto-optimise-store = true;
  };

  # Reached through Session Manager only: its agent connects out, and opens
  # each session's tunnel to sshd on localhost. The firewall opens no port.
  services.amazon-ssm-agent.enable = true;
  networking.firewall.enable = true;
  services.openssh = {
    enable = true;
    openFirewall = false;
    settings = {
      PermitRootLogin = lib.mkForce "no";
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      AllowUsers = [ "audit" ];
      AllowAgentForwarding = false;
      AllowTcpForwarding = false;
      AllowStreamLocalForwarding = false;
      X11Forwarding = false;
    };
  };

  users.mutableUsers = false;
  users.users.audit = {
    isNormalUser = true;
    description = "The security audit's agents";
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keys = [ agentKey ];
    autoSubUidGidRange = true;
    linger = true;
  };
  users.users.other = {
    isNormalUser = true;
    description = "Another local uid, for checks across the uid boundary";
  };
  security.sudo.wheelNeedsPassword = false;

  programs.sway = {
    enable = true;
    extraPackages = with pkgs; [
      wl-clipboard
      swaylock
    ];
  };
  # The first boot switches to this configuration on its way to the
  # multi-user target, past the graphical one, so the desktop is wanted there
  # too.
  systemd.services.greetd.wantedBy = [ "multi-user.target" ];
  services.greetd = {
    enable = true;
    settings = {
      initial_session = {
        user = "audit";
        command = "${desktop}";
      };
      default_session = {
        user = "audit";
        command = "${desktop}";
      };
    };
  };

  environment.systemPackages = with pkgs; [
    bpftrace
    chromium
    curl
    fd
    file
    firefox
    fzf
    gdb
    git
    htop
    jq
    lsof
    ltrace
    psmisc
    python3
    ripgrep
    socat
    strace
    tmux
    tree
    wayland-utils
  ];
}
