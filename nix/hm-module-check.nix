{
  lib,
  pkgs,
  runCommand,
  jq,
  # The package the module links from, and the module itself.
  kpa,
  homeManagerModule,
}:

# Evaluates the home-manager module for `services.kpa.browsers`, against the
# few home-manager options the module sets, declared here as plain
# attribute sets, and checks which files it links for each list of browsers.
# Then checks what the package carries for them.
#
# Run it with `nix build .#checks.x86_64-linux.hm-module-browsers -L`, or
# `.#checks.aarch64-darwin.hm-module-browsers`.
let
  # The package the module is given. The macOS package carries the path of
  # its app bundle's program (`bundleExecutable`), which the launch agent
  # runs. The module is also evaluated for a Mac here with a Linux package,
  # which has none, so one is given.
  kpaWithBundle = {
    bundleExecutable = "lib/kpa/kpa.app/Contents/MacOS/kpa";
  }
  // kpa;

  # The options of home-manager's and the system's that the module reads or
  # sets, with types that only collect what is defined.
  stub =
    { lib, ... }:
    {
      options = {
        assertions = lib.mkOption {
          type = lib.types.listOf lib.types.unspecified;
          default = [ ];
        };
        home.homeDirectory = lib.mkOption { type = lib.types.str; };
        home.profileDirectory = lib.mkOption { type = lib.types.str; };
        launchd.agents = lib.mkOption {
          type = lib.types.attrsOf lib.types.raw;
          default = { };
        };
        home.packages = lib.mkOption {
          type = lib.types.listOf lib.types.package;
          default = [ ];
        };
        home.file = lib.mkOption {
          type = lib.types.attrsOf lib.types.raw;
          default = { };
        };
        xdg.configFile = lib.mkOption {
          type = lib.types.attrsOf lib.types.raw;
          default = { };
        };
        xdg.dataFile = lib.mkOption {
          type = lib.types.attrsOf lib.types.raw;
          default = { };
        };
        systemd.user.services = lib.mkOption {
          type = lib.types.attrsOf lib.types.raw;
          default = { };
        };
        systemd.user.sessionVariables = lib.mkOption {
          type = lib.types.attrsOf lib.types.raw;
          default = { };
        };
        programs =
          let
            lines = lib.mkOption {
              type = lib.types.lines;
              default = "";
            };
            shell = extra: {
              options = {
                enable = lib.mkOption {
                  type = lib.types.bool;
                  default = false;
                };
              }
              // lib.genAttrs extra (_: lines);
            };
          in
          {
            ssh.settings = lib.mkOption {
              type = lib.types.attrsOf lib.types.raw;
              default = { };
            };
            bash = lib.mkOption {
              type = lib.types.submodule (shell [ "profileExtra" ]);
              default = { };
            };
            zsh = lib.mkOption {
              type = lib.types.submodule (shell [ "profileExtra" ]);
              default = { };
            };
            fish = lib.mkOption {
              type = lib.types.submodule (shell [ "loginShellInit" ]);
              default = { };
            };
          };
      };
    };

  # The same `pkgs` for each platform the module writes a service for: it
  # reads only the platform's flag, so the check runs on either build system.
  onPlatform =
    platform:
    pkgs
    // {
      stdenv = pkgs.stdenv // {
        hostPlatform = pkgs.stdenv.hostPlatform // {
          isDarwin = platform == "darwin";
          isLinux = platform == "linux";
        };
      };
    };
  darwinPkgs = onPlatform "darwin";

  evaluateWith =
    extra: pkgs: kpaSettings:
    (lib.evalModules {
      modules = [
        stub
        homeManagerModule
        extra
        {
          _module.args.pkgs = pkgs;
          home.homeDirectory = "/home/user";
          home.profileDirectory = "/home/user/.nix-profile";
          services.kpa = {
            package = kpaWithBundle;
          }
          // kpaSettings;
        }
      ];
    }).config;
  evaluateOn = evaluateWith { };
  evaluate = evaluateOn (onPlatform "linux");

  linked =
    config:
    {
      home = builtins.attrNames config.home.file;
      config = builtins.attrNames config.xdg.configFile;
      data = builtins.attrNames config.xdg.dataFile;
    };

  sourceOf = file: "${file.source}";

  both = evaluate {
    enable = true;
    browsers = [
      "firefox"
      "chromium"
    ];
  };
  none = evaluate { enable = true; };
  firefoxOnly = evaluate {
    enable = true;
    browsers = [ "firefox" ];
  };
  others = evaluate {
    enable = true;
    browsers = [
      "google-chrome"
      "brave"
      "vivaldi"
    ];
  };
  mac = evaluateOn darwinPkgs { enable = true; };
  macBrowsers = evaluateOn darwinPkgs {
    enable = true;
    browsers = [
      "firefox"
      "chromium"
      "google-chrome"
      "brave"
      "vivaldi"
    ];
  };
  # The SSH agent wiring, with every shell the module writes for on.
  allShells = {
    programs.bash.enable = true;
    programs.zsh.enable = true;
    programs.fish.enable = true;
  };
  sshLinux = evaluateWith allShells (onPlatform "linux") {
    enable = true;
    sshAgent.enable = true;
  };
  sshMac = evaluateWith allShells darwinPkgs {
    enable = true;
    sshAgent.enable = true;
  };
  sshMacSocket = evaluateWith allShells darwinPkgs {
    enable = true;
    sshAgent.enable = true;
    settings.ssh_agent.socket = "~/agent sock";
  };
  withoutKpa = evaluate { browsers = [ "firefox" ]; };

  # What the module links for the desktop on Linux: kpa's entry and icon.
  desktop = [
    "applications/fr.gnab.kpa.desktop"
    "icons/hicolor/scalable/apps/fr.gnab.kpa.svg"
  ];

  expect =
    what: got: expected:
    lib.assertMsg (got == expected) "${what}: got ${builtins.toJSON got}, expected ${builtins.toJSON expected}";
in
assert expect "firefox and chromium" (linked both) {
  home = [ ".mozilla/native-messaging-hosts/kpa.json" ];
  config = [
    "chromium/NativeMessagingHosts/kpa.json"
    "kpa/config.toml"
  ];
  data = desktop ++ [ "kpa/browser-extension" ];
};
assert expect "the desktop entry and icon come from the package"
  [
    (sourceOf both.xdg.dataFile."applications/fr.gnab.kpa.desktop")
    (sourceOf both.xdg.dataFile."icons/hicolor/scalable/apps/fr.gnab.kpa.svg")
  ]
  [
    "${kpa}/share/applications/fr.gnab.kpa.desktop"
    "${kpa}/share/icons/hicolor/scalable/apps/fr.gnab.kpa.svg"
  ];
assert expect "the sources of firefox and chromium"
  [
    (sourceOf both.home.file.".mozilla/native-messaging-hosts/kpa.json")
    (sourceOf both.xdg.configFile."chromium/NativeMessagingHosts/kpa.json")
    (sourceOf both.xdg.dataFile."kpa/browser-extension")
  ]
  [
    "${kpa}/lib/mozilla/native-messaging-hosts/kpa.json"
    "${kpa}/etc/chromium/native-messaging-hosts/kpa.json"
    "${kpa}/share/kpa/browser-extension"
  ];
assert expect "no browsers" (linked none) {
  home = [ ];
  config = [ "kpa/config.toml" ];
  data = desktop;
};
assert expect "firefox alone" (linked firefoxOnly) {
  home = [ ".mozilla/native-messaging-hosts/kpa.json" ];
  config = [ "kpa/config.toml" ];
  data = desktop;
};
assert expect "the other Chromium-based browsers" (linked others) {
  home = [ ];
  config = [
    "BraveSoftware/Brave-Browser/NativeMessagingHosts/kpa.json"
    "google-chrome/NativeMessagingHosts/kpa.json"
    "kpa/config.toml"
    "vivaldi/NativeMessagingHosts/kpa.json"
  ];
  data = desktop ++ [ "kpa/browser-extension" ];
};
# The unit's file system is read-only but for what it names, and an unlock
# writes kpa's cache under `$XDG_CACHE_HOME/kpa`: both are defaults a caller
# can override.
assert expect "the unit's file system"
  (lib.getAttrs [
    "ProtectSystem"
    "CacheDirectory"
  ] both.systemd.user.services.kpa.Service)
  {
    ProtectSystem = lib.mkDefault "strict";
    CacheDirectory = lib.mkDefault "kpa";
  };
# On a Mac the module writes a launch agent where it writes a systemd unit
# on Linux: in the login session, started at login, kept alive, logging to
# `~/Library/Logs`, with a `PATH` for prompt programs.
assert expect "no launch agent on Linux" (builtins.attrNames both.launchd.agents) [ ];
assert expect "no systemd unit on a Mac" (builtins.attrNames mac.systemd.user.services) [ ];
assert expect "the launch agent" (builtins.attrNames mac.launchd.agents) [ "kpa" ];
assert expect "the launch agent's job" mac.launchd.agents.kpa.config {
  Label = "kpa";
  ProgramArguments = [
    "${kpaWithBundle}/${kpaWithBundle.bundleExecutable}"
    "serve"
  ];
  EnvironmentVariables.PATH = "/home/user/.nix-profile/bin:/run/current-system/sw/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin";
  LimitLoadToSessionType = "Aqua";
  ProcessType = "Interactive";
  RunAtLoad = true;
  KeepAlive = true;
  StandardErrorPath = "/home/user/Library/Logs/kpa.log";
};
assert expect "the launch agent's PATH when set"
  (evaluateOn darwinPkgs {
    enable = true;
    promptPath = [ "/opt/prompts/bin" ];
  }).launchd.agents.kpa.config.EnvironmentVariables.PATH
  "/opt/prompts/bin:/usr/bin:/bin:/usr/sbin:/sbin";
assert expect "the config file on a Mac" (linked mac).config [ "kpa/config.toml" ];
# A Mac's browsers read their manifests under `~/Library/Application Support`.
assert expect "the browsers on a Mac" (linked macBrowsers) {
  home = [
    "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/kpa.json"
    "Library/Application Support/Chromium/NativeMessagingHosts/kpa.json"
    "Library/Application Support/Google/Chrome/NativeMessagingHosts/kpa.json"
    "Library/Application Support/Mozilla/NativeMessagingHosts/kpa.json"
    "Library/Application Support/Vivaldi/NativeMessagingHosts/kpa.json"
  ];
  config = [ "kpa/config.toml" ];
  data = [ "kpa/browser-extension" ];
};
assert expect "the sources of a Mac's firefox and chrome"
  [
    (sourceOf macBrowsers.home.file."Library/Application Support/Mozilla/NativeMessagingHosts/kpa.json")
    (sourceOf macBrowsers.home.file."Library/Application Support/Google/Chrome/NativeMessagingHosts/kpa.json")
  ]
  [
    "${kpa}/lib/mozilla/native-messaging-hosts/kpa.json"
    "${kpa}/etc/chromium/native-messaging-hosts/kpa.json"
  ];
# The SSH agent wiring names the OS's socket: the runtime directory on
# Linux, `~/Library/Application Support` on a Mac, quoted in `ssh_config`
# for its space. A Mac also gets a launch agent that sets the variable for
# the apps started from the Dock, and no environment.d entry.
assert expect "the ssh_config block on Linux" sshLinux.programs.ssh.settings.kpa-ssh-agent {
  header = ''Match host * exec "test -z '$SSH_AUTH_SOCK' || ! ssh-add -l >/dev/null 2>&1"'';
  IdentityAgent = ''"/run/user/%i/kpa/ssh-agent"'';
};
assert expect "the session variable on Linux" sshLinux.systemd.user.sessionVariables {
  SSH_AUTH_SOCK = "$XDG_RUNTIME_DIR/kpa/ssh-agent";
};
assert expect "no SSH launch agent on Linux" (builtins.attrNames sshLinux.launchd.agents) [ ];
assert expect "the zsh default on Linux" sshLinux.programs.zsh.profileExtra ''
  if [ -z "$SSH_AUTH_SOCK" ]; then
    export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/kpa/ssh-agent"
  fi
'';
assert expect "the ssh_config block on a Mac" sshMac.programs.ssh.settings.kpa-ssh-agent {
  header = ''Match host * exec "test -z '$SSH_AUTH_SOCK' || ! ssh-add -l >/dev/null 2>&1"'';
  IdentityAgent = ''"~/Library/Application Support/kpa/ssh-agent"'';
};
assert expect "no environment.d entry on a Mac" sshMac.systemd.user.sessionVariables { };
assert expect "the launch agents on a Mac" (builtins.attrNames sshMac.launchd.agents) [
  "kpa"
  "kpa-ssh-auth-sock"
];
assert expect "the launch agent that sets the Dock's variable"
  sshMac.launchd.agents.kpa-ssh-auth-sock.config
  {
    Label = "kpa-ssh-auth-sock";
    ProgramArguments = [
      "/bin/launchctl"
      "setenv"
      "SSH_AUTH_SOCK"
      "/home/user/Library/Application Support/kpa/ssh-agent"
    ];
    LimitLoadToSessionType = "Aqua";
    RunAtLoad = true;
  };
assert expect "the zsh default on a Mac" sshMac.programs.zsh.profileExtra ''
  if [ -z "$SSH_AUTH_SOCK" ] || case "$SSH_AUTH_SOCK" in */com.apple.launchd.*/Listeners) true ;; *) false ;; esac; then
    export SSH_AUTH_SOCK="$HOME/Library/Application Support/kpa/ssh-agent"
  fi
'';
assert expect "the fish default on a Mac" sshMac.programs.fish.loginShellInit ''
  if not set -q SSH_AUTH_SOCK; or string match -q '*/com.apple.launchd.*/Listeners' -- $SSH_AUTH_SOCK
      set -gx SSH_AUTH_SOCK "$HOME/Library/Application Support/kpa/ssh-agent"
  end
'';
assert expect "a configured socket on a Mac"
  [
    sshMacSocket.programs.ssh.settings.kpa-ssh-agent.IdentityAgent
    (builtins.elemAt sshMacSocket.launchd.agents.kpa-ssh-auth-sock.config.ProgramArguments 3)
  ]
  [
    ''"~/agent sock"''
    "/home/user/agent sock"
  ];
assert expect "browsers without the service" (map (a: a.assertion) withoutKpa.assertions) [
  true
  false
  true
  true
];
runCommand "kpa-hm-module-browsers"
  {
    nativeBuildInputs = [ jq ];
    extension = ../extension;
  }
  ''
    manifests=${kpa}/etc/chromium/native-messaging-hosts
    firefox=${kpa}/lib/mozilla/native-messaging-hosts

    test -f $manifests/kpa.json
    test -f $firefox/kpa.json
    test -d ${kpa}/share/kpa/browser-extension
    test -f ${kpa}/share/kpa/browser-extension/manifest.json

    # Both manifests name the host in this package and the extension's ids.
    test "$(jq -r .path $manifests/kpa.json)" = ${kpa}/bin/kpa-browser-host
    test "$(jq -r .path $firefox/kpa.json)" = ${kpa}/bin/kpa-browser-host
    test -x ${kpa}/bin/kpa-browser-host
    test "$(jq -r '.allowed_extensions[0]' $firefox/kpa.json)" \
      = "$(jq -r .browser_specific_settings.gecko.id $extension/manifest.firefox.json)"
    id=$(jq -r '.allowed_origins[0]' $manifests/kpa.json)
    case "$id" in
      chrome-extension://????????????????????????????????/) ;;
      *) echo "not an extension origin: $id" >&2; exit 1 ;;
    esac

    ${lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
      # The desktop entry notifications name, hidden from launchers, with
      # the host's path and kpa's icon.
      entry=${kpa}/share/applications/fr.gnab.kpa.desktop
      grep -qx 'NoDisplay=true' $entry
      grep -qx 'Icon=fr.gnab.kpa' $entry
      grep -qx 'Exec=${kpa}/bin/kpa serve' $entry
      test -f ${kpa}/share/icons/hicolor/scalable/apps/fr.gnab.kpa.svg
    ''}

    touch $out
  ''
