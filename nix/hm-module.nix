# A home-manager module, curried over the flake's own `self` so it can
# default `package` to this flake's own build rather than making every
# caller pass it in. `flake.nix` exposes the result as
# `homeManagerModules.default`.
self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.kpa;
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
  isLinux = pkgs.stdenv.hostPlatform.isLinux;
  settingsFormat = pkgs.formats.toml { };

  # The agent's socket: `settings.ssh_agent.socket` if set, else kpa's
  # default (docs/ssh-agent.md § 7, docs/design.md § Files and sockets): under the runtime
  # directory on Linux, in `~/Library/Application Support` on macOS. Spelled
  # three ways: for the environment and the shells, where `$XDG_RUNTIME_DIR`
  # and `$HOME` expand (quoted where used, as the macOS path has a space; the
  # variables are unbraced because environment.d, bash and zsh read `$VAR`
  # as well as `${VAR}`, and fish reads only `$VAR`); for `ssh_config`,
  # where `%i` and `~` do; and in full, for `launchctl setenv`.
  agentSocket = (cfg.settings.ssh_agent or { }).socket or null;
  envAgentSocket =
    if agentSocket == null then
      if isDarwin then "$HOME/Library/Application Support/kpa/ssh-agent" else "$XDG_RUNTIME_DIR/kpa/ssh-agent"
    else if lib.hasPrefix "~/" agentSocket then
      "$HOME/" + lib.removePrefix "~/" agentSocket
    else
      agentSocket;
  sshConfigAgentSocket =
    if agentSocket != null then
      agentSocket
    else if isDarwin then
      "~/Library/Application Support/kpa/ssh-agent"
    else
      "/run/user/%i/kpa/ssh-agent";
  fullAgentSocket =
    if lib.hasPrefix "$HOME/" envAgentSocket then
      config.home.homeDirectory + "/" + lib.removePrefix "$HOME/" envAgentSocket
    else
      envAgentSocket;

  # Where a shell's own `SSH_AUTH_SOCK` is not an agent to keep: unset, or on
  # macOS the listener launchd opens for its own `ssh-agent`, which holds no
  # key unless the user adds one. A forwarded agent's socket, set by `sshd`,
  # is kept.
  launchdListener = "*/com.apple.launchd.*/Listeners";
  posixUnset =
    if isDarwin then
      ''[ -z "$SSH_AUTH_SOCK" ] || case "$SSH_AUTH_SOCK" in ${launchdListener}) true ;; *) false ;; esac''
    else
      ''[ -z "$SSH_AUTH_SOCK" ]'';
  fishUnset =
    if isDarwin then
      "not set -q SSH_AUTH_SOCK; or string match -q '${launchdListener}' -- $SSH_AUTH_SOCK"
    else
      "not set -q SSH_AUTH_SOCK";

  # `pick.keyBinding` (`ctrl-s`, `alt-s`) in each shell's own spelling.
  # The option's type admits only those two shapes, so the match holds
  # whenever the key is set; nothing reads this while it is null.
  pickKey =
    let
      parts = builtins.match "(ctrl|alt)-([a-z])" cfg.pick.keyBinding;
      modifier = builtins.elemAt parts 0;
      letter = builtins.elemAt parts 1;
    in
    if modifier == "ctrl" then
      {
        zsh = "^${letter}";
        bash = "\\C-${letter}";
        fish = "\\c${letter}";
      }
    else
      {
        zsh = "\\e${letter}";
        bash = "\\e${letter}";
        fish = "\\e${letter}";
      };

  # Where each browser reads host manifests. On Linux a Chromium-based
  # browser keeps its configuration under `xdg.configHome` and reads
  # `NativeMessagingHosts/` there, and Firefox reads
  # `~/.mozilla/native-messaging-hosts/`. On a Mac they are all under
  # `~/Library/Application Support`.
  chromiumBasedDirectories =
    if isDarwin then
      {
        chromium = "Chromium";
        google-chrome = "Google/Chrome";
        brave = "BraveSoftware/Brave-Browser";
        vivaldi = "Vivaldi";
      }
    else
      {
        chromium = "chromium";
        google-chrome = "google-chrome";
        brave = "BraveSoftware/Brave-Browser";
        vivaldi = "vivaldi";
      };
  firefoxManifests =
    if isDarwin then
      "Library/Application Support/Mozilla/NativeMessagingHosts"
    else
      ".mozilla/native-messaging-hosts";
  chromiumBasedBrowsers = builtins.filter (browser: chromiumBasedDirectories ? ${browser}) cfg.browsers;

  # Terminal flow control swallows these two keys before a shell reads them.
  pickKeyIsFlowControl = builtins.elem cfg.pick.keyBinding [
    "ctrl-s"
    "ctrl-q"
  ];
in
{
  options.services.kpa = {
    enable = lib.mkEnableOption "kpa, a read-only KeePass agent";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "kpa.packages.<system>.default";
      description = "The kpa package to run.";
    };

    settings = lib.mkOption {
      type = settingsFormat.type;
      default = { };
      description = ''
        Settings written to kpa's config file, in the shape documented by
        `config.example.toml` in the kpa repository (`idle_timeout`,
        `clipboard_timeout`, `password_prompt`, `password_prompt_timeout`, and one
        `[[database]]` table per database).
      '';
      example = lib.literalExpression ''
        {
          idle_timeout = "30m";
          clipboard_timeout = "30s";
          password_prompt = [ "sh" "-c" "exec fuzzel --dmenu --password --prompt \"$KPA_PROMPT_MESSAGE\"" ];
          database = [
            { name = "personal"; path = "/home/you/passwords.kdbx"; }
          ];
        }
      '';
    };

    promptPath = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "${config.home.profileDirectory}/bin"
        "/run/current-system/sw/bin"
        "/usr/local/bin"
        "/opt/homebrew/bin"
      ];
      defaultText = lib.literalExpression ''[ "''${config.home.profileDirectory}/bin" "/run/current-system/sw/bin" "/usr/local/bin" "/opt/homebrew/bin" ]'';
      description = ''
        On macOS, the directories, ahead of `/usr/bin:/bin:/usr/sbin:/sbin`,
        that make up the launch agent's `PATH`, which is where a prompt
        program named without a full path (`password_prompt`,
        `confirm_prompt`) is found. launchd gives an agent nothing but those
        four system directories and reads no shell profile. Linux's user
        unit takes the session's environment, so this has no effect there.
      '';
    };

    sshAgent.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Wire kpa's SSH agent (`settings.ssh_agent.socket`, by default
        `$XDG_RUNTIME_DIR/kpa/ssh-agent` on Linux and
        `~/Library/Application Support/kpa/ssh-agent` on macOS) into the
        session, as `docs/ssh-agent.md` § 8 describes: an `ssh_config`
        block and a login-shell default for tools that read neither, and
        `SSH_AUTH_SOCK` for the graphical session (environment.d on Linux,
        a second launch agent running `launchctl setenv` on macOS, for apps
        started from the Dock or the Finder).

        This option only adds kpa's own wiring. It does not turn off
        `services.gnome.gcr-ssh-agent` or a KeePass client's SSH agent
        integration, and it does not narrow `ForwardAgent`; turning those
        off, where they exist, is yours to do.
      '';
    };

    pick.keyBinding = lib.mkOption {
      type = lib.types.nullOr (lib.types.strMatching "ctrl-[abefgklnopqrstuvwy]|alt-[a-z]");
      default = null;
      example = "ctrl-s";
      description = ''
        A key that runs `kpa pick` in your interactive zsh, bash and fish
        shells, in each one home-manager manages (`programs.<shell>.enable`).
        Null binds nothing. A key is `ctrl-` or `alt-` and a letter, such as
        `ctrl-s` or `alt-s`. `ctrl-c`, `ctrl-d`, `ctrl-h`, `ctrl-i`,
        `ctrl-j`, `ctrl-m`, `ctrl-x` and `ctrl-z` are not accepted, because
        the terminal or the shell already uses them (interrupt, suspend,
        end of input, Backspace, Tab, Enter, newline, and the prefix of
        other bindings).

        The key types `kpa pick` as a command line and runs it, so it runs
        as if you had typed it, with the terminal in its normal modes. The
        line you were typing comes back at the next prompt, and `kpa pick`
        lands in your shell history.

        `ctrl-s` and `ctrl-q` are the terminal's flow-control keys. When the
        key is one of them, the binding also turns flow control off in zsh
        and bash (fish has it off already). No other key changes it.
      '';
    };

    browsers = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "firefox"
          "chromium"
          "google-chrome"
          "brave"
          "vivaldi"
        ]
      );
      default = [ ];
      example = [
        "firefox"
        "chromium"
      ];
      description = ''
        The browsers to write kpa's native messaging host manifest for, so
        that kpa's browser extension can start `kpa-browser-host` in them.
        None by default, so no manifest is written. Each manifest names the
        host in `package` and the extension that may start it.

        The manifests go where the OS's browsers read them: under
        `~/Library/Application Support` on a Mac.

        When one of the Chromium-based browsers is listed, the module also
        keeps the unpacked Chromium extension at
        `$XDG_DATA_HOME/kpa/browser-extension`, a path that stays the same
        across upgrades, to load from the browser's extensions page with its
        developer mode on. Installing the extension in a browser profile is
        yours to do, for Firefox too.
      '';
    };
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          assertion = (cfg.enable && isDarwin) -> cfg.package ? bundleExecutable;
          message = "services.kpa.package has no app bundle (its `bundleExecutable` passthru), which the macOS launch agent runs: use a kpa package built for macOS from this flake.";
        }
        {
          assertion = cfg.browsers != [ ] -> cfg.enable;
          message = "services.kpa.browsers requires services.kpa.enable.";
        }
        {
          assertion = cfg.sshAgent.enable -> cfg.enable;
          message = "services.kpa.sshAgent.enable requires services.kpa.enable.";
        }
        {
          assertion = cfg.pick.keyBinding != null -> cfg.enable;
          message = "services.kpa.pick.keyBinding requires services.kpa.enable.";
        }
      ];
    }

    (lib.mkIf cfg.enable {
      # `kpa` on PATH, for `kpa pick` and every other subcommand.
      home.packages = [ cfg.package ];

      xdg.configFile."kpa/config.toml".source = settingsFormat.generate "kpa-config.toml" cfg.settings;

      # kpa's desktop entry and icon, where the desktop looks for them: the
      # notifications it posts name the entry (`desktop-entry`), which
      # GNOME and KDE list for per-app settings. The entry is hidden from
      # launchers.
      xdg.dataFile = lib.optionalAttrs isLinux {
        "applications/fr.gnab.kpa.desktop".source = "${cfg.package}/share/applications/fr.gnab.kpa.desktop";
        "icons/hicolor/scalable/apps/fr.gnab.kpa.svg".source = "${cfg.package}/share/icons/hicolor/scalable/apps/fr.gnab.kpa.svg";
      };

    })

    # The service manager, one per OS: a systemd user unit on Linux, a
    # launchd agent on macOS.
    (lib.mkIf (cfg.enable && isLinux) {
      systemd.user.services.kpa = {
        Unit = {
          Description = "kpa, a read-only KeePass agent";
        };
        Service = {
          ExecStart = "${lib.getExe cfg.package} serve";
          Restart = "on-failure";

          # Sandboxing. Every directive here is `lib.mkDefault`, so a caller
          # who needs something looser can still set
          # `systemd.user.services.kpa.Service.<name> = lib.mkForce ...`.
          #
          # kpa's own daemon loop touches only AF_UNIX sockets (its client
          # socket, the D-Bus session and system buses for the tray, the
          # logind watcher and the service manager's environment, and the
          # Wayland socket for the clipboard), never execs another program
          # itself, and needs no writable+executable memory. The one path
          # that breaks that pattern is `unlock`, which execs the configured
          # `password_prompt` command (`config.example.toml`'s, e.g. a
          # dmenu-style picker) as a child that inherits every directive
          # below — each one here was checked against that child, not just
          # against kpa itself:
          #
          # - `MemoryDenyWriteExecute = true` blocks any prompt program that
          #   JITs at runtime (an embedded JS/Lua engine, PyPy, a browser
          #   view). A prompt like that needs
          #   `systemd.user.services.kpa.Service.MemoryDenyWriteExecute = lib.mkForce false;`.
          # - `RestrictNamespaces = true` blocks a prompt program that
          #   creates its own namespaces (e.g. one that re-sandboxes itself
          #   with bwrap, or a Flatpak-packaged picker). Override with
          #   `systemd.user.services.kpa.Service.RestrictNamespaces = lib.mkForce false;`.
          # - `PrivateTmp = true` gives the unit (and the prompt command) a
          #   private `/tmp`; a prompt command or script that specifically
          #   expects to share the host's `/tmp` with other processes needs
          #   `systemd.user.services.kpa.Service.PrivateTmp = lib.mkForce false;`.
          #
          # `ProtectHome` is deliberately left unset: `read-only` also makes
          # the per-user `/run/user/<uid>` read-only, which breaks kpa's own
          # socket (`$XDG_RUNTIME_DIR/kpa/sock`) and any prompt program that
          # keeps a lock file or cache there — not a safe default even
          # though the database itself is only ever read.
          #
          # `ProtectSystem = "strict"` leaves nothing writable that the unit
          # doesn't name, and an unlock writes the SSH keys' public halves,
          # which the agent lists while their database is locked, to
          # `$XDG_CACHE_HOME/kpa/ssh-keys`. `CacheDirectory` makes
          # `$XDG_CACHE_HOME/kpa` writable, and creates it.
          LimitCORE = lib.mkDefault 0;
          NoNewPrivileges = lib.mkDefault true;
          RestrictAddressFamilies = lib.mkDefault "AF_UNIX";
          MemoryDenyWriteExecute = lib.mkDefault true;
          SystemCallFilter = lib.mkDefault "@system-service";
          SystemCallArchitectures = lib.mkDefault "native";
          ProtectSystem = lib.mkDefault "strict";
          CacheDirectory = lib.mkDefault "kpa";
          PrivateTmp = lib.mkDefault true;
          RestrictNamespaces = lib.mkDefault true;
          LockPersonality = lib.mkDefault true;
          ProtectKernelTunables = lib.mkDefault true;
          ProtectKernelModules = lib.mkDefault true;
          ProtectKernelLogs = lib.mkDefault true;
          ProtectClock = lib.mkDefault true;
          ProtectControlGroups = lib.mkDefault true;
          ProtectHostname = lib.mkDefault true;
        };
        Install = {
          WantedBy = [ "default.target" ];
        };
      };
    })

    # docs/design.md § How it is put together: `kpa serve` as a plain foreground process, started
    # at login and restarted if it dies.
    #
    # - `LimitLoadToSessionType = "Aqua"` runs it in the login session, where
    #   the pasteboard, the menu bar and the prompts are.
    # - `ProcessType = "Interactive"`: a person waits on its answers.
    # - `RunAtLoad` starts it, locked, at login; `KeepAlive` restarts it.
    # - kpa logs to stderr, one line per event, and launchd keeps no journal
    #   of an agent's stderr, so it goes to `~/Library/Logs/kpa.log`.
    # - `PATH` is `promptPath` and the system directories.
    # - It runs the binary inside the package's app bundle by that path, not
    #   `bin/kpa`: that is a link, and a process started through a link isn't
    #   the bundle's (macOS finds the bundle from the path it was started
    #   by), so it would have no notification centre.
    (lib.mkIf (cfg.enable && isDarwin) {
      launchd.agents.kpa = {
        enable = true;
        config = {
          Label = "kpa";
          ProgramArguments = [
            "${cfg.package}/${cfg.package.bundleExecutable}"
            "serve"
          ];
          EnvironmentVariables.PATH = lib.concatStringsSep ":" (
            cfg.promptPath
            ++ [
              "/usr/bin"
              "/bin"
              "/usr/sbin"
              "/sbin"
            ]
          );
          LimitLoadToSessionType = "Aqua";
          ProcessType = "Interactive";
          RunAtLoad = true;
          KeepAlive = true;
          StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/kpa.log";
        };
      };
    })

    # `browsers`: the host manifests the package carries
    # (`nix/package.nix`), linked where each browser reads them, and the
    # unpacked Chromium extension at a stable path.
    (lib.mkIf (cfg.enable && cfg.browsers != [ ]) {
      home.file =
        lib.optionalAttrs (builtins.elem "firefox" cfg.browsers) {
          "${firefoxManifests}/kpa.json".source = "${cfg.package}/lib/mozilla/native-messaging-hosts/kpa.json";
        }
        // lib.optionalAttrs isDarwin (
          lib.listToAttrs (
            map (browser: {
              name = "Library/Application Support/${chromiumBasedDirectories.${browser}}/NativeMessagingHosts/kpa.json";
              value.source = "${cfg.package}/etc/chromium/native-messaging-hosts/kpa.json";
            }) chromiumBasedBrowsers
          )
        );

      xdg.configFile = lib.optionalAttrs isLinux (
        lib.listToAttrs (
          map (browser: {
            name = "${chromiumBasedDirectories.${browser}}/NativeMessagingHosts/kpa.json";
            value.source = "${cfg.package}/etc/chromium/native-messaging-hosts/kpa.json";
          }) chromiumBasedBrowsers
        )
      );

      xdg.dataFile = lib.optionalAttrs (chromiumBasedBrowsers != [ ]) {
        "kpa/browser-extension".source = "${cfg.package}/share/kpa/browser-extension";
      };
    })

    # docs/ssh-agent.md § 8, steps 3-4: point the
    # session, and sessions outside it, at kpa's agent socket. This only
    # adds kpa's own wiring (§ 8 step 2, narrowing `ForwardAgent`, and
    # turning off another agent are left to the caller, as the option above
    # says).
    (lib.mkIf (cfg.enable && cfg.sshAgent.enable) {
      # A fallback for sessions the desktop's environment doesn't reach (an
      # SSH session, a terminal-server shell): a forwarded agent that lists
      # keys wins, kpa answers otherwise. `programs.ssh.enable` is left
      # alone — a caller who manages `~/.ssh/config` some other way gets
      # no block, rather than having home-manager start managing that
      # file for them. Keyed by something other than the literal `"*"`
      # attribute, this block always renders before a catch-all set the
      # usual way, at `programs.ssh.settings."*"`: that one setting alone
      # is always written last, regardless of this block's position. The
      # path is quoted, for the space in a Mac's.
      programs.ssh.settings.kpa-ssh-agent = {
        header = ''Match host * exec "test -z '$SSH_AUTH_SOCK' || ! ssh-add -l >/dev/null 2>&1"'';
        IdentityAgent = ''"${sshConfigAgentSocket}"'';
      };

      # A second fallback, for tools that read neither the desktop's
      # environment nor `ssh_config`: default `SSH_AUTH_SOCK` in login
      # shells, leaving a forwarded agent's socket (set by sshd) alone. Only
      # the shells already managed by home-manager gain this; others are
      # untouched.
      programs.bash.profileExtra = lib.mkIf config.programs.bash.enable ''
        if ${posixUnset}; then
          export SSH_AUTH_SOCK="${envAgentSocket}"
        fi
      '';
      programs.zsh.profileExtra = lib.mkIf config.programs.zsh.enable ''
        if ${posixUnset}; then
          export SSH_AUTH_SOCK="${envAgentSocket}"
        fi
      '';
      programs.fish.loginShellInit = lib.mkIf config.programs.fish.enable ''
        if ${fishUnset}
            set -gx SSH_AUTH_SOCK "${envAgentSocket}"
        end
      '';
    })

    # Linux: the graphical session and everything it starts
    # (environment.d), including tools that read `SSH_AUTH_SOCK` directly
    # rather than `ssh_config`.
    (lib.mkIf (cfg.enable && cfg.sshAgent.enable && isLinux) {
      systemd.user.sessionVariables.SSH_AUTH_SOCK = lib.mkDefault envAgentSocket;
    })

    # macOS: the apps started from the Dock or the Finder, which read no
    # shell profile. A second launch agent puts kpa's socket in launchd's
    # environment at login, over the listener of the system's own agent;
    # the apps started after it inherit it.
    (lib.mkIf (cfg.enable && cfg.sshAgent.enable && isDarwin) {
      launchd.agents.kpa-ssh-auth-sock = {
        enable = true;
        config = {
          Label = "kpa-ssh-auth-sock";
          ProgramArguments = [
            "/bin/launchctl"
            "setenv"
            "SSH_AUTH_SOCK"
            fullAgentSocket
          ];
          LimitLoadToSessionType = "Aqua";
          RunAtLoad = true;
        };
      };
    })

    # The `pick.keyBinding` key, in the shells home-manager manages. Each
    # binding replaces the line being typed with `kpa pick`, runs it as an
    # ordinary command line, and puts the typed line back at the next prompt.
    # A command run from inside the line editor gets the editor's raw
    # terminal modes in bash and fish (no echo, Enter sent as `\r`), unlike
    # a command line, so each shell hands the line over to its own
    # command-line execution instead.
    (lib.mkIf (cfg.enable && cfg.pick.keyBinding != null) {
      programs.zsh.initContent = lib.mkIf config.programs.zsh.enable ''
        ${lib.optionalString pickKeyIsFlowControl "unsetopt flow_control\n"}
        kpa-pick-widget() {
          zle push-line
          BUFFER='kpa pick'
          zle accept-line
        }
        zle -N kpa-pick-widget
        bindkey '${pickKey.zsh}' kpa-pick-widget
      '';

      # `bind -x` is the only way to read or set the line (`READLINE_LINE`),
      # but a command it runs is inside the editor, so two of them only
      # stash and restore the line, and a macro around them accepts the
      # line in between. The keys after the accept stay queued and run at
      # the next prompt, before anything is typed.
      programs.bash.initExtra = lib.mkIf config.programs.bash.enable ''
        ${lib.optionalString pickKeyIsFlowControl "if [[ -t 0 ]]; then stty -ixon; fi\n"}
        __kpa_pick_stash() {
          __kpa_pick_line=$READLINE_LINE
          __kpa_pick_point=$READLINE_POINT
          READLINE_LINE='kpa pick'
          READLINE_POINT=8
        }
        __kpa_pick_restore() {
          READLINE_LINE=$__kpa_pick_line
          READLINE_POINT=$__kpa_pick_point
        }
        for __kpa_pick_keymap in emacs vi-insert; do
          bind -m $__kpa_pick_keymap -x '"\C-x\C-k1": __kpa_pick_stash'
          bind -m $__kpa_pick_keymap -x '"\C-x\C-k2": __kpa_pick_restore'
          bind -m $__kpa_pick_keymap '"${pickKey.bash}": "\C-x\C-k1\C-m\C-x\C-k2"'
        done
        unset __kpa_pick_keymap
      '';

      # `fish_postexec` puts the stashed line back after the command. fish
      # turns flow control off itself.
      programs.fish.interactiveShellInit = lib.mkIf config.programs.fish.enable ''
        function __kpa_pick_run
            set -g __kpa_pick_line (commandline | string collect)
            set -g __kpa_pick_cursor (commandline --cursor)
            commandline --replace 'kpa pick'
            commandline --function execute
        end
        function __kpa_pick_restore --on-event fish_postexec
            if set -q __kpa_pick_line
                commandline --replace -- $__kpa_pick_line
                commandline --cursor $__kpa_pick_cursor
                set -e __kpa_pick_line __kpa_pick_cursor
            end
        end
        bind ${pickKey.fish} __kpa_pick_run
        bind -M insert ${pickKey.fish} __kpa_pick_run
      '';
    })
  ];
}
