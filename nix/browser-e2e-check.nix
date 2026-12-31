{
  lib,
  testers,
  runCommand,
  writeShellScript,
  writeText,
  python3,
  nodejs,
  coreutils,
  chromium,
  firefox,
  dejavu_fonts,
  makeFontsConf,
  kpa,
  extension,
}:

# The end-to-end test of the browser extension: a machine with a real `kpa serve`,
# the native messaging host and the host manifests the package carries, and
# the extension in headless Chromium and Firefox, filling pages served in the
# machine. extension/test/e2e/run.js is the test; this sets the machine up.
#
# What is real: `kpa serve`, run by the user's service manager as it runs for
# a user, so that the host a browser starts counts as on the desktop; logind's
# display session, which a login on the console gives the user; the host and
# its manifests, the package's own; the extension's trees as they ship, and the
# background script's handling of every request; and the pages' fields, which
# the browsers' own scripts fill.
#
# What stands in for something, and is said in the PR that adds it:
# - The toolbar and the popup. A headless browser can't click the toolbar, so a
#   page of the test's copy of the extension sends the shipped background the
#   messages the popup sends (extension/test/e2e/hook.js and driver.js), and
#   its host permissions stand in for the tab access a click grants and for
#   the user allowing the badge's hosts in the settings page, which a browser
#   asks in a prompt this test can't answer.
# - The password prompt and the confirm prompt of passkeys. Each is a script that
#   writes down what it was asked, and answers with the throwaway password or, as
#   the test says, with the line that allows, the line that denies, the line that
#   hands the request to another authenticator, or none until it is killed.
#   Neither draws a window. The password prompt answers the unlock a popup asks
#   for, and the one a passkey sign-in asks for.
# - The sites. Pages on `*.localhost` names, which a browser resolves to the
#   machine itself, over plain HTTP.
let
  # A throwaway.
  password = "e2e-throwaway";

  databases = runCommand "kpa-e2e-databases" {
    nativeBuildInputs = [ (python3.withPackages (ps: [ ps.pykeepass ps.pycryptodomex ])) ];
  } ''
    mkdir $out
    python3 ${./browser-e2e/databases.py} $out ${password}
  '';

  # What the test runs, with the two drivers of the browsers and the witness it
  # shares with the find test.
  src = lib.fileset.toSource {
    root = ../extension/test;
    fileset = lib.fileset.unions [
      ../extension/test/e2e
      ../extension/test/witness.js
      ../extension/test/find/chromium.js
      ../extension/test/find/wait.js
      ../extension/test/find/firefox.js
    ];
  };

  # Writes down what it is asked, for the test to read, and answers.
  prompt = writeShellScript "kpa-e2e-prompt" ''
    asked="$XDG_RUNTIME_DIR/kpa-e2e-asked"
    printf '%s\n' "$KPA_PROMPT_MESSAGE" >> "$asked"
    printf '%s\n' "$KPA_PROMPT_DATA" >> "$asked.data"
    printf %s ${password}
  '';

  # The confirm prompt of passkeys: it writes down what it was asked, and
  # answers as the test says in a file. `allow`, `deny` and `another` choose that
  # line; `hold` writes its process id and waits to be killed, as a prompt does
  # while a user is deciding.
  passkeyPrompt = writeShellScript "kpa-e2e-passkey-prompt" ''
    export PATH=${lib.makeBinPath [ coreutils ]}
    files="$XDG_RUNTIME_DIR/kpa-e2e-passkey"
    cat > /dev/null
    printf '%s\n' "$KPA_PROMPT_MESSAGE" >> "$files-asked"
    printf '%s\n' "$KPA_PROMPT_DATA" >> "$files-asked.data"
    case "$(cat "$files-mode" 2>/dev/null || echo allow)" in
      deny) printf Deny ;;
      another) printf 'Use another authenticator' ;;
      hold)
        echo $$ > "$files-pid"
        exec sleep 600
        ;;
      *) printf Allow ;;
    esac
  '';

  config = writeText "kpa-e2e.toml" ''
    password_prompt = ["${prompt}"]
    password_prompt_timeout = "300s"

    [passkeys]
    confirm_prompt = ["${passkeyPrompt}"]

    [[database]]
    name = "personal"
    path = "${databases}/personal.kdbx"
    serve_passkeys = true

    # A login page that waits for a passkey is answered for this site. The
    # sign-in of the site's button is not affected, and `plain.localhost` has
    # no override, so nothing answers a page of it that waits.
    [[database.passkey]]
    relying_party = "pass.localhost"
    autofill = true

    [[database]]
    name = "work"
    path = "${databases}/work.kdbx"
    serve_passkeys = true

    [[database.passkey]]
    relying_party = "lock.localhost"
    autofill = true
  '';

  # The test, started in the user's service manager.
  run = writeShellScript "kpa-e2e-run" ''
    export PATH=${lib.makeBinPath [ coreutils ]}
    export FONTCONFIG_FILE=${makeFontsConf { fontDirectories = [ dejavu_fonts ]; }}
    export KPA_TEST_CHROMIUM=${lib.getExe chromium}
    export KPA_TEST_FIREFOX=${lib.getExe firefox}
    export KPA_TREE_CHROMIUM=${extension.chromium}
    export KPA_TREE_FIREFOX=${extension.firefox}
    export KPA_BIN=${kpa}/bin/kpa
    export KPA_E2E_ASKED="$XDG_RUNTIME_DIR/kpa-e2e-asked"
    export KPA_E2E_PASSKEY_PROMPT="$XDG_RUNTIME_DIR/kpa-e2e-passkey"
    export KPA_E2E_PASSKEYS=${databases}/passkeys.json
    exec ${nodejs}/bin/node ${src}/e2e/run.js
  '';

  # One request through the host, as a browser sends it.
  hostCall = writeShellScript "kpa-e2e-host-call" ''
    export KPA_HOST=${kpa}/bin/kpa-browser-host
    exec ${nodejs}/bin/node ${src}/e2e/host-call.js "$1"
  '';
in
testers.runNixOSTest {
  name = "kpa-browser-e2e";

  nodes.machine =
    { ... }:
    {
      virtualisation = {
        memorySize = 3072;
        cores = 2;
      };

      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
      };
      # A login on the console gives logind a session for the user, and the user's
      # service manager.
      services.getty.autologinUser = "alice";

      # Where Chromium looks for the host's manifest, and where Firefox looks in
      # a user's home: the package's own manifests, as the home-manager module
      # links them.
      environment.etc."chromium/native-messaging-hosts/kpa.json".source =
        "${kpa}/etc/chromium/native-messaging-hosts/kpa.json";
      systemd.tmpfiles.rules = [
        "d /home/alice/.mozilla 0755 alice users -"
        "d /home/alice/.mozilla/native-messaging-hosts 0755 alice users -"
        "L+ /home/alice/.mozilla/native-messaging-hosts/kpa.json - - - - ${kpa}/lib/mozilla/native-messaging-hosts/kpa.json"
      ];

      # `kpa serve` as a user service: it runs in the user's service manager, as
      # it does for a user, which is where the desktop's programs run. It has the
      # home-manager module's `ProtectSystem = "strict"`, so that the sign-in
      # with a database unlocked on demand shows that an unlock writes its cache
      # under it.
      systemd.user.services.kpa = {
        wantedBy = [ "default.target" ];
        serviceConfig = {
          ExecStart = "${kpa}/bin/kpa serve --config ${config}";
          ProtectSystem = "strict";
        };
      };
    };

  testScript = ''
    import json

    def on_the_desktop(command):
        # In alice's service manager, where the desktop's programs run.
        return f"systemd-run --user --machine=alice@.host --collect --pipe --wait -- {command}"

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("user@1000.service")

    # The display session: a login on the console gives the user one, which
    # logind names as the user's `Display`, active and not locked. That is
    # what kpa reads, and what a desktop's login gives it.
    machine.wait_until_succeeds("loginctl show-user alice --property=Display --value | grep -E '^[0-9]+$'")
    display = machine.succeed("loginctl show-user alice --property=Display --value").strip()
    print(machine.succeed(f"loginctl show-session {display} -p Type -p Class -p Active -p LockedHint -p State"))
    assert machine.succeed(f"loginctl show-session {display} --property=Active --value").strip() == "yes"
    assert machine.succeed(f"loginctl show-session {display} --property=LockedHint --value").strip() == "no"

    machine.wait_until_succeeds(on_the_desktop("systemctl --user is-active kpa"))
    machine.wait_until_succeeds("test -S /run/user/1000/kpa/browser")

    # The gate is real: the same user, asking the same socket through the same
    # host, is answered on the desktop and refused outside it.
    request = json.dumps({"v": 3, "op": "logins", "origin": "http://shop.localhost"})
    from_the_desktop = json.loads(machine.succeed(on_the_desktop(f"${hostCall} '{request}'")))
    outside = json.loads(machine.succeed(
        f"runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/1000 ${hostCall} '{request}'"
    ))
    print(from_the_desktop, outside)
    assert from_the_desktop["ok"] is True, from_the_desktop
    assert outside["ok"] is False and outside["error"] == "no_display", outside
    status = lambda command: json.loads(machine.succeed(command))["can_copy"]
    assert status(on_the_desktop("${kpa}/bin/kpa --json status")) is True
    assert status("runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/1000 ${kpa}/bin/kpa --json status") is False

    # `personal` is unlocked at the desk; `work` is left for the popup's unlock
    # and for a passkey sign-in's.
    machine.succeed(on_the_desktop("${kpa}/bin/kpa unlock personal"))

    print(machine.succeed(on_the_desktop("${run}"), timeout=3000))
  '';
}
