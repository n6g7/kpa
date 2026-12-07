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
# Run it with `nix build .#checks.x86_64-linux.hm-module-browsers -L`.
let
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
        programs = lib.mkOption {
          default = { };
          type = lib.types.attrsOf (
            lib.types.submodule {
              freeformType = lib.types.attrsOf lib.types.anything;
              options.enable = lib.mkOption {
                type = lib.types.bool;
                default = false;
              };
            }
          );
        };
      };
    };

  evaluate =
    kpaSettings:
    (lib.evalModules {
      modules = [
        stub
        homeManagerModule
        {
          _module.args.pkgs = pkgs;
          services.kpa = {
            package = kpa;
          }
          // kpaSettings;
        }
      ];
    }).config;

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
  withoutKpa = evaluate { browsers = [ "firefox" ]; };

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
  data = [ "kpa/browser-extension" ];
};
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
  data = [ ];
};
assert expect "firefox alone" (linked firefoxOnly) {
  home = [ ".mozilla/native-messaging-hosts/kpa.json" ];
  config = [ "kpa/config.toml" ];
  data = [ ];
};
assert expect "the other Chromium-based browsers" (linked others) {
  home = [ ];
  config = [
    "BraveSoftware/Brave-Browser/NativeMessagingHosts/kpa.json"
    "google-chrome/NativeMessagingHosts/kpa.json"
    "kpa/config.toml"
    "vivaldi/NativeMessagingHosts/kpa.json"
  ];
  data = [ "kpa/browser-extension" ];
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
assert expect "browsers without the service" (map (a: a.assertion) withoutKpa.assertions) [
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

    touch $out
  ''
