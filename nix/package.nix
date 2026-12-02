{
  lib,
  rustPlatform,
  jq,
  # The unpacked Chromium extension (nix/extension.nix), carried in the
  # package for `services.kpa.browsers` to link.
  extensionChromium,
  # The flake's own `self`, so `kpa version` can report the commit it was
  # built from. `null` falls back to "{crate version}+unknown" (there's no
  # `.git` in this derivation's build sandbox for build.rs to inspect
  # itself).
  rev ? null,
}:

rustPlatform.buildRustPackage {
  pname = "kpa";
  version = (lib.importTOML ../Cargo.toml).package.version;

  src = lib.cleanSource ../.;

  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ jq ];

  # What a browser needs to start `kpa-browser-host` for kpa's extension
  # (docs/browser.md § 9.1, § 9.3): a native messaging host manifest for
  # each family of browsers, where browser packages that take a list of
  # native messaging hosts look for them, and the unpacked Chromium
  # extension. The manifests name the host by its path in this package and
  # the extension by the id each browser's own extension manifest fixes, so
  # they can't drift from it: Chromium derives an extension's id from its
  # public `key` (the first 16 bytes of the SHA-256 of the key's DER, in hex
  # with the digits 0 to f written as a to p), and Firefox's is `gecko.id`.
  postInstall = ''
    chromium_id=$(jq -r .key extension/manifest.chromium.json \
      | base64 -d | sha256sum | head -c 32 | tr '0-9a-f' 'a-p')
    firefox_id=$(jq -r .browser_specific_settings.gecko.id extension/manifest.firefox.json)

    mkdir -p $out/etc/chromium/native-messaging-hosts $out/lib/mozilla/native-messaging-hosts
    jq -n --arg path "$out/bin/kpa-browser-host" --arg origin "chrome-extension://$chromium_id/" \
      '{name: "kpa", description: "kpa", type: "stdio", path: $path, allowed_origins: [$origin]}' \
      > $out/etc/chromium/native-messaging-hosts/kpa.json
    jq -n --arg path "$out/bin/kpa-browser-host" --arg id "$firefox_id" \
      '{name: "kpa", description: "kpa", type: "stdio", path: $path, allowed_extensions: [$id]}' \
      > $out/lib/mozilla/native-messaging-hosts/kpa.json

    mkdir -p $out/share/kpa
    cp -r --no-preserve=mode,ownership ${extensionChromium} $out/share/kpa/browser-extension
  '';

  env = lib.optionalAttrs (rev != null) {
    KPA_BUILD_REV = rev;
  };

  # The test suite needs keepassxc-cli, pykeepass and a dbus session to
  # build and drive fixtures (see flake.nix's devShell) — not something to
  # bring into this derivation's build sandbox. `nix develop -c cargo
  # test` runs the real suite; CI runs the same command.
  doCheck = false;

  meta = {
    description = "A small read-only KeePass agent";
    homepage = "https://github.com/n6g7/kpa";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "kpa";
  };
}
