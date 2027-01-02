{
  lib,
  rustPlatform,
  jq,
  stdenv,
  # The `codesign` for the build's ad hoc signature, on macOS: Apple's isn't
  # in the build sandbox.
  darwin,
  fetchFromGitHub,
  libplist,
  # The unpacked Chromium extension (nix/extension.nix), carried in the
  # package for `services.kpa.browsers` to link.
  extensionChromium,
  # The flake's own `self`, so `kpa version` can report the commit it was
  # built from. `null` falls back to "{crate version}+unknown" (there's no
  # `.git` in this derivation's build sandbox for build.rs to inspect
  # itself).
  rev ? null,
}:

let
  # The app bundle's place in the package, on macOS, and the program in it.
  bundle = "lib/kpa/kpa.app";
  bundleExecutable = "${bundle}/Contents/MacOS/kpa";

  # sigtool 0.2 is the first to take `-o runtime`; nixpkgs' before it
  # doesn't. Drop the override once the flake's nixpkgs carries 0.2.
  sigtool = darwin.sigtool.overrideAttrs (old: rec {
    version = "0.2.3";
    patches = [ ];
    buildInputs = old.buildInputs ++ [ libplist ];
    src = fetchFromGitHub {
      owner = "nix-community";
      repo = "sigtool";
      rev = "v${version}";
      hash = "sha256-bybUgdGArOPkhjIby58TGtwv1kOGgWi9MEL+Bb7SV8A=";
    };
  });
in
rustPlatform.buildRustPackage {
  pname = "kpa";
  version = (lib.importTOML ../Cargo.toml).workspace.package.version;

  src = lib.cleanSource ../.;

  cargoLock.lockFile = ../Cargo.lock;

  # The workspace's other crates are the Android app's, which this package
  # doesn't build.
  cargoBuildFlags = [
    "--package"
    "kpa"
  ];

  nativeBuildInputs = [ jq ] ++ lib.optionals stdenv.hostPlatform.isDarwin [ sigtool ];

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
  ''
  # The desktop entry that the notifications on Linux name (`desktop-entry`
  # hint), hidden from launchers, and kpa's padlock as its icon.
  + lib.optionalString stdenv.hostPlatform.isLinux ''
    install -Dm644 assets/fr.gnab.kpa.desktop $out/share/applications/fr.gnab.kpa.desktop
    substituteInPlace $out/share/applications/fr.gnab.kpa.desktop \
      --replace-fail 'Exec=kpa serve' "Exec=$out/bin/kpa serve"
    install -Dm644 assets/icon/colour/locked.svg \
      $out/share/icons/hicolor/scalable/apps/fr.gnab.kpa.svg
  '';

  # On macOS `kpa` is an app bundle, `lib/kpa/kpa.app`, which `bin/kpa`
  # links to: the notification API works only from a bundle. It is out of
  # `Applications/`, so home-manager doesn't link it into `~/Applications`.
  #
  # docs/design.md § Secrets, Hardening: the binaries carry an ad hoc
  # signature with the hardened runtime flag, the bundle's sealing its
  # `Info.plist` and icon. It runs in `postFixup`, after the stdenv's own ad
  # hoc signing, which would otherwise drop the flag.
  #
  # The hardened runtime validates the libraries a process loads: one
  # signed by another party, a Nix store library included, doesn't load.
  # The binaries' `libiconv` is the system's, which the stdenv otherwise
  # points at its own copy, so it is pointed back before signing.
  postFixup = lib.optionalString stdenv.hostPlatform.isDarwin ''
    for binary in $out/bin/*; do
      otool -L "$binary" | awk '/^\t\/nix\/store\/.*libiconv/ { print $1 }' | while read -r lib; do
        install_name_tool -change "$lib" "/usr/lib/$(basename "$lib")" "$binary"
      done
    done
    mkdir -p $out/lib/kpa
    sh ${../crates/kpa/build_support/make-bundle.sh} $out/${bundle} $out/bin/kpa \
      ${../assets/icon/kpa.icns} ${lib.escapeShellArg (lib.importTOML ../Cargo.toml).workspace.package.version}
    ln -sf ../${bundleExecutable} $out/bin/kpa
    sh ${../crates/kpa/build_support/codesign-adhoc.sh} $out/${bundle} $out/bin/kpa-browser-host
  '';

  # Where the program is, relative to the package: what the home-manager
  # module's launch agent runs. Only a macOS package has it.
  passthru = lib.optionalAttrs stdenv.hostPlatform.isDarwin { inherit bundleExecutable; };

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
