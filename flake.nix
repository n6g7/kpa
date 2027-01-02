{
  description = "kpa — read-only KeePass agent";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Rust toolchains nixpkgs doesn't package: a pinned nightly rustc for
    # fuzz/, since cargo-fuzz's instrumentation flags
    # (`-Cinstrument-coverage`, `-Zsanitizer=...`) are nightly-only, and the
    # standard libraries of the targets release binaries are built for. Only
    # `devShells.fuzz` and `devShells.binaries` below pull this in.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { self, nixpkgs, flake-utils, rust-overlay }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        rustBin =
          (import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          }).rust-bin;
        extension = pkgs.callPackage ./nix/extension.nix { };
        androidSdk = import ./nix/android-sdk.nix { inherit nixpkgs system; };
      in
      {
        packages.default = pkgs.callPackage ./nix/package.nix {
          rev = self.dirtyShortRev or self.shortRev or null;
          extensionChromium = extension.chromium;
        };

        # The browser extension, one tree per browser (nix/extension.nix).
        packages.extension-chromium = extension.chromium;
        packages.extension-firefox = extension.firefox;

        # `extension-find` runs the extension's find script on the test pages
        # in extension/test/find (sign-up and change-password forms, search
        # and newsletter boxes, hidden and covered fields, shadow roots,
        # frames, ...), in headless Chromium and in Firefox, and checks it
        # outlines the fields each page says it must, and that the outlines
        # go again. It checks too what the content script says of each page
        # (whether it has a login form) and that it changes nothing in the
        # page. Both browsers run inside the build sandbox; see
        # nix/extension-find-check.nix. Run it with
        # `nix build .#checks.x86_64-linux.extension-find -L`. It is for Linux
        # alone: nixpkgs builds Chromium only there, and the check leans on
        # Linux's build sandbox and fontconfig.
        #
        # `icons` draws the icon again with assets/icon/generate.py and
        # checks the committed SVGs and PNGs match (nix/icons-check.nix). It
        # is for x86_64-linux alone, where CI runs and the committed PNGs
        # are rendered: antialiasing can round differently on another CPU
        # architecture.
        checks =
          {
            # `hm-module-browsers` evaluates the home-manager module for
            # `services.kpa.browsers` and checks what it links, and what the
            # package carries for it, its launch agents for a Mac and the
            # SSH agent wiring on both OSes (nix/hm-module-check.nix). It runs on Linux and macOS.
            hm-module-browsers = pkgs.callPackage ./nix/hm-module-check.nix {
              kpa = self.packages.${system}.default;
              homeManagerModule = self.homeManagerModules.default;
            };
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            extension-find = pkgs.callPackage ./nix/extension-find-check.nix { inherit extension; };

            # `browser-e2e` fills test pages in headless Chromium and Firefox
            # through a real `kpa serve` and the native messaging host, in a
            # NixOS VM (nix/browser-e2e-check.nix, extension/test/e2e/). Run it
            # with `nix build .#checks.x86_64-linux.browser-e2e -L`; it needs
            # `kvm` among the build machine's system features to run at a usable
            # speed, and boots in software without it.
            browser-e2e = pkgs.callPackage ./nix/browser-e2e-check.nix {
              kpa = self.packages.${system}.default;
              inherit extension;
            };
          }
          // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
            icons = pkgs.callPackage ./nix/icons-check.nix { };
          };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            # Neither of these is a Rust dependency — crates/kpa/tests/fixture.sh shells
            # out to both to build throwaway .kdbx fixtures rather than
            # hand-rolling the KDBX format in a test helper. keepassxc-cli
            # only ever produces KDBX3 (no CLI flag controls this — verified
            # against 2.7.12's --help); pykeepass is here specifically to
            # produce a KDBX4 fixture too, so both formats keepass claims to
            # support are actually exercised by the test suite.
            keepassxc
            (python3.withPackages (ps: [ ps.pykeepass ]))
            # ssh-keygen and ssh-add: crates/kpa/tests/fixture.sh generates the SSH
            # agent fixture's keys with ssh-keygen, and the SSH agent's
            # integration tests drive kpa with ssh-add and ssh-keygen -Y.
            openssh
            # Renders the icon's SVGs to the PNGs the tray embeds and the
            # extension ships — see assets/icon/generate.py, which runs on
            # the python3 above. Not a Rust dependency, and not needed for a
            # normal build: the PNGs it produces are committed.
            resvg
            # extension/'s tests: `node --test "extension/test/*.test.js"`. The extension itself
            # has no dependencies; Node is only its test runner.
            nodejs
          ]
          # What only Linux has (D-Bus, Wayland, the tray), so what drives
          # those by hand and in tests is Linux's too.
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux (
            with pkgs;
            [
              # crates/kpa/tests/logind.rs starts a private dbus-daemon for its mock logind.
              dbus
              # wl-copy/wl-paste, for driving the clipboard by hand and in
              # crates/kpa/tests/clipboard.rs — kpa itself doesn't use them (its own
              # client is crates/kpa/src/clipboard/wayland/).
              wl-clipboard
              # A StatusNotifierItem host, for trying the tray by hand — not a
              # Rust dependency (that's ksni, in Cargo.toml). Any host that advertises
              # org.kde.StatusNotifierWatcher on the session bus works; this
              # is just a small, scriptable one to run for that.
              waybar
            ]
          );

          # rust-analyzer and clippy both want to find the sysroot's source;
          # RUST_SRC_PATH keeps that working without a separate rustup install.
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };

        # What .github/workflows/release.yml's extension job runs: packing
        # the extension's trees and signing the Firefox one. `actionlint`
        # checks the workflows themselves. Kept apart from `devShells.default`
        # so nobody building kpa downloads them.
        devShells.release = pkgs.mkShell {
          packages = with pkgs; [
            web-ext
            zip
            unzip
            jq
            actionlint
          ];
        };

        # What .github/workflows/release.yml's binaries job builds with: the
        # rustc nixpkgs packages, the version every other build uses, with
        # the standard library of each target a release ships a binary for.
        # The Linux targets are musl's, so that the binaries link statically
        # and run on any distribution; the macOS one is Apple silicon's. A
        # target added to the job's matrix is
        # added here.
        devShells.binaries = pkgs.mkShell {
          packages = [
            (rustBin.stable.${pkgs.rustc.version}.minimal.override {
              targets =
                if pkgs.stdenv.hostPlatform.isDarwin then
                  [ "aarch64-apple-darwin" ]
                else
                  [
                    "x86_64-unknown-linux-musl"
                    "aarch64-unknown-linux-musl"
                  ];
            })
          ];
        };

        # The Android app's tools: `nix develop .#android`, then
        # `android/dev emulator`. Kept apart from `devShells.default` as
        # `.#fuzz` is: nobody building the daemon downloads the SDK. Rust
        # comes with the Android targets and `cargo-ndk`, then JDK 17 and
        # Gradle, and the SDK of nix/android-sdk.nix, whose licence only this
        # shell accepts. The shell adds its SDK to the garbage collector's
        # roots, one per SDK under ~/.local/state/kpa/android, so
        # `nix-collect-garbage` keeps the gigabytes it downloaded. Delete a
        # root there to let an old SDK go. The emulator needs Apple silicon
        # or x86_64 Linux with KVM.
        devShells.android = androidSdk.pkgs.mkShell {
          packages = [
            (rustBin.stable.${pkgs.rustc.version}.minimal.override {
              extensions = [
                "clippy"
                "rustfmt"
                "rust-src"
              ];
              targets = [
                "aarch64-linux-android"
                "x86_64-linux-android"
              ];
            })
            pkgs.cargo-ndk
            pkgs.jdk17
            (pkgs.gradle_9.override { java = pkgs.jdk17; })
            androidSdk.sdk
          ];

          JAVA_HOME = "${pkgs.jdk17}";
          ANDROID_HOME = androidSdk.root;
          ANDROID_SDK_ROOT = androidSdk.root;
          ANDROID_NDK_ROOT = "${androidSdk.root}/ndk-bundle";
          # cargo-ndk reads this one first, and CI runners set it to their own NDK.
          ANDROID_NDK_HOME = "${androidSdk.root}/ndk-bundle";
          # The ABI of the system images on this OS, for android/dev.
          KPA_ANDROID_ABI = androidSdk.abi;

          shellHook = ''
            state="''${XDG_STATE_HOME:-$HOME/.local/state}/kpa/android"
            mkdir -p "$state"
            if command -v nix-store >/dev/null; then
              nix-store --add-root "$state/sdk-$(basename ${androidSdk.sdk})" --indirect --realise ${androidSdk.sdk} >/dev/null 2>&1 || true
            fi
            unset state
          '';
        };

        # fuzz/: `nix develop .#fuzz -c cargo fuzz run
        # decode_request -- -max_total_time=180`, from the repo root. Kept
        # separate from `devShells.default` so the nightly toolchain and
        # `cargo-fuzz` never show up in, or affect, a normal `cargo
        # build`/`cargo test`/`cargo clippy`.
        devShells.fuzz = pkgs.mkShell {
          packages = [
            rustBin.nightly.latest.default
            pkgs.cargo-fuzz
          ];
        };
      }
    )
    // {
      # Not per-system: home-manager evaluates this against whichever
      # system the caller's own `pkgs` already is.
      homeManagerModules.default = import ./nix/hm-module.nix self;
    };
}
