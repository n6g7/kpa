# The Android SDK of `devShells.android` (flake.nix): platform 37 (Android 17,
# the only Android kpa runs on), its build tools, the platform tools, the NDK,
# the emulator and the Google Play system image (Chrome is on it). The image is arm64 on macOS,
# where the emulator runs on Apple silicon, and x86_64 on Linux.
#
# `nixpkgs` is the flake input, not an imported package set: the SDK's licence
# is accepted in the set imported here, so only this shell accepts it.
{ nixpkgs, system }:
let
  pkgs = import nixpkgs {
    inherit system;
    config = {
      allowUnfree = true;
      android_sdk.accept_license = true;
    };
  };
  abi = if pkgs.stdenv.hostPlatform.isDarwin then "arm64-v8a" else "x86_64";
  composition = pkgs.androidenv.composeAndroidPackages {
    platformVersions = [
      # Android 17's platform and images are versioned 37.0 in the SDK's repository.
      "37.0"
    ];
    # The Android Gradle plugin (android/build.gradle.kts) wants at least this.
    buildToolsVersions = [ "36.0.0" ];
    includeEmulator = true;
    includeNDK = true;
    includeSystemImages = true;
    systemImageTypes = [ "google_apis_playstore" ];
    abiVersions = [ abi ];
  };
in
{
  inherit pkgs abi;
  sdk = composition.androidsdk;
  root = "${composition.androidsdk}/libexec/android-sdk";
}
