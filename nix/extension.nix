{
  lib,
  runCommand,
  jq,
}:

# The browser extension's tree for each browser: the scripts and popup that
# both load, and a manifest made of extension/manifest.json plus that
# browser's own keys. The version is kpa's.
let
  version = (lib.importTOML ../Cargo.toml).package.version;

  # What ships: the tests beside it don't, so editing them rebuilds nothing.
  src = lib.fileset.toSource {
    root = ../extension;
    fileset = lib.fileset.unions [
      ../extension/manifest.json
      ../extension/manifest.chromium.json
      ../extension/manifest.firefox.json
      ../extension/background.js
      ../extension/popup.html
      ../extension/popup.js
    ];
  };

  tree =
    browser:
    runCommand "kpa-extension-${browser}-${version}" { nativeBuildInputs = [ jq ]; } ''
      mkdir $out
      cp ${src}/background.js ${src}/popup.html ${src}/popup.js $out/
      jq --slurp --arg version ${lib.escapeShellArg version} \
        '.[0] * .[1] * { $version }' \
        ${src}/manifest.json ${src}/manifest.${browser}.json > $out/manifest.json
    '';
in
{
  chromium = tree "chromium";
  firefox = tree "firefox";
}
