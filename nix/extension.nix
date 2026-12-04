{
  lib,
  runCommand,
  jq,
}:

# The browser extension's tree for each browser: the scripts and popup that
# both load, and a manifest made of extension/manifest.json plus that
# browser's own keys. The version is kpa's.
#
# The browsers' own keys fix the extension's id in each, which JSON can't say
# in a comment:
# - Chromium derives an extension's id from its public key, so the `key` in
#   manifest.chromium.json gives every install the same id however it is
#   loaded. It is the public half of a key pair made for this and the private
#   half was thrown away: loading an unpacked extension needs none.
# - Firefox takes the id from `browser_specific_settings.gecko.id` in
#   manifest.firefox.json, a GUID chosen once, and addons.mozilla.org signs
#   the Firefox package under it.
# The native messaging host's manifest, which lets the extension start
# `kpa-browser-host`, names the same ids (`allowed_origins` for Chromium,
# `allowed_extensions` for Firefox), so changing either breaks the link between
# the browser and kpa.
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
      ../extension/finder.js
      ../extension/find.js
      ../extension/fill.js
      ../extension/popup.html
      ../extension/popup.js
      ../extension/options.html
      ../extension/options.js
      ../extension/watch.js
      ../extension/icons
    ];
  };

  tree =
    browser:
    runCommand "kpa-extension-${browser}-${version}" { nativeBuildInputs = [ jq ]; } ''
      mkdir $out
      cp ${src}/background.js ${src}/finder.js ${src}/find.js ${src}/fill.js ${src}/watch.js $out/
      cp ${src}/popup.html ${src}/popup.js ${src}/options.html ${src}/options.js $out/
      cp -r ${src}/icons $out/
      jq --slurp --arg version ${lib.escapeShellArg version} \
        '.[0] * .[1] * { $version }' \
        ${src}/manifest.json ${src}/manifest.${browser}.json > $out/manifest.json
    '';
in
{
  chromium = tree "chromium";
  firefox = tree "firefox";
}
