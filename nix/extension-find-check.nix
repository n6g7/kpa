{
  lib,
  runCommand,
  nodejs,
  chromium,
  firefox,
  dejavu_fonts,
  makeFontsConf,
  extension,
}:

# Runs the extension's find script on the test pages in headless Chromium and
# Firefox, inside the build sandbox: extension/test/find/run.js says how. The
# witness is shared with the end-to-end test.
#
# Both browsers always run, and each must start. What belongs to the test
# alone is set here and in run.js: the browsers' sandboxes are off (the build
# sandbox forbids the user namespaces they would make), and the fonts and
# the window size are pinned, so a page lays out the same everywhere.
let
  src = lib.fileset.toSource {
    root = ../extension/test;
    fileset = lib.fileset.unions [
      ../extension/test/find
      ../extension/test/witness.js
    ];
  };
in
runCommand "kpa-extension-find-test"
  {
    nativeBuildInputs = [ nodejs ];
    KPA_TEST_CHROMIUM = lib.getExe chromium;
    KPA_TEST_FIREFOX = lib.getExe firefox;
    KPA_TREE_CHROMIUM = extension.chromium;
    KPA_TREE_FIREFOX = extension.firefox;
    FONTCONFIG_FILE = makeFontsConf { fontDirectories = [ dejavu_fonts ]; };
    MOZ_DISABLE_CONTENT_SANDBOX = "1";
    MOZ_DISABLE_GMP_SANDBOX = "1";
    MOZ_DISABLE_RDD_SANDBOX = "1";
    MOZ_DISABLE_SOCKET_PROCESS_SANDBOX = "1";
  }
  ''
    export HOME=$TMPDIR
    node ${src}/find/run.js
    touch $out
  ''
