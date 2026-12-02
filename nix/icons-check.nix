{
  lib,
  runCommand,
  python3,
  resvg,
  diffutils,
}:

# Runs assets/icon/generate.py into a scratch directory and fails if any file
# it writes differs from the committed one, or if a committed file is one it
# no longer writes. The SVGs and PNGs are committed because the tray embeds
# the PNGs at compile time and the extension ships them; this keeps a hand
# edit, or a file left behind by a change to the script, from shipping.
let
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../assets/icon
      ../assets/tray
      ../extension/icons
    ];
  };
in
runCommand "kpa-icons-check"
  {
    nativeBuildInputs = [
      python3
      resvg
      diffutils
    ];
  }
  ''
    python3 -I ${src}/assets/icon/generate.py "$TMPDIR/out"
    diff -r -x generate.py -x README.md ${src}/assets/icon "$TMPDIR/out/assets/icon"
    diff -r ${src}/assets/tray "$TMPDIR/out/assets/tray"
    diff -r ${src}/extension/icons "$TMPDIR/out/extension/icons"
    touch $out
  ''
