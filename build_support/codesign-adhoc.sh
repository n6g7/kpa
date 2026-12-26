#!/bin/sh
# Signs each binary or app bundle named on the command line ad hoc, with the
# hardened runtime flag (docs/design.md § Secrets, Hardening): no debugger
# attaches to the process and DYLD_* variables load no code into it. A bundle's
# signature also seals its Info.plist and resources. `codesign` is Apple's, or
# `darwin.sigtool`'s in the Nix build; both take these options.
set -eu
for binary in "$@"; do
  codesign -f -s - -o runtime "$binary"
done
