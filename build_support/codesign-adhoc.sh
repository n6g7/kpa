#!/bin/sh
# Signs each binary named on the command line ad hoc, with the hardened
# runtime flag (docs/design.md § Secrets, Hardening): no debugger attaches to the process and
# DYLD_* variables load no code into it. `codesign` is Apple's, or
# `darwin.sigtool`'s in the Nix build; both take these options.
set -eu
for binary in "$@"; do
  codesign -f -s - -o runtime "$binary"
done
