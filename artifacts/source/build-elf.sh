#!/bin/sh
# Rebuild the bundled AArch64 ELF artifacts from the C sources next to this script.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
aarch64-linux-gnu-gcc -O2 -fPIE -pie -fno-builtin-strlen -fno-builtin-strcmp -Wall -Wextra \
  -o ../vaultcheck.elf vaultcheck.c
aarch64-linux-gnu-gcc -O2 -fPIE -pie -fno-builtin-strlen -fno-builtin-strcmp -Wall -Wextra \
  -o ../vaultcheck-v2.elf vaultcheck_v2.c
