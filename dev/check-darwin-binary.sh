#!/bin/sh
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Checks a native binary built on macOS: sh dev/check-darwin-binary.sh BINARY
#
# Apple silicon runs no arm64 executable without a code signature. The
# linker signs the native-image output ad hoc, which runs on the machine
# that downloaded it but is no Developer ID signature and no notarisation.
# This checks that the binary is an arm64 Mach-O executable and carries a
# valid ad-hoc signature, and prints what file and codesign report.
set -eu

binary=${1:?usage: dev/check-darwin-binary.sh BINARY}

kind=$(file "$binary")
echo "$kind"
case "$kind" in
  *"Mach-O 64-bit executable arm64"*) ;;
  *) echo "check-darwin-binary: $binary is no arm64 Mach-O executable" >&2; exit 1 ;;
esac

codesign --verify --strict --verbose=2 "$binary"
details=$(codesign --display --verbose=2 "$binary" 2>&1)
echo "$details"
case "$details" in
  *"Signature=adhoc"*) ;;
  *) echo "check-darwin-binary: $binary carries no ad-hoc signature" >&2; exit 1 ;;
esac
