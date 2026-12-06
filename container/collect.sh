#!/bin/sh
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# collect.sh OUT BASE-STATUS PROGRAM...
#
# Copies each PROGRAM under the root OUT, with every shared library it
# loads that the runtime base does not already carry, and, for each Debian
# package a copied file comes from, its dpkg record (OUT/var/lib/dpkg/
# status.d/<package>, the layout distroless uses) and its copyright file.
# BASE-STATUS is the status.d directory of the runtime base: a package
# recorded there is the base's to ship, so none of its files are copied
# and its record is left alone.
#
# Runs in the Debian stage of the Containerfile, which installs the
# programs from the same Debian release as the base, so a library copied
# here links against the base's glibc and libcrypto. The records keep the
# copied files visible to image scanners, which read status.d.
set -eu

out=$1
base_status=$2
shift 2

mkdir -p "$out/var/lib/dpkg/status.d"

package_of() {
	# dpkg -S prints "package[:arch]: path"; the record is named without
	# the architecture, as distroless names its own.
	dpkg -S "$1" | head -n 1 | cut -d: -f1
}

record() {
	pkg=$1
	[ -e "$out/var/lib/dpkg/status.d/$pkg" ] && return 0
	dpkg-query --status "$pkg" >"$out/var/lib/dpkg/status.d/$pkg"
	if [ -e "/usr/share/doc/$pkg/copyright" ]; then
		mkdir -p "$out/usr/share/doc/$pkg"
		cp "/usr/share/doc/$pkg/copyright" "$out/usr/share/doc/$pkg/copyright"
	fi
}

for program in "$@"; do
	real=$(readlink -f "$program")
	pkg=$(package_of "$real")
	mkdir -p "$out$(dirname "$real")"
	cp "$real" "$out$real"
	record "$pkg"
	# ldd lists "soname => /path (address)" for each library it resolves;
	# a library it cannot find fails the build here.
	if ldd "$real" | grep -q 'not found'; then
		echo "collect.sh: $real needs a library this stage lacks" >&2
		exit 1
	fi
	for lib in $(ldd "$real" | awk '$2 == "=>" && $3 ~ /^\// { print $3 }'); do
		lib_real=$(readlink -f "$lib")
		lib_pkg=$(package_of "$lib_real")
		[ -e "$base_status/$lib_pkg" ] && continue
		dir=$(dirname "$lib_real")
		mkdir -p "$out$dir"
		# under the soname the loader asks for
		cp "$lib_real" "$out$dir/$(basename "$lib")"
		record "$lib_pkg"
	done
done
