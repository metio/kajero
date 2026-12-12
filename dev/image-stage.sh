#!/bin/sh
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Puts a native binary of kajero and the SQLite library of its uberjar where
# the Containerfile reads them for one architecture:
#
#   sh dev/image-stage.sh ARCH BINARY JAR
#
# ARCH is the architecture as buildx names it in TARGETARCH, amd64 or arm64.
# BINARY is the Linux native binary for that architecture and JAR the
# uberjar it was built from, or one built from the same deps.edn, since
# every uberjar carries sqlite-jdbc's library for each architecture. The
# files land in target/image/ARCH/, which the Containerfile copies from, so
# one build context holds the files of every platform of a multi-arch image.
set -eu

arch=${1:?usage: dev/image-stage.sh ARCH BINARY JAR}
binary=${2:?usage: dev/image-stage.sh ARCH BINARY JAR}
jar=${3:?usage: dev/image-stage.sh ARCH BINARY JAR}

# sqlite-jdbc names its library directories as the JVM's os.arch does.
case "$arch" in
amd64) native=x86_64 ;;
arm64) native=aarch64 ;;
*)
	echo "image-stage: no image is built for architecture '$arch'" >&2
	exit 1
	;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
dir="$root/target/image/$arch"
mkdir -p "$dir"
install -m 0755 "$binary" "$dir/kajero"
unzip -p "$jar" "org/sqlite/native/Linux/$native/libsqlitejdbc.so" >"$dir/libsqlitejdbc.so"
[ -s "$dir/libsqlitejdbc.so" ] || {
	echo "image-stage: $jar holds no SQLite library for Linux on $native" >&2
	exit 1
}
echo "image-stage: $dir holds kajero and libsqlitejdbc.so for linux/$arch"
