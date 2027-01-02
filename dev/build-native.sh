#!/bin/sh
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build the single-binary kajero: the AOT uberjar, then GraalVM native-image.
# Run with the toolchain .breto.edn names: breto run sh dev/build-native.sh
# (or bb build-native after eval "$(breto env)").
#
# On Linux the binary links only glibc dynamically, so it runs on any glibc
# distro without a JVM. The build needs a static zlib (libz.a, in
# zlib1g-dev on Debian and Ubuntu, zlib-ng-compat-static on Fedora), which
# GraalVM does not ship. On a host that cannot install it, put a libz.a in a
# directory and pass NATIVE_IMAGE_OPTS=--native-compiler-options=-L<that
# directory>; native-image does not hand LIBRARY_PATH on to the linker.
# macOS has no static C library, so there the binary links libSystem and
# the system zlib dynamically, both of which every macOS carries, and the
# linker gives it the ad-hoc code signature Apple silicon requires.
# sqlite-jdbc's own native-image feature embeds its SQLite library.
# commonmark is initialised at build time because kajero.web
# holds its parser and renderer in vars, which the image heap stores.
#
# A native executable takes -X, -XX: and -D arguments for itself wherever
# they stand, which would let a title or selector starting with them change
# the runtime (-Dorg.sqlite.lib.path names the SQLite library to load)
# instead of reaching kajero. The binary therefore parses no runtime
# options. That also leaves out GraalVM's exit handlers, so a SIGTERM would
# end it without running a shutdown hook; kajero.main installs its own
# handlers for serve and mcp, and the smoke test checks that the hooks ran.
# The heap is capped at build time, at 512 MB. The uncapped serial heap
# held 125-186 MB RSS on a copy of the live notebook against 85-95 MB with
# a cap of 128 MB, but 128 MB ran out on a search whose selector picks most
# of a notebook of 1500 entries.
#
# An OutOfMemoryError ends the binary with exit code 3. kajero catches
# every Throwable a request throws and answers it as an internal error, so
# a process whose heap ran out would otherwise stay up and answer -32603
# to every request after it; exiting lets the service manager restart it.
#
# JSSE reads jdk.tls.namedGroups while the image is built, so the option
# below fixes the key exchange groups of every TLS connection the binary
# opens, in this order. It is the list of kajero.tls/named-groups.
#
# NATIVE_IMAGE_OPTS adds options, such as -Ob for a quicker build while
# developing, or --gc=G1.
set -eu
cd "$(dirname "$0")/.."

case "$(uname -s)" in
  Linux) linking=--static-nolibc ;;
  *) linking= ;;
esac

echo "==> uberjar (tools.build)"
clojure -T:build uber

echo "==> native-image"
# shellcheck disable=SC2086 # linking and NATIVE_IMAGE_OPTS are split into options on purpose
native-image \
  -jar target/kajero.jar \
  -o target/kajero \
  $linking \
  --no-fallback \
  --enable-native-access=ALL-UNNAMED \
  -march=compatibility \
  -Djdk.tls.namedGroups=SecP384r1MLKEM1024,X25519MLKEM768,x25519,secp384r1,secp256r1,secp521r1 \
  --features=clj_easy.graal_build_time.InitClojureClasses \
  --initialize-at-build-time=com.fasterxml.jackson \
  --initialize-at-build-time=org.commonmark \
  -H:+UnlockExperimentalVMOptions -H:-ParseRuntimeOptions -H:-UnlockExperimentalVMOptions \
  -R:MaxHeapSize=512m \
  -R:+ExitOnOutOfMemoryError \
  -J-Xmx6g \
  ${NATIVE_IMAGE_OPTS:-}

echo "==> built:"
ls -lh target/kajero
