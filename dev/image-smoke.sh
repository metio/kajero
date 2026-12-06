#!/bin/sh
# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Smoke-tests a built container image of kajero: sh dev/image-smoke.sh IMAGE
#
# CONTAINER_ENGINE names the engine, docker by default (podman works too).
# Every container runs the way the README tells operators to run it: a
# read-only root file system with a tmpfs on /tmp that executes nothing,
# every capability dropped and no new privileges. It checks that
#
# - the image runs as 65532:65532 and carries no shell;
# - serve starts on a fresh named volume, which takes the owner and mode
#   of /var/lib/kajero, and answers /healthz and /readyz on the operator
#   listener published from the container;
# - ssh-keygen runs in the image, as the uid /etc/passwd names, and makes
#   a key on the volume;
# - the command line writes an entry signed with that key, through the
#   ssh-keygen and mkfifo the image carries, and reads it back verified,
#   while serve runs on the same notebook;
# - serve refuses to listen beyond loopback without an OIDC login;
# - docker stop ends serve with 143 after its shutdown hooks.
#
# It exits 0 when every check held and 1 naming the first that failed, and
# removes its containers, its volume and its temporary directory either way.
set -eu

image=${1:?usage: dev/image-smoke.sh IMAGE}
engine=${CONTAINER_ENGINE:-docker}
run_id="kajero-smoke-$$"
volume="$run_id"
server="$run_id-serve"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/kajero-image-smoke.XXXXXX")

cleanup() {
	"$engine" rm --force "$server" >/dev/null 2>&1 || true
	"$engine" volume rm --force "$volume" >/dev/null 2>&1 || true
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ok() { echo "image-smoke: ok: $*"; }
fail() {
	echo "image-smoke: FAILED: $*" >&2
	exit 1
}

hardened() {
	# podman's default user namespace leaves the container's uids to the
	# image; keep-id from containers.conf would map the caller instead
	if [ "$engine" = podman ]; then
		set -- --userns=host "$@"
	fi
	"$engine" run --rm --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev --cap-drop ALL \
		--security-opt no-new-privileges "$@"
}

user=$("$engine" image inspect --format '{{.Config.User}}' "$image")
[ "$user" = "65532:65532" ] || fail "the image runs as '$user', not 65532:65532"
ok "the image runs as 65532:65532"

if hardened --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
	fail "the image carries /bin/sh"
fi
ok "the image carries no shell"

"$engine" volume create "$volume" >/dev/null

set -- --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev --cap-drop ALL --security-opt no-new-privileges
if [ "$engine" = podman ]; then
	set -- --userns=host "$@"
fi
"$engine" run --detach --name "$server" "$@" \
	--volume "$volume:/var/lib/kajero" \
	--publish 127.0.0.1::7271 \
	"$image" >/dev/null

port=$("$engine" port "$server" 7271/tcp | head -n 1 | sed 's/.*://')
[ -n "$port" ] || fail "the operator port 7271 is not published"

ready=""
i=0
while [ $i -lt 120 ]; do
	if [ "$("$engine" inspect --format '{{.State.Running}}' "$server")" != true ]; then
		"$engine" logs "$server" >&2 || true
		fail "serve ended before it answered"
	fi
	ready=$(curl --silent --max-time 2 --fail "http://127.0.0.1:$port/readyz" || true)
	[ -n "$ready" ] && break
	i=$((i + 1))
	sleep 0.5
done
case "$ready" in
*"notebook ok"*) ok "serve on a fresh volume answers /readyz: $(echo "$ready" | tr '\n' ' ')" ;;
*)
	"$engine" logs "$server" >&2 || true
	fail "serve did not answer /readyz within 60 s"
	;;
esac
[ "$(curl --silent --max-time 2 "http://127.0.0.1:$port/healthz")" = ok ] || fail "/healthz did not answer ok"
ok "serve answers /healthz"

hardened --volume "$volume:/var/lib/kajero" --entrypoint /usr/bin/ssh-keygen "$image" \
	-q -t ed25519 -N '' -C '' -f /var/lib/kajero/smoke-key >/dev/null ||
	fail "ssh-keygen could not make a key in the image"
public=$(hardened --volume "$volume:/var/lib/kajero" --entrypoint /usr/bin/ssh-keygen "$image" \
	-y -f /var/lib/kajero/smoke-key) || fail "ssh-keygen could not read the key back"
ok "ssh-keygen runs in the image as its user and made a key on the volume"

echo "smoke namespaces=\"kajero\" $public" >"$tmp/allowed_signers"
chmod 0644 "$tmp/allowed_signers"

cli() {
	hardened --volume "$volume:/var/lib/kajero" \
		--volume "$tmp/allowed_signers:/etc/kajero/allowed_signers:ro,z" \
		--env KAJERO_ACTOR=smoke --env KAJERO_KEY=/var/lib/kajero/smoke-key \
		--env KAJERO_ACTORS=/etc/kajero/allowed_signers --env KAJERO_SIGNING=required \
		"$image" "$@"
}

written=$(cli write "Written in the image" --label kind=fact --label system=image-smoke) ||
	fail "the command line could not write a signed entry"
id=$(echo "$written" | sed -n 's/.*:entry "\([^"]*\)".*/\1/p')
[ -n "$id" ] || fail "the write named no entry: $written"
got=$(cli get "$id") || fail "the command line could not read the entry back"
case "$got" in
*":signature :verified"* | *":signature \"verified\""*) ok "the command line wrote entry $id signed in the image and reads it as verified" ;;
*) fail "the entry does not read as verified: $got" ;;
esac

refused=$(hardened --env KAJERO_BIND=0.0.0.0 --volume "$volume:/var/lib/kajero" "$image" 2>&1) &&
	fail "serve started on 0.0.0.0 without an OIDC login"
case "$refused" in
*"needs an OIDC login"*) ok "serve refuses to listen on 0.0.0.0 without an OIDC login" ;;
*) fail "serve refused 0.0.0.0 for another reason: $refused" ;;
esac

"$engine" stop --time 20 "$server" >/dev/null
status=$("$engine" inspect --format '{{.State.ExitCode}}' "$server")
[ "$status" = 143 ] || fail "serve ended with $status on SIGTERM, not 143"
ok "serve stopped on SIGTERM with 143"

echo "image-smoke: every check held"
