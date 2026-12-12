# SPDX-FileCopyrightText: The kajero Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The runtime image of kajero. kajero itself is built outside this file: the
# workflows compile the GraalVM native binary with the toolchain .breto.edn
# names (sh dev/build-native.sh, as developers do) and this file only
# packages the binary and the SQLite library of its uberjar, so the image
# holds no build tooling and the binary is the one the smoke tests ran.
#
# The image is built for linux/amd64 and linux/arm64. native-image cannot
# cross-compile, so each binary comes from a runner of its architecture, and
# dev/image-stage.sh puts it with its SQLite library under
# target/image/<TARGETARCH>/, from where the platform being built takes its
# own. The Debian stage below runs apt-get and ldd, so building a platform
# other than the host's needs QEMU registered with binfmt_misc; the final
# stage only copies.
#
# The binary links glibc dynamically and everything else statically
# (--static-nolibc), so its base is distroless/base: glibc, libcrypto, CA
# certificates and a nonroot user, and no shell or package manager.
# distroless/static lacks the glibc loader the binary needs.
#
# kajero signs and verifies records with ssh-keygen, which briko.process
# runs with its output in named pipes made by the mkfifo program, since a
# native image has no foreign function API to make them in process. The
# image therefore carries exactly those two programs, copied with the
# libraries they load that the base lacks (libselinux and libpcre2) from the
# Debian release the base is built from, together with the dpkg records of
# their packages, so image scanners see them. The records name whole
# packages (openssh-client, coreutils) of which only one program is copied;
# a scanner reporting on the rest errs on the side of caution.
#
# Both bases are pinned by digest; Renovate moves the tags and digests
# together.

FROM gcr.io/distroless/base-debian13:nonroot@sha256:b829eafe301110cc1d4e506c54a34d3bec972934911e26c10cbd2900f85ab252 AS base

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS tools
SHELL ["/bin/sh", "-eu", "-c"]
# The package version is whatever trixie's security archive holds when the
# image is built; pinning it would stop security updates at the next
# rebuild instead of taking them.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install --yes --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY --from=base /var/lib/dpkg/status.d /base-status
COPY container/collect.sh /collect.sh
RUN sh /collect.sh /out /base-status /usr/bin/ssh-keygen /usr/bin/mkfifo \
 && mkdir -p /data \
 && mkdir -m 0700 /data/kajero

FROM base
# Set by buildx and podman to the architecture of the platform being built.
ARG TARGETARCH
COPY --from=tools /out/ /
# Owned by root and writable by nobody else, so the service cannot replace
# the programs it runs.
COPY --chown=0:0 --chmod=0755 target/image/${TARGETARCH}/kajero /usr/local/bin/kajero
# The SQLite library sqlite-jdbc loads. The binary carries it too and
# writes it to /tmp to load it from there, which fails where /tmp is
# mounted noexec, as docker's --tmpfs is by default; sqlite-jdbc then loads
# this copy from the library path. The workflows take it from an uberjar
# built from the same deps.edn as the binary, so both are the same
# sqlite-jdbc release.
COPY --chown=0:0 --chmod=0644 target/image/${TARGETARCH}/libsqlitejdbc.so /usr/lib/libsqlitejdbc.so
# The notebook's directory, owned by the service user and closed to
# everybody else. A named volume mounted here starts with this owner and
# mode; any other volume must give the service user the same.
COPY --from=tools --chown=65532:65532 /data/ /var/lib/

# The notebook lives on the volume above. The pages and /mcp listen on
# loopback inside the container unless an OIDC login and TLS or a trusted
# proxy are configured (see the README's "Logins and network access"); the
# operator listener answers /healthz, /readyz and /metrics on every address
# of the container, so probes and scrapers reach it either way.
ENV KAJERO_DB=/var/lib/kajero/notes.db \
    KAJERO_PORT=7270 \
    KAJERO_OPS_BIND=0.0.0.0 \
    KAJERO_OPS_PORT=7271 \
    KAJERO_LOG_FORMAT=json

# The uid behind distroless's nonroot, stated rather than inherited from the
# base tag. ssh-keygen refuses to run as a uid /etc/passwd does not name, so
# an orchestrator must run the container as this uid, not an arbitrary one.
USER 65532:65532

EXPOSE 7270 7271
ENTRYPOINT ["/usr/local/bin/kajero"]
CMD ["serve"]
