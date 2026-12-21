# syntax=docker/dockerfile:1.7
# StorageForge: multi-stage build, non-root minimal runtime on Wolfi.
#   docker build -t storageforge:0.6.15.8 .
#   docker build --build-arg EXTRAS=postgres -t storageforge-pg:0.6.15.8 .   # PostgreSQL: psycopg and the PostgreSQL client
#   docker build --build-arg EXTRAS=mcp -t storageforge:0.6.15.8 .           # with the MCP server (docs/mcp.md); postgres-mcp for both
# The base images are pinned by digest and every Python package by hash (docker/requirements*.lock). Wolfi packages
# are not: a rebuild picks up the latest security updates. README "Updating dependencies" has the commands that refresh the pins.
# Wolfi, not Debian: it ships fixes as upstream releases them and publishes a security feed Trivy and Grype both read, so
# the scanners report what is actually unfixed. Debian slim carried 130-odd findings with no fix available.
ARG BASE_IMAGE=cgr.dev/chainguard/wolfi-base@sha256:08fde33c72c0d405d41a7176291e445d12572ce9adc8fe494aa0be6e92f826a5
# rust 1.100.0 on Alpine 3.24, the image enclave/image/build.sh builds in: the two must make the same bytes
ARG ENCLAVE_BUILD_IMAGE=rust@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33

# ── build: resolve wheels into an isolated virtualenv ──────────────────────────
FROM ${BASE_IMAGE} AS build
ARG EXTRAS=""
RUN apk add --no-cache python-3.14
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY docker/requirements.lock docker/requirements-postgres.lock docker/requirements-mcp.lock docker/requirements-postgres-mcp.lock ./docker/
COPY storageforge_index ./storageforge_index
COPY storageforge_common ./storageforge_common
COPY storageforge_files ./storageforge_files
RUN lock="docker/requirements${EXTRAS:+-$EXTRAS}.lock" \
 && { [ -f "$lock" ] || { echo "no $lock: EXTRAS is empty, postgres, mcp or postgres-mcp" >&2; exit 1; }; } \
 && python3.14 -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps -r "$lock" \
 && /opt/venv/bin/pip install --no-deps --no-build-isolation --no-index . \
 && /opt/venv/bin/pip uninstall -q -y setuptools \
 && /opt/venv/bin/python -m compileall -q /opt/venv \
 && find /opt/venv -name '*.dist-info' -path '*pip*' -prune -exec rm -rf {} + \
 && rm -rf /opt/venv/bin/pip* /opt/venv/lib/python*/site-packages/pip

# the link of the StorageForge network (the sfnet stage below), written out of the package so that there is one copy of it
RUN install -d /out \
 && /opt/venv/bin/python -c "import sys; from storageforge_index import sfcontroller; sys.stdout.write(sfcontroller.LINK)" > /out/storageforge-sfnet-link

# ── test: run the suite against the built package (docker build --target test .) ─
FROM build AS test
COPY tests ./tests
COPY examples ./examples
COPY docker ./docker
# The suite runs the scripts StorageForge puts on target hosts, so it needs what a target host has: bash, GNU tools and
# util-linux, not busybox (whose flock has no -w, for one).
# Never as root (tests/rootguard.py, #32): as root the generated scripts ignore their test paths. This stage is a throwaway
# container, so it opts in and the suite drops to Wolfi's nonroot user, who is given the checkout. The one test that needs
# root, a real chroot, then runs alone as root: SF_TESTS_ROOT_ONLY names it (rootguard.ROOT_TESTS), any other test ends the
# run, it writes only to its temporary folder, and the host check at the end fails the step if it wrote anywhere else.
RUN apk add --no-cache openssh-client openssh-keygen util-linux flock rsync git tzdata \
                       bash coreutils findutils grep sed gawk diffutils gnutar gzip procps posix-libc-utils \
 && chown -R nonroot:nonroot /src \
 && SF_TESTS_ALLOW_ROOT=1 SF_TESTS_USER=nonroot /opt/venv/bin/python -m unittest discover -s tests \
 && SF_TESTS_ROOT_ONLY=test_platform.ScriptHeaderTests.test_job_keys_read_the_job_folder_and_nothing_else \
    /opt/venv/bin/python -m unittest discover -s tests -p test_platform.py -k test_job_keys_read_the_job_folder_and_nothing_else

# ── openssh: the ssh client, built with no Kerberos, PKCS#11 or security key support, so those libraries are not in the image.
# (Built from source since Debian 13 shipped 10.0, with CVE-2026-60002 (critical) and CVE-2026-106583 unpatched.)
# Scanners cannot see a binary built here: when bumping, read the OpenSSH release notes. README "Updating dependencies".
FROM ${BASE_IMAGE} AS openssh
ARG OPENSSH_VERSION=10.6p1
ADD --checksum=sha256:a9dc9565dffe8640f64d863cd29a32bc4a3dbdec0566a7fc44c5d6ee767d5f39 \
    https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz /src/openssh.tar.gz
RUN sed -i 's/=.*//' /etc/apk/world \
 && apk upgrade --no-cache \
 && apk add --no-cache build-base openssl-dev zlib-dev \
 && tar -xzf /src/openssh.tar.gz -C /src --strip-components=1 \
 && cd /src \
 && ./configure --prefix=/usr --sysconfdir=/etc/ssh --without-pam --without-selinux --without-kerberos5 --without-libedit \
                --disable-pkcs11 --disable-security-key \
 && make -j"$(nproc)" ssh ssh-add ssh-agent ssh-keygen sshd sshd-session sshd-auth \
 && strip ssh ssh-add ssh-agent ssh-keygen sshd sshd-session sshd-auth \
 && install -d /out /out-server \
 && install -m 0755 ssh ssh-add ssh-agent ssh-keygen contrib/ssh-copy-id /out/ \
 && install -m 0755 sshd sshd-session sshd-auth ssh-keygen /out-server/

# ── nmap: Wolfi's free repository stops at 7.94, which has CVE-2026-58058. Built here with only what netscan.py runs
# (connect scans, --top-ports): no ncat, nping, OpenSSL or zenmap, and no NSE scripts (7.991 needs Lua to compile, but
# without nse_main.lua and scripts/ copied in, NSE cannot run). Scanners cannot see a binary built here:
# when bumping, read the nmap changelog and verify the tarball's signature. README "Updating dependencies".
FROM ${BASE_IMAGE} AS nmap
ARG NMAP_VERSION=7.991
ADD --checksum=sha256:a5d507f29437bef3bedd4771ff9aaa8fc1c2a109ddba1f5b1cf12027456929be \
    https://nmap.org/dist/nmap-${NMAP_VERSION}.tar.bz2 /src/nmap.tar.bz2
RUN apk add --no-cache build-base linux-headers \
 && tar -xjf /src/nmap.tar.bz2 -C /src --strip-components=1 \
 && cd /src \
 && ./configure --prefix=/usr --without-zenmap --without-ndiff --without-nping --without-ncat --without-nmap-update \
                --with-liblua=included --without-libssh2 --without-openssl --without-libz \
                --with-libpcap=included --with-libpcre=included --with-libdnet=included --with-liblinear=included \
 && make -j"$(nproc)" nmap \
 && strip nmap \
 && install -D -m 0755 nmap /out/usr/bin/nmap \
 && install -d /out/usr/share/nmap \
 && install -m 0644 nmap-services nmap-protocols nmap-rpc nmap-mac-prefixes /out/usr/share/nmap/

# ── nginx: built from source, with the modules docker/nginx.conf uses and no others (auth_request: the sign-in, nginx-http.conf;
# limit_req: the invite routes, nginx-signin.conf). Wolfi's nginx-mainline was at 1.31.8
# on the day 1.31.9 fixed CVE-2026-123007 and CVE-2026-123633 (memory corruption in HTTP/2, reachable before any login),
# and its package carries forty modules this proxy never loads (mail, stream, perl, xslt, image filter, HTTP/3 …).
# Position-independent with full RELRO, so the address space is randomized: what those two bugs need is to know it.
# Scanners cannot see a binary built here: when bumping, read nginx.org/en/security_advisories.html and verify the
# tarball's signature. README "Updating dependencies".
FROM ${BASE_IMAGE} AS nginx
ARG NGINX_VERSION=1.31.9
ADD --checksum=sha256:a11c5eeee2e257f4478f0e649f84b0040787d277d2d3e5233952aa6b6dcb80ad \
    https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz /src/nginx.tar.gz
RUN sed -i 's/=.*//' /etc/apk/world \
 && apk upgrade --no-cache \
 && apk add --no-cache build-base openssl-dev pcre2-dev \
 && tar -xzf /src/nginx.tar.gz -C /src --strip-components=1 \
 && cd /src \
 && ./configure --prefix=/var/lib/nginx --sbin-path=/usr/bin/nginx --conf-path=/etc/nginx/nginx.conf \
                --pid-path=/tmp/nginx.pid --lock-path=/tmp/nginx.lock --error-log-path=stderr --http-log-path=/dev/null \
                --http-client-body-temp-path=/tmp/client_temp --http-proxy-temp-path=/tmp/proxy_temp \
                --user=nginx --group=nginx --with-http_ssl_module --with-http_v2_module --with-http_auth_request_module \
                --without-http_gzip_module --without-http_ssi_module --without-http_userid_module --without-http_access_module \
                --without-http_auth_basic_module --without-http_mirror_module --without-http_autoindex_module \
                --without-http_geo_module --without-http_map_module --without-http_split_clients_module \
                --without-http_referer_module --without-http_fastcgi_module --without-http_uwsgi_module \
                --without-http_scgi_module --without-http_grpc_module --without-http_memcached_module \
                --without-http_limit_conn_module --without-http_empty_gif_module \
                --without-http_browser_module --without-http_charset_module --without-http_upstream_hash_module \
                --without-http_upstream_ip_hash_module --without-http_upstream_least_conn_module \
                --without-http_upstream_random_module --without-http_upstream_keepalive_module \
                --without-http_upstream_zone_module --without-http-cache \
                --with-cc-opt='-O2 -fPIE -fstack-protector-strong -fstack-clash-protection -fcf-protection -D_FORTIFY_SOURCE=3' \
                --with-ld-opt='-pie -Wl,-z,relro,-z,now,-z,noexecstack' \
 && make -j"$(nproc)" \
 && strip objs/nginx \
 && install -D -m 0755 objs/nginx /out/usr/bin/nginx
# the proxy's entrypoint (docker/proxy-entrypoint.c): nginx, reloaded when the tls-signer replaces the certificate. A program, as the
# proxy image has no shell; with the same hardening as nginx
COPY docker/proxy-entrypoint.c /src/proxy-entrypoint.c
RUN cc -O2 -Wall -Wextra -Werror -fPIE -fstack-protector-strong -fstack-clash-protection -fcf-protection -D_FORTIFY_SOURCE=3 \
       -pie -Wl,-z,relro,-z,now,-z,noexecstack -o /src/storageforge-proxy /src/proxy-entrypoint.c \
 && strip /src/storageforge-proxy \
 && install -D -m 0755 /src/storageforge-proxy /out-proxy/usr/bin/storageforge-proxy

# ── enclave: the key enclave's micro VM image, a kernel and an initramfs holding one static program (docs/security.md, "Key
# enclave"). The steps are enclave/image/inside.sh, the ones enclave/image/build.sh runs: the versions and the time below are
# that script's, and SHA256SUMS from either is the same, which is how a build of one's own is compared with a release's.
FROM --platform=$BUILDPLATFORM ${ENCLAVE_BUILD_IMAGE} AS enclave
ARG TARGETARCH=amd64
ARG ENCLAVE_EPOCH=1794960000
ARG ENCLAVE_KERNEL=6.18.68
ARG ENCLAVE_KERNEL_SHA256=9d7f704852de64d324b3583de3c639762895dfb4a00ef788a7109ac6591e340b
ENV SRC=/ws/enclave WORKSPACE=/ws OUT=/out EPOCH=${ENCLAVE_EPOCH} KERNEL=${ENCLAVE_KERNEL} KERNEL_SHA256=${ENCLAVE_KERNEL_SHA256}
# the kernel first, from its config files and patches alone: a change to the program does not build it again
COPY enclave/image/inside.sh enclave/image/kernel.config enclave/image/kernel.config.arm64 /ws/enclave/image/
COPY enclave/image/kernel-patches /ws/enclave/image/kernel-patches
RUN mkdir -p /out/image \
 && IMAGE_ARCH="$( [ "$TARGETARCH" = arm64 ] && echo arm64 || echo x86_64 )" JOBS="$(nproc)" sh /ws/enclave/image/inside.sh kernel
# the program is one member of the Cargo workspace (Cargo.toml): cargo wants every member there, and builds only this one
COPY Cargo.toml Cargo.lock /ws/
COPY wire /ws/wire
COPY agent /ws/agent
COPY enclave /ws/enclave
RUN IMAGE_ARCH="$( [ "$TARGETARCH" = arm64 ] && echo arm64 || echo x86_64 )" sh -c ' \
      export IMAGE_ARCH; \
      sh /ws/enclave/image/inside.sh program \
   && sh /ws/enclave/image/inside.sh initramfs \
   && sh /ws/enclave/image/inside.sh sums \
   && if [ "$IMAGE_ARCH" = arm64 ]; then \
        cp /out/Image /out/initramfs.cpio.gz /out/SHA256SUMS /out/image/; \
      else \
        cp /out/vmlinux /out/bzImage /out/initramfs.cpio.gz /out/SHA256SUMS /out/image/; \
      fi'

# ── agent-build: storageforge-agent and storageforge-agentctl, static, for x86_64 and arm64 (docs/agent.md). The steps are
# agent/inside.sh, the ones agent/build.sh runs, in the enclave's build container: SHA256SUMS from either is the same.
# AGENT_RELEASE_SIGNERS names the signers file compiled into both: the keys whose signature makes a plugin an official one.
FROM --platform=$BUILDPLATFORM ${ENCLAVE_BUILD_IMAGE} AS agent-build
ARG AGENT_EPOCH=1794960000
ARG AGENT_RELEASE_SIGNERS=agent/release_signers
ENV WORKSPACE=/ws OUT=/out EPOCH=${AGENT_EPOCH} STORAGEFORGE_RELEASE_SIGNERS=/release_signers
COPY Cargo.toml Cargo.lock /ws/
COPY wire /ws/wire
COPY enclave /ws/enclave
COPY agent /ws/agent
COPY ${AGENT_RELEASE_SIGNERS} /release_signers
RUN mkdir /out && sh /ws/agent/inside.sh x86_64 && sh /ws/agent/inside.sh aarch64 && sh /ws/agent/inside.sh sums

# ── agent-root: the agent image's files, laid out here because the image itself has nothing that could lay them out.
# Wolfi's base layout and nothing else of Wolfi: no libc, no shell, no package manager. The package database stays as the
# record scanners read. sfagent is 10003:10003, an id of its own beside the server's 10001 and the tunnel's 10002.
FROM ${BASE_IMAGE} AS agent-root
RUN apk add --no-cache --initdb --root /rootfs --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories wolfi-baselayout \
 && echo 'sfagent:x:10003:' >> /rootfs/etc/group \
 && echo 'sfagent:x:10003:10003::/nonexistent:/sbin/nologin' >> /rootfs/etc/passwd \
 && install -d -m 0755 /rootfs/etc/storageforge-agent /rootfs/var/lib/storageforge-agent /rootfs/var/lib/storageforge-agent/manifest /rootfs/host /rootfs/usr/bin \
 && install -d -m 0700 -o 10003 -g 10003 /rootfs/var/lib/storageforge-agent/state \
 && install -d -m 1777 /rootfs/tmp \
 && rm -rf /rootfs/var/cache/apk /rootfs/etc/apk/cache \
 && ! ls /rootfs/bin/sh /rootfs/bin/busybox /rootfs/usr/bin/apk /rootfs/sbin/apk 2>/dev/null

# ── agent: the one image the optional agent runs from on every host (docker build --target agent .). One static program, run
# as sfagent: no shell, no interpreter, no OpenSSL, no libc, no package manager, no plugin built in. The runtime gives it a
# read-only root filesystem, no capabilities and no network (storageforge-agentctl makes the container).
FROM scratch AS agent
ARG TARGETARCH=amd64
LABEL org.opencontainers.image.title="StorageForge agent" \
      org.opencontainers.image.description="The optional StorageForge agent: one static program that runs signed plugins and reads its host"
COPY --from=agent-root /rootfs/ /
COPY --from=agent-build /out/${TARGETARCH}/storageforge-agent /usr/bin/storageforge-agent
USER 10003:10003
ENTRYPOINT ["/usr/bin/storageforge-agent"]
CMD ["run"]

# ── firecracker: what runs that VM in the container. A static program, pinned by the checksum its release publishes; the
# project does not sign releases. When bumping, read its release notes and security advisories. README "Updating dependencies".
FROM ${BASE_IMAGE} AS firecracker-amd64
ARG FIRECRACKER_VERSION=v1.18.0
ADD --checksum=sha256:1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd \
    https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_VERSION}/firecracker-${FIRECRACKER_VERSION}-x86_64.tgz /src/firecracker.tgz
RUN tar -xzf /src/firecracker.tgz -C /src --strip-components=1 \
 && install -D -m 0755 /src/firecracker-${FIRECRACKER_VERSION}-x86_64 /out/usr/bin/firecracker

FROM ${BASE_IMAGE} AS firecracker-arm64
ARG FIRECRACKER_VERSION=v1.18.0
ARG FIRECRACKER_AARCH64_SHA256=""
ADD https://github.com/firecracker-microvm/firecracker/releases/download/${FIRECRACKER_VERSION}/firecracker-${FIRECRACKER_VERSION}-aarch64.tgz /src/firecracker.tgz
RUN : "${FIRECRACKER_AARCH64_SHA256:?set FIRECRACKER_AARCH64_SHA256 to the pinned sha256 from Firecracker's release page}" \
 && printf '%s  /src/firecracker.tgz\n' "$FIRECRACKER_AARCH64_SHA256" | sha256sum -c - \
 && tar -xzf /src/firecracker.tgz -C /src --strip-components=1 \
 && install -D -m 0755 /src/firecracker-${FIRECRACKER_VERSION}-aarch64 /out/usr/bin/firecracker

FROM firecracker-${TARGETARCH} AS firecracker

# ── tailscale: the stack's own place on a tailnet (docker-compose.yml, service tailscale). Static programs, pinned by the
# checksum pkgs.tailscale.com publishes beside each tarball. When bumping, read tailscale.com/changelog and its security
# bulletins (tailscale.com/security-bulletins), and take the new .sha256 from the same place. README "Updating dependencies".
FROM ${BASE_IMAGE} AS tailscale-bin
ARG TAILSCALE_VERSION=1.104.7
ADD --checksum=sha256:e56693ff74a64f2591b7e819c280635a100aae1ddfb0ef058fcd052b7cd8d16c \
    https://pkgs.tailscale.com/stable/tailscale_${TAILSCALE_VERSION}_amd64.tgz /src/tailscale.tgz
RUN tar -xzf /src/tailscale.tgz -C /src --strip-components=1 \
 && install -D -m 0755 /src/tailscaled /out/usr/bin/tailscaled \
 && install -D -m 0755 /src/tailscale /out/usr/bin/tailscale

FROM ${BASE_IMAGE} AS tailscale
# nft for the one table the entrypoint keeps on tailscale0 (iptables from Wolfi defaults to the legacy backend, which a host on
# nftables does not have); busybox stays for the entrypoint's shell.
RUN apk add --no-cache nftables \
 && rm -rf /var/cache/apk /etc/apk/cache
COPY --from=tailscale-bin /out/ /
COPY docker/tailscale/entrypoint.sh /usr/local/bin/storageforge-tailscale
RUN ["/usr/bin/tailscale", "version"]
ENTRYPOINT ["/usr/local/bin/storageforge-tailscale"]

# ── proxy-check: both proxy configurations through nginx -t, with the nginx just built, before the proxy stage takes them. The
# proxy stage has no shell, and its certificate and the line with the proxy's secret (proxy_auth.conf) are in /run/secrets only at
# runtime, as are the lines with the sign-in names (signin_names.conf, signin_tail.conf, signin_else.conf), so the check runs here against a throwaway
# certificate, secret and names made for it and thrown away with this stage. The proxy stage copies the configurations from /ok, which only a check
# that passed fills: a group name the OpenSSL here does not know, or any other mistake, fails the build.
FROM nginx AS proxy-check
RUN apk add --no-cache openssl \
 && echo 'nginx:x:101:' >> /etc/group \
 && echo 'nginx:x:101:101::/nonexistent:/sbin/nologin' >> /etc/passwd
COPY docker/nginx.conf docker/nginx-pq-only.conf docker/nginx-http.conf docker/nginx-shared.conf docker/nginx-signin.conf docker/nginx-app-hop.conf docker/nginx-authelia-hop.conf /check/
RUN cd /check \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=proxy-check \
        -keyout /check/key.pem -out /check/cert.pem 2>/dev/null \
 && long=$(head -c 61 /dev/zero | tr '\0' a) \
 && printf 'server_name sf.check.test other.check.test %s.%s.%s.%s.check;\n' "$long" "$long" "$long" "$long" > /check/signin_names.conf \
 && printf 'server_name %s.%s.%s.%s.tsnet;\n' "$long" "$long" "$long" "$long" > /check/signin_tail.conf \
 && printf 'return 302 https://sf.check.test:8443$request_uri;\n' > /check/signin_else.conf \
 && sed -e 's#/run/secrets/tls_cert#/check/cert.pem#' -e 's#/run/secrets/tls_key#/check/key.pem#' \
        -e 's#/run/secrets/signin_#/check/signin_#' nginx-http.conf > /check/try-http.conf \
 && sed -i 's#/run/authelia-tls/authelia.crt#/check/cert.pem#' nginx-authelia-hop.conf \
 && cp nginx-app-hop.conf /check/app-hop.orig \
 && printf 'proxy_set_header X-SF-Proxy-Auth "proxy-check";\n' > /check/proxy_auth.conf \
 && sed -i 's#/run/secrets/proxy_auth.conf#/check/proxy_auth.conf#' nginx-app-hop.conf \
 && for c in nginx.conf nginx-pq-only.conf; do \
      sed 's#include nginx-http.conf;#include try-http.conf;#' "$c" > "/check/try-$c" \
      && /out/usr/bin/nginx -e /dev/stderr -t -c "/check/try-$c" || exit 1; \
    done \
 && install -d /ok && cp nginx.conf nginx-pq-only.conf nginx-http.conf nginx-shared.conf nginx-signin.conf /ok/ && cp app-hop.orig /ok/nginx-app-hop.conf \
 && sed 's#/check/cert.pem#/run/authelia-tls/authelia.crt#' nginx-authelia-hop.conf > /ok/nginx-authelia-hop.conf

# ── proxy: nginx with its config inside, so a deploy does not need the repo's files on the Docker host ─
FROM ${BASE_IMAGE} AS proxy
# uid 101 is the one docker-compose.yml and init-volumes.sh already give the TLS files and the /tmp tmpfs to.
# The so: names are the libraries the nginx stage linked against; the -V below fails the build if a soname moves.
RUN apk add --no-cache so:libssl.so.4 so:libcrypto.so.4 so:libpcre2-8.so.0 \
 && echo 'nginx:x:101:' >> /etc/group \
 && echo 'nginx:x:101:101::/nonexistent:/sbin/nologin' >> /etc/passwd \
 && echo 'nginx:!::0:::::' >> /etc/shadow \
 && install -d -m 0755 /etc/nginx /var/lib/nginx \
 && rm -rf /var/cache/apk /etc/apk/cache \
 && cp /bin/busybox /tmp/busybox \
 && apk del --no-cache wolfi-base apk-tools busybox \
 && for l in /usr/bin/*; do if [ "$(/tmp/busybox readlink "$l")" = /bin/busybox ]; then /tmp/busybox rm "$l"; fi; done \
 && /tmp/busybox rm /tmp/busybox
# No shell and no package manager from here on: apk del leaves busybox's links behind, so the loop takes them out.
# The apk database stays as the record scanners read.
COPY --from=nginx /out/ /
COPY --from=nginx /out-proxy/ /
RUN ["/usr/bin/nginx", "-V"]
# nginx.conf (post-quantum first) is the default; docker-compose.yml's command picks nginx-pq-only.conf with STORAGEFORGE_PROXY_CONF
COPY --from=proxy-check /ok/ /etc/nginx/
EXPOSE 8443
STOPSIGNAL SIGQUIT
USER 101:101
# -e: nginx opens its error log before it reads the config, and the only place this container may write is /tmp.
# storageforge-proxy starts nginx with these arguments and reloads it when the web certificate changes (docker/proxy-entrypoint.c).
ENTRYPOINT ["/usr/bin/storageforge-proxy", "/usr/bin/nginx", "-e", "/dev/stderr", "-g", "daemon off;"]

# ── tunnel: sshd for remote nodes that dial in (docker-compose.remote.yml), and nothing that could serve a shell ─
FROM ${BASE_IMAGE} AS tunnel
# The libraries the openssh stage linked against; the sshd -V below fails the build if they move to a new soname.
RUN apk add --no-cache so:libcrypto.so.4 so:libz.so.1 \
 && echo 'sftunnel:x:10002:' >> /etc/group \
 && echo 'sftunnel:x:10002:10002::/nonexistent:/bin/false' >> /etc/passwd \
 && echo 'sftunnel:*::0:::::' >> /etc/shadow \
 && install -d -o 10002 -g 10002 -m 0755 /var/lib/sf-tunnel \
 && install -d -m 0755 /run/sf-tunnel-keys /etc/ssh /usr/libexec
COPY --from=openssh /out-server/sshd /usr/sbin/sshd
COPY --from=openssh /out-server/sshd-session /out-server/sshd-auth /usr/libexec/
COPY --from=openssh /out-server/ssh-keygen /usr/bin/ssh-keygen
RUN ["/usr/sbin/sshd", "-V"]
COPY docker/tunnel/sshd_config /etc/ssh/sshd_config
COPY docker/tunnel/entrypoint.sh /usr/local/bin/storageforge-tunnel
USER 10002:10002
ENTRYPOINT ["/usr/local/bin/storageforge-tunnel"]

# ── sfnet: the controller's end of StorageForge's own network (docker-compose.sfnet.yml). It runs as root with NET_ADMIN and
# nothing else, in the server's network namespace: it makes the WireGuard interface and keeps the private key, which the
# server never sees. bash, wg and ip are what it runs, and ping and sed for the path probe it carries (link version 3).
FROM ${BASE_IMAGE} AS sfnet
RUN apk add --no-cache bash coreutils grep iproute2 iputils nftables sed wireguard-tools \
 && install -d -m 0700 /etc/wireguard \
 && install -d -m 0755 /run/storageforge-sfnet/want /run/storageforge-sfnet/state \
 && rm -rf /var/cache/apk /etc/apk/cache
COPY --from=build --chmod=0755 /out/storageforge-sfnet-link /usr/local/bin/storageforge-sfnet-link
RUN ["/usr/bin/wg", "--version"]
ENTRYPOINT ["/usr/local/bin/storageforge-sfnet-link", "run"]

# ── files: SF Files, storageforge-files (docker-compose.files.yml; docs/files.md). One library of every file on every managed host:
# it reads StorageForge's index through the main controller's read API and reaches a host for one folder or one file at a time, over
# SSH with certificates of minutes from its own CA. The same Python and package as the runtime and the ssh client built above (no
# Kerberos, PKCS#11 or security keys): no nmap, no enclave, no agent.
FROM ${BASE_IMAGE} AS files
ARG VERSION=0.6.15.8
LABEL org.opencontainers.image.title="StorageForge SF Files" \
      org.opencontainers.image.description="SF Files: browse, search and view the files on every host StorageForge manages" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache python-3.14 tini ca-certificates-bundle openssl so:libcrypto.so.4 so:libz.so.1 \
 && echo 'sffiles:x:10004:' >> /etc/group \
 && echo 'sffiles:x:10004:10004::/var/lib/storageforge-files:/sbin/nologin' >> /etc/passwd \
 && echo 'sffiles:!::0:::::' >> /etc/shadow \
 && install -d -o 10004 -g 10004 -m 0700 /var/lib/storageforge-files /var/lib/storageforge-files-staging /tls /authelia /proxy-auth \
 && install -d -o 10005 -g 10004 -m 0750 /run/clamd \
 && apk del --no-cache wolfi-base apk-tools \
 && rm -rf /var/cache/apk /etc/apk/cache
COPY --from=build /opt/venv /opt/venv
COPY --from=openssh /out/ssh /usr/bin/ssh
COPY --chmod=0755 docker/files/entrypoint.sh /usr/local/bin/storageforge-files-entrypoint
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    STORAGEFORGE_FILES_DATA=/var/lib/storageforge-files
RUN ["/opt/venv/bin/storageforge-files", "--help"]
RUN ["/usr/bin/ssh", "-V"]
USER 10004:10004
VOLUME ["/var/lib/storageforge-files"]
EXPOSE 8480
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/opt/venv/bin/storageforge-files", "healthcheck", "--listen", "127.0.0.1:8480"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/storageforge-files-entrypoint"]

# ── filesscan: SF Files' virus scanner, clamd and freshclam (the owner's answers 10 and 11), in a container of its own under a user
# of its own (10005), so what parses an upload never holds what the web app holds (the security review of phase 2, H1). It sees no
# file: SF Files streams each upload to clamd over a Unix socket in a volume only the two share. GPL-2.0, run as separate programs.
FROM ${BASE_IMAGE} AS filesscan
RUN apk add --no-cache tini clamav ca-certificates-bundle \
 && echo 'sffiles:x:10004:' >> /etc/group \
 && echo 'sfscan:x:10005:10004::/var/lib/clamav:/sbin/nologin' >> /etc/passwd \
 && echo 'sfscan:!::0:::::' >> /etc/shadow \
 && install -d -o 10005 -g 10004 -m 0700 /var/lib/clamav \
 && install -d -o 10005 -g 10004 -m 0750 /run/clamd \
 && apk del --no-cache wolfi-base apk-tools \
 && rm -rf /var/cache/apk /etc/apk/cache
COPY --chmod=0755 docker/files/scanner.sh /usr/local/bin/storageforge-files-scanner
RUN clamd --version && freshclam --version
USER 10005:10004
VOLUME ["/var/lib/clamav"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/storageforge-files-scanner"]

# ── filesproxy: nginx in front of SF Files and its sign-in service (docker/files/nginx.conf), built as edgeproxy is
FROM nginx AS filesproxy-check
RUN apk add --no-cache openssl \
 && echo 'nginx:x:101:' >> /etc/group \
 && echo 'nginx:x:101:101::/nonexistent:/sbin/nologin' >> /etc/passwd
COPY docker/files/nginx.conf /check/nginx.conf
RUN install -d /tls /proxy-auth \
 && printf 'proxy_set_header X-SF-Proxy-Auth "proxy-check";\n' > /proxy-auth/proxy_auth.conf \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=check \
        -keyout /tls/tls.key -out /tls/tls.crt 2>/dev/null \
 && cp /tls/tls.crt /tls/internal.crt \
 && /out/usr/bin/nginx -e /dev/stderr -t -c /check/nginx.conf \
 && install -d /ok && cp /check/nginx.conf /ok/

FROM ${BASE_IMAGE} AS filesproxy
RUN apk add --no-cache so:libssl.so.4 so:libcrypto.so.4 so:libpcre2-8.so.0 \
 && echo 'sffiles:x:10004:' >> /etc/group \
 && echo 'sffiles:x:10004:10004::/nonexistent:/sbin/nologin' >> /etc/passwd \
 && echo 'sffiles:!::0:::::' >> /etc/shadow \
 && install -d -m 0755 /etc/nginx /var/lib/nginx \
 && install -d -o 10004 -g 10004 -m 0700 /tls /proxy-auth \
 && rm -rf /var/cache/apk /etc/apk/cache \
 && cp /bin/busybox /tmp/busybox \
 && apk del --no-cache wolfi-base apk-tools busybox \
 && for l in /usr/bin/*; do if [ "$(/tmp/busybox readlink "$l")" = /bin/busybox ]; then /tmp/busybox rm "$l"; fi; done \
 && /tmp/busybox rm /tmp/busybox
COPY --from=nginx /out/ /
RUN ["/usr/bin/nginx", "-V"]
COPY --from=filesproxy-check /ok/nginx.conf /etc/nginx/nginx.conf
COPY docker/files/errors/ /etc/nginx/_errors/
EXPOSE 8443
STOPSIGNAL SIGQUIT
USER 10004:10004
ENTRYPOINT ["/usr/bin/nginx", "-e", "/dev/stderr", "-g", "daemon off;"]

# ── runtime (last, so a plain docker build makes this one) ─────────────────────
FROM ${BASE_IMAGE} AS runtime
# kept equal to the package and the compose image tags by tests/test_bughunt_rest_a.py
ARG VERSION=0.6.15.8
# postgres: the PostgreSQL client too, for backups, restore, archive and reset (pg_dump, pg_restore, psql). Its major version
# must be at least the server's: pg_dump refuses a newer server. 17 dumps docker-compose.postgres.yml's 16 and older ones.
ARG EXTRAS=""
LABEL org.opencontainers.image.title="StorageForge" \
      org.opencontainers.image.description="Encrypted SSH key vault, agentless file indexer and storage graph" \
      org.opencontainers.image.version="${VERSION}"
# tzdata: the scheduler's zoneinfo would otherwise fall back to UTC for every schedule. The so: names are the libraries
# the openssh and nmap stages linked against; the -V checks below fail the build if a soname moves. cmd:snmpwalk is whichever
# Wolfi package ships net-snmp's snmpwalk, which snmp.py runs to read a device over SNMP, with the libraries it needs; it comes
# from the package manager, unlike nmap, so it stays in the apk database scanners read.
RUN apk add --no-cache python-3.14 tini ca-certificates-bundle tzdata openssl so:libcrypto.so.4 so:libz.so.1 \
                       so:libstdc++.so.6 so:libgcc_s.so.1 cmd:snmpwalk \
 && echo 'storageforge:x:10001:' >> /etc/group \
 && echo 'storageforge:x:10001:10001::/app/data/home:/sbin/nologin' >> /etc/passwd \
 && echo 'storageforge:!::0:::::' >> /etc/shadow \
 && install -d -o 10001 -g 10001 -m 0700 /app /app/data /app/backups /run/storageforge \
 && if [ "$EXTRAS" = postgres ] || [ "$EXTRAS" = postgres-mcp ]; then \
      apk add --no-cache postgresql-17-client \
      && for t in pg_dump pg_restore psql; do \
           command -v "$t" >/dev/null || ln -s "$(find /usr -name "$t" -type f -perm -u+x | head -n 1)" "/usr/bin/$t"; \
         done \
      && pg_dump --version && pg_restore --version && psql --version; \
    fi \
 && apk del --no-cache wolfi-base apk-tools \
 && rm -rf /var/cache/apk /etc/apk/cache      # nothing installs packages at runtime; the apk database stays as the record scanners read
COPY --from=build /opt/venv /opt/venv
COPY --from=openssh /out/ /usr/bin/
COPY --from=nmap /out/ /
COPY --from=firecracker /out/ /
ARG TARGETARCH=amd64
COPY --from=enclave /out/image/ /usr/share/storageforge/enclave/
# storageforge-agentctl for both kinds of machine: the server sends it to a host when the agent is set up there (docs/agent.md)
COPY --from=agent-build /out/x86_64/storageforge-agentctl /usr/share/storageforge/agent/x86_64/storageforge-agentctl
COPY --from=agent-build /out/aarch64/storageforge-agentctl /usr/share/storageforge/agent/aarch64/storageforge-agentctl
COPY --from=agent-build /out/SHA256SUMS /usr/share/storageforge/agent/SHA256SUMS
# the official plugins, unsigned until the release key's holder signs them (release/sign.sh): a plugin without its signature
# is not offered, and no host would run it. Any committed signatures are verified with pqsign verify (both halves) before copy.
COPY --from=agent-build /out/plugins/ /usr/share/storageforge/agent/plugins/
COPY agent/signatures/ /tmp/agent-sigs/
COPY agent/release_signers /tmp/agent-release-signers
COPY enclave/image/ /tmp/enclave-image-meta/
RUN PYTHON=/opt/venv/bin/python sh /tmp/agent-sigs/install.sh plugins /tmp/agent-sigs /usr/share/storageforge/agent/plugins /tmp/agent-release-signers \
 && PYTHON=/opt/venv/bin/python sh /tmp/agent-sigs/install.sh enclave /tmp/enclave-image-meta /usr/share/storageforge/enclave /tmp/enclave-image-meta/allowed_signers "${TARGETARCH}" \
 && rm -rf /tmp/agent-sigs /tmp/agent-release-signers /tmp/enclave-image-meta
RUN ["/usr/bin/firecracker", "--version"]
RUN ["/usr/bin/ssh", "-V"]
RUN ["/usr/bin/nmap", "--version"]
RUN ["/usr/bin/snmpwalk", "-V"]
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/storageforge-entrypoint
COPY --chmod=0755 docker/init-volumes.sh /usr/local/bin/storageforge-init-volumes
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    HOME=/app/data/home \
    STORAGEFORGE_DB=/app/data/index.db \
    STORAGEFORGE_DATA_DIR=/app/data \
    SQLITE_TMPDIR=/app/data/tmp \
    STORAGEFORGE_BACKUP_DIR=/app/backups \
    STORAGEFORGE_RUNTIME_DIR=/run/storageforge \
    STORAGEFORGE_ENCLAVE_IMAGE_DIR=/usr/share/storageforge/enclave \
    STORAGEFORGE_AGENT_DIR=/usr/share/storageforge/agent \
    STORAGEFORGE_LISTEN=0.0.0.0 \
    STORAGEFORGE_PORT=8080
WORKDIR /app
USER 10001:10001
VOLUME ["/app/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["storageforge-index", "healthcheck"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/storageforge-entrypoint"]
CMD ["serve"]
