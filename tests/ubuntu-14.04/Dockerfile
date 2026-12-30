# Runs the complete Agent suite from the same compiled sources on Debian 12
# (target "current") and on Ubuntu 14.04 (target "ubuntu-1404"), to compare the
# counts. Disposable containers only; both share the kernel of the Docker host.
#   docker build --file tests/ubuntu-14.04/Dockerfile --target ubuntu-1404 --tag suite-1404 .
#   docker run --rm suite-1404
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS toolchain
RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
    acl bzip2 ca-certificates curl git openssl patchelf python3 unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY installers/install-agent.sh installers/
COPY installers/lib/dependency-download.sh installers/lib/
# The pinned downloads and checksum checks of the standard installer.
RUN bash -c 'source installers/install-agent.sh; STAGE_ROOT=/opt/pluton-agent; mkdir -p "$STAGE_ROOT/.work"; prepare_private_node_runtime; prepare_private_backup_binaries'
ENV PATH=/opt/pluton-agent/runtime/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY agent/package.json agent/
RUN COREPACK_ENABLE_DOWNLOAD_PROMPT=0 corepack pnpm install --frozen-lockfile --ignore-scripts

FROM toolchain AS current
ENV PLUTON_DISPOSABLE_INSTALL_TEST=1 PLUTON_PHASE5_TEST_TOOLS=/opt/pluton-phase5-tools PLUTON_EXCLUSIONS_RESTIC=/opt/pluton-agent/bin/restic
COPY . .
RUN cd agent && node node_modules/typescript/bin/tsc -p tsconfig.json
# The Agent starts tools with a fixed PATH; the Node.js fixtures need node in it.
RUN ln -s /opt/pluton-agent/runtime/bin/node /usr/local/bin/node \
    && touch /opt/pluton-disposable-ubuntu-test && bash tests/ubuntu/provision-phase5.sh \
    && useradd -m tester && chown -R tester:tester /workspace
USER tester
CMD ["bash", "tests/ubuntu-14.04/run-suite.sh"]

# The suite starts child processes through "/usr/bin/env node", process.execPath and
# "openssl req -addext". For these tests only, copies of Node.js and OpenSSL name the
# private C library in their ELF header. The package ships neither copy: there the
# unmodified Node.js is started through the loader (see the virtual machine tests).
FROM toolchain AS patched
RUN mkdir -p /patched/bin /patched/lib \
    && cd /usr/lib/x86_64-linux-gnu \
    && cp -L ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 \
       libresolv.so.2 libgcc_s.so.1 libstdc++.so.6 libnss_files.so.2 libnss_dns.so.2 libnss_compat.so.2 \
       libssl.so.3 libcrypto.so.3 /patched/lib/ \
    && cp /opt/pluton-agent/runtime/bin/node /usr/bin/openssl /patched/bin/ \
    && for file in /patched/bin/*; do \
         patchelf --set-interpreter /patched/lib/ld-linux-x86-64.so.2 --force-rpath --set-rpath /patched/lib "$file"; \
       done

FROM ubuntu:14.04@sha256:64483f3496c1373bfd55348e88694d1c4d0c9b660dee6bfef5e12f43b9933b30 AS ubuntu-1404
RUN apt-get update && apt-get install -y --no-install-recommends acl git python3 && rm -rf /var/lib/apt/lists/*
ENV PLUTON_DISPOSABLE_INSTALL_TEST=1 PLUTON_PHASE5_TEST_TOOLS=/opt/pluton-phase5-tools PLUTON_EXCLUSIONS_RESTIC=/opt/pluton-agent/bin/restic
ENV PATH=/patched/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
COPY --from=patched /patched /patched
COPY --from=toolchain /opt/pluton-agent/bin /opt/pluton-agent/bin
COPY --from=current /workspace /workspace
WORKDIR /workspace
RUN ln -s /patched/bin/node /usr/local/bin/node \
    && touch /opt/pluton-disposable-ubuntu-test && bash tests/ubuntu/provision-phase5.sh \
    && useradd -m tester && chown -R tester:tester /workspace
USER tester
CMD ["bash", "tests/ubuntu-14.04/run-suite.sh"]
