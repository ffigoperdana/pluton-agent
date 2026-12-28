# QEMU for the Ubuntu 14.04 virtual machine of run.sh. The guest is not reachable from
# outside the container. scripts/validate-ubuntu1404.ps1 builds and starts this image.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
    ca-certificates cloud-image-utils curl openssh-client openssl procps qemu-system-x86 qemu-utils \
    && rm -rf /var/lib/apt/lists/*
COPY control-plane.mjs /tests/
COPY vm /tests/vm
ENTRYPOINT ["bash", "/tests/vm/run.sh"]
