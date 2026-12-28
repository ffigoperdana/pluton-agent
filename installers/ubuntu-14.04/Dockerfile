# Builds the prebuilt Agent package for Ubuntu 14.04; see docs/UBUNTU_1404.md.
# Run it through scripts/build-ubuntu1404-package.ps1, which exports one commit.
# Nothing here runs or is downloaded on the Ubuntu 14.04 host.

# Untouched image: only the private C library files and their licenses are taken from it.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS libraries

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS toolchain
RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
    bzip2 ca-certificates curl unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /source
COPY installers/install-agent.sh installers/
COPY installers/lib/dependency-download.sh installers/lib/
COPY installers/ubuntu-14.04/build-package.sh installers/ubuntu-14.04/
RUN bash installers/ubuntu-14.04/build-package.sh toolchain

FROM toolchain AS build
COPY . .
RUN bash installers/ubuntu-14.04/build-package.sh application
ARG SOURCE_COMMIT
ARG SOURCE_DATE_EPOCH
RUN --mount=type=bind,from=libraries,target=/libraries \
    SOURCE_COMMIT="$SOURCE_COMMIT" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    bash installers/ubuntu-14.04/build-package.sh archive

FROM scratch AS package
COPY --from=build /out/ /
