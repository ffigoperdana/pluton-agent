#!/usr/bin/env bash
# Build steps of installers/ubuntu-14.04/Dockerfile. Never run this on a real host.
# Pins, downloads, checksum checks and the application build are the standard
# installer's own functions, so both distributions always carry the same tools.
set -Eeuo pipefail

# shellcheck source=../install-agent.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/../install-agent.sh"

STAGE_ROOT=/build/stage
readonly PACKAGE_NAME='pluton-agent-ubuntu1404'
readonly PACKAGE_ROOT="/build/$PACKAGE_NAME"
readonly LIBRARY_SOURCE=/libraries
# The loader, everything the official Node.js links to, and the name service
# modules glibc loads at run time (files, dns, and compat for "passwd: compat").
readonly -a LIBRARIES=(
	ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1
	libresolv.so.2 libgcc_s.so.1 libstdc++.so.6
	libnss_files.so.2 libnss_dns.so.2 libnss_compat.so.2
)

build_toolchain() {
	mkdir -p -- "$STAGE_ROOT/.work"
	prepare_private_node_runtime
	printf '%s\n' "$NODE_ARCHIVE_SHA256" > "$STAGE_ROOT/node-archive.sha256"
	prepare_private_backup_binaries
}

build_application() {
	build_agent_app_from_source
	rm -f -- "$STAGE_ROOT/app/dist/"*.test.js
}

library_versions() {
	dpkg-query --admindir="$LIBRARY_SOURCE/var/lib/dpkg" --show --showformat='${Package}=${Version}\n' libc6 libgcc-s1 libstdc++6
}

assemble_package() {
	local runtime="$PACKAGE_ROOT/runtime" source="$SCRIPT_DIR/ubuntu-14.04" name
	mkdir -p -- "$runtime/bin" "$runtime/lib" "$runtime/libexec" "$runtime/apparmor" "$runtime/licenses" \
		"$PACKAGE_ROOT/bin" "$PACKAGE_ROOT/installers/lib" "$PACKAGE_ROOT/installers/ubuntu-14.04"
	install -m 0755 -- "$source/node-launcher.sh" "$runtime/bin/node"
	install -m 0755 -- "$source/agent-service.sh" "$runtime/libexec/agent-service"
	install -m 0644 -- "$source/apparmor-profile" "$runtime/apparmor/pluton-agent"
	install -m 0755 -- "$STAGE_ROOT/runtime/bin/node" "$STAGE_ROOT/bin/restic" "$STAGE_ROOT/bin/rclone" "$runtime/libexec/"
	for name in "${LIBRARIES[@]}"; do
		cp -L -- "$LIBRARY_SOURCE/usr/lib/x86_64-linux-gnu/$name" "$runtime/lib/$name"
	done
	# The Agent looks for its tools in bin. As links into the runtime they are
	# replaced and rolled back together with it.
	for name in restic rclone; do ln -s "../runtime/libexec/$name" "$PACKAGE_ROOT/bin/$name"; done
	cp -a -- "$STAGE_ROOT/app" "$PACKAGE_ROOT/app"

	install -m 0644 -- "$STAGE_ROOT/runtime/LICENSE" "$runtime/licenses/node"
	install -m 0644 -- "$REPOSITORY_ROOT/LICENSE" "$runtime/licenses/pluton-agent"
	for name in libc6 libgcc-s1 libstdc++6; do
		cp -L -- "$LIBRARY_SOURCE/usr/share/doc/$name/copyright" "$runtime/licenses/$name"
	done
	{
		printf 'Unmodified files from these Debian packages; source: https://snapshot.debian.org\n'
		library_versions
	} > "$runtime/licenses/README"

	# Same relative layout as the repository: the upgrade code requires ../lib.
	install -m 0644 -- "$SCRIPT_DIR/lib/upgrade-agent.cjs" "$SCRIPT_DIR/lib/upgrade-runtime.cjs" \
		"$SCRIPT_DIR/lib/upgrade-diagnostics.cjs" "$PACKAGE_ROOT/installers/lib/"
	install -m 0644 -- "$source/upgrade-ubuntu1404.cjs" "$source/install-agent-ubuntu1404.sh" \
		"$PACKAGE_ROOT/installers/ubuntu-14.04/"
}

# This container has its own glibc, which would hide a missing library.
validate_package_runtime() {
	local runtime="$PACKAGE_ROOT/runtime" name target
	while IFS=' ' read -r name target; do
		[[ "$target" == "$runtime/lib/"* ]] || fail "The private runtime does not contain $name."
	done < <("$runtime/lib/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$runtime/lib" --list "$runtime/libexec/node" |
		awk '$2 == "=>" { print $1, $3 }')
	[[ "$("$runtime/bin/node" -v)" == "$NODE_VERSION" ]] || fail 'The packaged Node runtime does not start.'
}

write_package_record() {
	[[ "${SOURCE_COMMIT:-}" =~ ^[a-f0-9]{40}$ && "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]+$ ]] || fail 'The source commit and its date are required.'
	PACKAGE_VERSION="$("$PACKAGE_ROOT/runtime/bin/node" -p 'require(process.argv[1]).version' "$PACKAGE_ROOT/app/package.json")"
	[[ "$PACKAGE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Unexpected Agent version.'
	{
		printf 'format=1\ndistribution=%s-v1\n' "$PACKAGE_NAME"
		printf 'version=%s\ncommit=%s\n' "$PACKAGE_VERSION" "$SOURCE_COMMIT"
		printf 'node=%s\nnode_archive=%s\n' "$NODE_VERSION" "$(<"$STAGE_ROOT/node-archive.sha256")"
		printf 'restic=%s:%s\n' "$RESTIC_VERSION" "$RESTIC_LINUX_AMD64_SHA256"
		printf 'rclone=%s:%s\n' "$RCLONE_VERSION" "$RCLONE_LINUX_AMD64_SHA256"
		library_versions
	} > "$PACKAGE_ROOT/PACKAGE"
}

write_archive() {
	local archive="pluton-agent-$PACKAGE_VERSION-ubuntu1404-x86_64.tar.gz"
	mkdir -p /out
	chmod -R u=rwX,go=rX -- "$PACKAGE_ROOT"
	# Sorted names, one timestamp and no build account names: the same commit
	# always gives the same bytes.
	tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
		-C /build -cf - "$PACKAGE_NAME" | gzip -n > "/out/$archive"
	install -m 0755 -- "$SCRIPT_DIR/ubuntu-14.04/install-agent-ubuntu1404.sh" /out/
	(cd /out && sha256sum "$archive" install-agent-ubuntu1404.sh > SHA256SUMS && cat SHA256SUMS)
}

case "${1:-}" in
	toolchain) build_toolchain ;;
	application) build_application ;;
	archive)
		assemble_package
		validate_package_runtime
		write_package_record
		write_archive
		;;
	*) fail 'Usage: build-package.sh toolchain|application|archive' ;;
esac
