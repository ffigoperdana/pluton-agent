#!/bin/bash
# Installs the prebuilt Pluton Agent package on Ubuntu 14.04 (x86_64, Upstart).
# It downloads and builds nothing and changes no host library. Current systems use
# install-agent.sh instead. Operator guide: docs/UBUNTU_1404.md.

set -Eeuo pipefail
IFS=$'\n\t'

readonly AGENT_USER='pluton-agent'
readonly AGENT_GROUP='pluton-agent'
readonly SERVICE_NAME='pluton-agent'
readonly INSTALL_PARENT='/opt'
readonly INSTALL_ROOT="$INSTALL_PARENT/pluton-agent"
readonly RUNTIME_DIR="$INSTALL_ROOT/runtime"
readonly APP_DIR="$INSTALL_ROOT/app"
readonly BIN_DIR="$INSTALL_ROOT/bin"
readonly PROVENANCE="$INSTALL_ROOT/.verified-install"
readonly STATE_DIR='/var/lib/pluton-agent'
readonly UPGRADE_BACKUPS='/var/lib/pluton-agent-upgrades'
readonly CONFIG_FILE='/etc/pluton-agent.env'
readonly JOB_FILE='/etc/init/pluton-agent.conf'
# A link, so that "service apparmor reload" keeps the profile of the installed version.
readonly PROFILE_LINK='/etc/apparmor.d/pluton-agent'
readonly PROFILE_FILE="$RUNTIME_DIR/apparmor/pluton-agent"
readonly PACKAGE_NAME='pluton-agent-ubuntu1404'
readonly MARKER="distribution=$PACKAGE_NAME-v1"
readonly LOG_FILE='/var/log/upstart/pluton-agent.log'

ACTION=''
CHECK='false'
ROLLBACK_ID=''
PACKAGE_FILE=''
PACKAGE_SHA256=''
CONFINEMENT='--apparmor'
SERVER_URL=''
CA_FILE=''
STORAGE_CA_FILE=''
ALLOW_INSECURE_HTTP='false'
ENROLLMENT_TOKEN=''
TOKEN_STDIN='false'
PURGE='false'
FORCE='false'
declare -a REQUESTED_ROOTS=()
declare -a ALLOWED_ROOTS=()
declare -a AGENT_COMMAND=()
STAGE_ROOT=''
PACKAGE_DIR=''

log() {
	printf '[pluton-agent-installer] %s\n' "$*"
}

fail() {
	printf '[pluton-agent-installer] Error: %s\n' "$*" >&2
	exit 1
}

usage() {
	cat <<'EOF'
Usage (Ubuntu 14.04 x86_64 only):
  sudo bash install-agent-ubuntu1404.sh --package <file> --sha256 <hex> --server <https://server> --allowed-root <path> [options]
  sudo bash install-agent-ubuntu1404.sh status
  sudo bash install-agent-ubuntu1404.sh upgrade --package <file> --sha256 <hex> [--check]
  sudo bash install-agent-ubuntu1404.sh rollback <upgrade-id> --package <file> --sha256 <hex>
  sudo bash install-agent-ubuntu1404.sh uninstall [--purge] [--force]

Install options:
  --check                      Check this host and the package only; nothing is changed or sent.
  --package <file>             pluton-agent-<version>-ubuntu1404-x86_64.tar.gz
  --sha256 <hex>               SHA-256 of the package from SHA256SUMS of the trusted build.
  --server <url>               Pluton server origin reachable by this host.
  --allowed-root <path>        Absolute source root; repeat for additional roots.
  --allow-insecure-http        Required only for an explicitly trusted-LAN HTTP server.
  --ca-file <path>             PEM file for a private HTTPS CA.
  --storage-ca-file <path>     Root-owned PEM bundle for S3 repositories, passed to Restic/Rclone as SSL_CERT_FILE.
  --token-stdin                Read the one-time enrollment token from standard input.
  --without-apparmor           Run without the AppArmor profile. Read the guide first; this removes a protection.

The installer asks for the one-time enrollment token on the terminal and never
places it in an argument or in shell history.
EOF
}

# --- Ubuntu 14.04 has no runuser and no realpath. Same calls, same results. ---

runuser() {
	[[ "$1" == '-u' && "$3" == '--' ]] || fail 'Unsupported runuser call.'
	local account="$2" program="$4"
	shift 4
	if [[ "$program" != /* ]]; then program="$(type -P "$program")"; fi
	/sbin/start-stop-daemon --start --quiet --pidfile /nonexistent/pluton-agent.pid \
		--chuid "$account" --startas "$program" -- "$@"
}

realpath() {
	[[ "$1" == '-e' && "$2" == '--' ]] || fail 'Unsupported realpath call.'
	readlink -e -- "$3"
}

# This installer has no test mode; its tests use a disposable virtual machine.
is_test_mode() {
	return 1
}

# --- Shared functions: exact copies from ../install-agent.sh. Change them there and
# --- copy them; scripts/tests/ubuntu-1404.test.mjs refuses any difference.

create_directory() {
	local mode="$1"
	local pathname="$2"
	mkdir -p -- "$pathname"
	if ! is_test_mode; then chmod "$mode" -- "$pathname"; fi
}

require_root() {
	if is_test_mode; then return; fi
	[[ "${EUID}" -eq 0 ]] || fail 'Run this installer with sudo or as root.'
}

validate_server_url() {
	[[ -n "$SERVER_URL" ]] || fail '--server is required.'
	[[ "$SERVER_URL" != *[[:space:]]* && "$SERVER_URL" != *'#'* && "$SERVER_URL" != *'?'* ]] || fail 'The server URL must not contain whitespace, fragments, or query parameters.'
	local scheme remainder authority path_part
	case "$SERVER_URL" in
		https://*) scheme='https' ;;
		http://*) scheme='http' ;;
		*) fail 'The server URL must be an absolute HTTP or HTTPS URL.' ;;
	esac
	remainder="${SERVER_URL#*://}"
	if [[ "$remainder" == */* ]]; then
		authority="${remainder%%/*}"
		path_part="/${remainder#*/}"
	else
		authority="$remainder"
		path_part=''
	fi
	[[ -n "$authority" && "$authority" != *'@'* ]] || fail 'The server URL must not contain credentials.'
	[[ -z "$path_part" || "$path_part" == '/' ]] || fail 'The server URL must be an origin without a path.'
	if [[ "$scheme" == 'http' && "$ALLOW_INSECURE_HTTP" != 'true' ]]; then
		fail 'HTTP requires --allow-insecure-http and must only be used for a trusted LAN.'
	fi
	if [[ "$scheme" == 'https' && "$ALLOW_INSECURE_HTTP" == 'true' ]]; then
		fail '--allow-insecure-http is only valid with an HTTP server URL.'
	fi
	SERVER_URL="${SERVER_URL%/}"
}

validate_allowed_roots() {
	((${#REQUESTED_ROOTS[@]} > 0)) || fail 'At least one --allowed-root is required.'
	local root canonical existing duplicate
	for root in "${REQUESTED_ROOTS[@]}"; do
		[[ "$root" == /* ]] || fail "Allowed roots must be absolute: $root"
		[[ "$root" != *','* && ! "$root" =~ [[:cntrl:]] && ! "$root" =~ (password|token|secret|credential|key)= && "$root" != *'://'* ]] || fail 'Allowed roots contain unsafe diagnostic characters.'
		case "$root/" in
			*'/../'*) fail "Allowed roots cannot contain parent traversal: $root" ;;
		esac
		canonical="$(realpath -e -- "$root")" || fail "Allowed root does not exist: $root"
		[[ -d "$canonical" ]] || fail "Allowed root must be a directory: $root"
		if [[ "$root" != "$canonical" ]]; then log "Source alias resolves to canonical path: $root -> $canonical"; fi
		duplicate='false'
		for existing in "${ALLOWED_ROOTS[@]}"; do
			if [[ "$existing" == "$canonical" ]]; then
				duplicate='true'
				break
			fi
		done
		if [[ "$duplicate" == 'false' ]]; then ALLOWED_ROOTS+=("$canonical"); fi
	done
}

join_allowed_roots() {
	local IFS=','
	printf '%s' "${ALLOWED_ROOTS[*]}"
}

ensure_agent_account() {
	if is_test_mode; then
		return
	fi
	if ! getent group "$AGENT_GROUP" >/dev/null; then
		groupadd --system "$AGENT_GROUP"
	fi
	if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
		useradd --system --gid "$AGENT_GROUP" --home-dir "$STATE_DIR" --shell /usr/sbin/nologin --no-create-home "$AGENT_USER"
	fi
	[[ "$(id -u "$AGENT_USER")" != '0' ]] || fail 'The pluton-agent account must not be root.'
	local groups forbidden
	groups="$(id -nG "$AGENT_USER")"
	for forbidden in docker root sudo wheel; do
		[[ " $groups " != *" $forbidden "* ]] || fail "The pluton-agent account must not belong to the $forbidden group."
	done
}

create_agent_state() {
	if is_test_mode; then create_directory 0700 "$STATE_DIR"
	else
		# Exclusive creation: do not adopt/chown a state directory that appeared
		# during a slow build, even if it is empty.
		mkdir -m 0700 -- "$STATE_DIR" || fail 'Agent state appeared during preparation; existing state was preserved.'
		chown "$AGENT_USER:$AGENT_GROUP" -- "$STATE_DIR"
	fi
}

validate_agent_access_to_roots() {
	if is_test_mode; then return; fi
	local root parent component
	for root in "${ALLOWED_ROOTS[@]}"; do
		parent='/'; local remainder="${root#/}"
		while [[ "$remainder" == */* ]]; do
			component="${remainder%%/*}"; remainder="${remainder#*/}"
			parent="${parent%/}/$component"
			runuser -u "$AGENT_USER" -- test -x "$parent" || fail "source-parent-not-traversable: pluton-agent cannot traverse $parent (canonical source $root). Review narrowly scoped read-only access; installer did not change permissions."
		done
		runuser -u "$AGENT_USER" -- test -x "$root" || fail "The pluton-agent account cannot traverse allowed root: $root"
		runuser -u "$AGENT_USER" -- test -r "$root" || fail "source-root-not-readable: pluton-agent cannot read canonical source $root. Review read-only access; installer did not change permissions."
	done
	if [[ -n "$CA_FILE" ]]; then
		[[ "$CA_FILE" == /* && -f "$CA_FILE" ]] || fail '--ca-file must be an existing absolute file.'
		runuser -u "$AGENT_USER" -- test -r "$CA_FILE" || fail 'The pluton-agent account cannot read --ca-file.'
	fi
	if [[ -n "$STORAGE_CA_FILE" ]]; then
		runuser -u "$AGENT_USER" -- test -r "$STORAGE_CA_FILE" || fail 'The pluton-agent account cannot read --storage-ca-file.'
	fi
}

validate_storage_ca_file() {
	[[ -n "$STORAGE_CA_FILE" ]] || return 0
	[[ "$STORAGE_CA_FILE" != *[[:cntrl:]]* ]] || fail '--storage-ca-file must not contain control characters.'
	[[ "$STORAGE_CA_FILE" == /* && -f "$STORAGE_CA_FILE" && ! -L "$STORAGE_CA_FILE" && -r "$STORAGE_CA_FILE" ]] || fail '--storage-ca-file must be an existing readable absolute PEM file, not a symbolic link.'
	if is_test_mode; then return 0; fi
	[[ "$(stat -c '%u' -- "$STORAGE_CA_FILE")" == 0 ]] || fail '--storage-ca-file must be owned by root.'
	(( (8#$(stat -c '%a' -- "$STORAGE_CA_FILE") & 8#022) == 0 )) || fail '--storage-ca-file must not be group- or world-writable.'
}

verify_pinned_checksum() {
	local archive="$1" expected="$2" filename
	filename="$(basename -- "$archive")"
	(
		cd -- "$(dirname -- "$archive")"
		printf '%s  %s\n' "$expected" "$filename" | sha256sum --check --status -
	)
}

verified_tree_digest() {
	local root="$1" entry owner mode target expected_owner=0
	if is_test_mode; then expected_owner="$(id -u)"; fi
	(
		# Keep format=1 compatible with existing C-locale provenance. LANG alone
		# cannot override inherited LC_ALL/LC_COLLATE; sorting and serialization
		# must use the same locale when recording and verifying the tree.
		export LC_ALL=C
		cd -- "$root" || return 1
		[[ -d runtime && -d bin && -d app && ! -L runtime && ! -L bin && ! -L app ]] || return 1
		while IFS= read -r -d '' entry; do
			[[ ! "$entry" =~ [[:cntrl:]] ]] || return 1
			owner="$(stat -c '%u' -- "$entry")"; [[ "$owner" == "$expected_owner" ]] || return 1
			if [[ -L "$entry" ]]; then
				target="$(realpath -e -- "$entry")" || return 1
				[[ "$target" == "$root/runtime/"* || "$target" == "$root/bin/"* || "$target" == "$root/app/"* ]] || return 1
				printf 'link %s %s\n' "$entry" "$(readlink -- "$entry")"
			elif [[ -d "$entry" || -f "$entry" ]]; then
				mode="$(stat -c '%a' -- "$entry")"
				(( (8#$mode & 0022) == 0 )) || return 1
				if [[ -d "$entry" ]]; then (( (8#$mode & 0005) == 0005 )) || return 1; fi
				printf 'mode %s %s\n' "$mode" "$entry"
				if [[ -f "$entry" ]]; then sha256sum -- "$entry"; fi
			else return 1; fi
		done < <(find runtime bin app -print0 | sort -z)
	) | sha256sum | cut -d ' ' -f 1
}

normalize_staged_install_permissions() {
	# mktemp deliberately creates the staging root as 0700.  Removing write
	# access alone preserves that mode and makes the moved install
	# inaccessible to the unprivileged agent.  Make every directory traversable
	# and readable, keep existing executable bits on binaries, and remove all
	# group/other write access before the tree becomes live.
	if ! is_test_mode; then
		chown -R root:root -- "$STAGE_ROOT"
	fi
	chmod -R a+rX,u+w,go-w -- "$STAGE_ROOT"
}

escape_environment_value() {
	local value="$1"
	value="${value//\\/\\\\}"
	value="${value//\"/\\\"}"
	printf '%s' "$value"
}

write_config() {
	local roots temporary
	roots="$(join_allowed_roots)"
	create_directory 0755 "$(dirname -- "$CONFIG_FILE")"
	temporary="${CONFIG_FILE}.tmp.$$"
	(
		umask 077
		{
			printf 'PLUTON_SERVER_URL="%s"\n' "$(escape_environment_value "$SERVER_URL")"
			printf 'PLUTON_AGENT_DATA_DIR="%s"\n' "$(escape_environment_value "$STATE_DIR")"
			printf 'PLUTON_AGENT_BIN_DIR="%s"\n' "$(escape_environment_value "$BIN_DIR")"
			printf 'PLUTON_AGENT_ALLOWED_ROOTS="%s"\n' "$(escape_environment_value "$roots")"
			printf 'ALLOW_INSECURE_HTTP="%s"\n' "$ALLOW_INSECURE_HTTP"
			if [[ -n "$CA_FILE" ]]; then
				printf 'PLUTON_AGENT_CA_FILE="%s"\n' "$(escape_environment_value "$CA_FILE")"
			fi
			if [[ -n "$STORAGE_CA_FILE" ]]; then
				printf 'PLUTON_AGENT_STORAGE_CA_FILE="%s"\n' "$(escape_environment_value "$STORAGE_CA_FILE")"
			fi
		} > "$temporary"
	)
	if ! is_test_mode; then
		chmod 0600 -- "$temporary"
		chown root:root -- "$temporary"
	fi
	mv -- "$temporary" "$CONFIG_FILE"
}

agent_command_arguments() {
	local mode="$1"
	local roots
	roots="$(join_allowed_roots)"
	AGENT_COMMAND=("$mode" --server "$SERVER_URL" --data-dir "$STATE_DIR" --bin-dir "$BIN_DIR" --allowed-roots "$roots")
	if [[ "$ALLOW_INSECURE_HTTP" == 'true' ]]; then AGENT_COMMAND+=(--allow-insecure-http); fi
	if [[ -n "$CA_FILE" ]]; then AGENT_COMMAND+=(--ca-file "$CA_FILE"); fi
}

confirm_destructive_action() {
	local action_label="$1" confirmation
	if [[ "$FORCE" == 'true' ]]; then return; fi
	[[ -r /dev/tty ]] || fail "$action_label requires an interactive confirmation or --force."
	printf 'Type %s to continue: ' "$action_label" > /dev/tty
	IFS= read -r confirmation < /dev/tty
	[[ "$confirmation" == "$action_label" ]] || fail "$action_label was not confirmed."
}

read_enrollment_token() {
	local token
	if [[ -n "$ENROLLMENT_TOKEN" ]]; then
		token="$ENROLLMENT_TOKEN"
	elif [[ "$TOKEN_STDIN" == 'true' ]]; then
		IFS= read -r token || true
	else
		[[ -r /dev/tty ]] || fail 'No interactive terminal is available. Use --token-stdin for automation.'
		printf 'Enrollment token: ' > /dev/tty
		IFS= read -r -s token < /dev/tty
		printf '\n' > /dev/tty
	fi
	[[ -n "$token" && "$token" != *[[:space:]]* ]] || fail 'A non-empty enrollment token is required.'
	printf '%s' "$token"
}

verify_control_plane() {
	if is_test_mode; then
		[[ "${PLUTON_AGENT_TEST_CONTROL_PLANE_FAIL:-0}" != '1' ]] || fail 'Test control-plane validation failure.'
		return
	fi
	agent_command_arguments 'check'
	runuser -u "$AGENT_USER" -- "$RUNTIME_DIR/bin/node" "$APP_DIR/dist/index.js" "${AGENT_COMMAND[@]}"
}

validate_installed_runtime_access() {
	# Validate the complete private data-plane toolchain as the service account
	# before enrollment or control-plane checks invoke the runtime themselves.
	# This catches parent-directory and executable-bit regressions while the
	# transaction is still protected by the rollback trap.
	if is_test_mode; then
		"$RUNTIME_DIR/bin/node" -v >/dev/null || fail 'The staged private Node runtime could not be executed.'
		"$BIN_DIR/restic" version >/dev/null || fail 'The staged private Restic binary could not be executed.'
		"$BIN_DIR/rclone" version >/dev/null || fail 'The staged private Rclone binary could not be executed.'
		return
	fi
	runuser -u "$AGENT_USER" -- "$RUNTIME_DIR/bin/node" -v >/dev/null || fail 'The pluton-agent account cannot execute the private Node runtime.'
	runuser -u "$AGENT_USER" -- "$BIN_DIR/restic" version >/dev/null || fail 'The pluton-agent account cannot execute the private Restic binary.'
	runuser -u "$AGENT_USER" -- "$BIN_DIR/rclone" version >/dev/null || fail 'The pluton-agent account cannot execute the private Rclone binary.'
}

# --- End of the shared functions. ---

parse_arguments() {
	case "${1:-}" in
		status|upgrade|uninstall) ACTION="$1"; shift ;;
		rollback)
			[[ "${2:-}" =~ ^[0-9]{14}-[a-f0-9]{12}-[a-f0-9]{12}$ ]] || fail 'rollback requires the exact upgrade ID.'
			ACTION='rollback'
			ROLLBACK_ID="$2"
			shift 2
			;;
		--help|-h) usage; exit 0 ;;
		*) ACTION='install' ;;
	esac
	local actions
	while (($#)); do
		case "$1" in
			--package|--sha256) actions='install upgrade rollback' ;;
			--check) actions='install upgrade' ;;
			--purge|--force) actions='uninstall' ;;
			--server|--allowed-root|--ca-file|--storage-ca-file|--allow-insecure-http|--token-stdin|--without-apparmor) actions='install' ;;
			*) fail "Unknown option: $1" ;;
		esac
		[[ " $actions " == *" $ACTION "* ]] || fail "$1 is not valid with $ACTION."
		case "$1" in
			--package|--sha256|--server|--allowed-root|--ca-file|--storage-ca-file)
				[[ $# -ge 2 && -n "$2" ]] || fail "$1 requires a value."
				;;
		esac
		case "$1" in
			--package) PACKAGE_FILE="$2"; shift ;;
			--sha256) PACKAGE_SHA256="$2"; shift ;;
			--server) SERVER_URL="$2"; shift ;;
			--allowed-root) REQUESTED_ROOTS+=("$2"); shift ;;
			--ca-file) CA_FILE="$2"; shift ;;
			--storage-ca-file) STORAGE_CA_FILE="$2"; shift ;;
			--check) CHECK='true' ;;
			--purge) PURGE='true' ;;
			--force) FORCE='true' ;;
			--allow-insecure-http) ALLOW_INSECURE_HTTP='true' ;;
			--token-stdin) TOKEN_STDIN='true' ;;
			--without-apparmor) CONFINEMENT='--without-apparmor' ;;
		esac
		shift
	done
	case "$ACTION" in
		install|upgrade|rollback)
			[[ -n "$PACKAGE_FILE" && -n "$PACKAGE_SHA256" ]] || fail "$ACTION requires --package and --sha256."
			[[ "$PACKAGE_SHA256" =~ ^[a-f0-9]{64}$ ]] || fail '--sha256 must be 64 lowercase hexadecimal characters.'
			[[ -f "$PACKAGE_FILE" && -r "$PACKAGE_FILE" ]] || fail "Package file not found: $PACKAGE_FILE"
			;;
	esac
}

validate_platform() {
	[[ -r /etc/os-release ]] || fail 'Could not identify the operating system.'
	# shellcheck disable=SC1091
	. /etc/os-release
	[[ "${ID:-}:${VERSION_ID:-}" == 'ubuntu:14.04' ]] || fail 'This package is for Ubuntu 14.04 only. Use install-agent.sh on supported current systems.'
	[[ "$(uname -m)" == 'x86_64' ]] || fail 'Unsupported architecture. This package supports x86_64 only.'
	local command
	for command in awk cat chmod chown cp cut df find getent grep groupadd gzip id initctl install ln mkdir mktemp mv pgrep ps readlink rm rmdir sed sha256sum sleep sort start-stop-daemon stat tar tr uname useradd; do
		command -v "$command" >/dev/null 2>&1 || fail "Required utility is unavailable: $command"
	done
	[[ "$(initctl version 2>/dev/null)" == 'init (upstart '* ]] || fail 'Upstart must be the active init system on this host.'
}

validate_apparmor() {
	if [[ "$CONFINEMENT" == '--without-apparmor' ]]; then
		log 'WARNING: --without-apparmor: the Agent will be limited by the permissions of its account only.'
		return
	fi
	[[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == 'Y' && -x /sbin/apparmor_parser && -d /etc/apparmor.d ]] ||
		fail 'AppArmor is not active on this host. Install and enable the apparmor package, or read docs/UBUNTU_1404.md about --without-apparmor.'
	[[ ! -e "$PROFILE_LINK" && ! -L "$PROFILE_LINK" ]] || fail "An AppArmor profile already exists and requires review: $PROFILE_LINK"
}

validate_fresh_install() {
	local pathname
	for pathname in "$INSTALL_ROOT" "$CONFIG_FILE" "$STATE_DIR" "$JOB_FILE" "${JOB_FILE%.conf}.override" /etc/init.d/pluton-agent; do
		[[ ! -e "$pathname" && ! -L "$pathname" ]] ||
			fail "Fresh installation only; this already exists: $pathname. Use \"status\", \"upgrade\" or \"uninstall\" for an installed Agent. Never automatically retry enrollment."
	done
	if initctl status "$SERVICE_NAME" >/dev/null 2>&1; then fail 'A pluton-agent Upstart job is already loaded and requires review.'; fi
}

validate_free_space() {
	local available
	available="$(df -Pk -- "$INSTALL_PARENT" | awk 'NR == 2 { print $4 }')"
	((available >= 1024 * 1024)) || fail "At least 1 GiB of free space is required in $INSTALL_PARENT."
}

preflight_install() {
	validate_platform
	validate_fresh_install
	validate_server_url
	# bash 4.3 treats an empty array as unset, which the shared function does not expect.
	set +u
	validate_allowed_roots
	set -u
	if [[ -n "$CA_FILE" ]]; then
		[[ "$CA_FILE" == /* && -f "$CA_FILE" && -r "$CA_FILE" ]] || fail '--ca-file must be an existing readable absolute PEM file.'
	fi
	validate_storage_ca_file
	validate_apparmor
	validate_free_space
}

# Everything with the user ID of the account counts as part of the Agent.
validate_account_is_unused() {
	local uid
	uid="$(id -u "$AGENT_USER")"
	if pgrep -U "$uid" >/dev/null; then
		fail "Other processes already run with user ID $uid, which this host gave to $AGENT_USER; a container may use the same ID. Read \"Requirements\" in docs/UBUNTU_1404.md to choose a free ID."
	fi
}

cleanup_stage() {
	local exit_status="$?"
	if [[ -n "$STAGE_ROOT" && -d "$STAGE_ROOT" ]]; then rm -rf -- "$STAGE_ROOT"; fi
	if [[ "$exit_status" -ne 0 && "$ACTION" == 'install' && -e "$STATE_DIR" ]]; then
		log 'The installation did not finish and the files created so far were kept.'
		log 'Check in the Pluton UI whether this device was enrolled, and revoke it there if so.'
		log 'Then remove the partial installation with "uninstall --purge" and install again with a new token.'
	fi
	return "$exit_status"
}

# The copy that is verified is the copy that is extracted.
unpack_verified_package() {
	mkdir -p -- "$INSTALL_PARENT"
	STAGE_ROOT="$(mktemp -d "$INSTALL_PARENT/.pluton-agent-stage.XXXXXX")"
	trap cleanup_stage EXIT
	mkdir -m 0700 -- "$STAGE_ROOT/.work"
	cp -- "$PACKAGE_FILE" "$STAGE_ROOT/.work/package.tar.gz"
	verify_pinned_checksum "$STAGE_ROOT/.work/package.tar.gz" "$PACKAGE_SHA256" || fail 'Package checksum verification failed; nothing was extracted or changed.'
	tar -xzf "$STAGE_ROOT/.work/package.tar.gz" -C "$STAGE_ROOT/.work" --no-same-owner
	rm -f -- "$STAGE_ROOT/.work/package.tar.gz"
	PACKAGE_DIR="$STAGE_ROOT/.work/$PACKAGE_NAME"
	grep -Fx "$MARKER" "$PACKAGE_DIR/PACKAGE" >/dev/null || fail 'This is not a Pluton Agent package for Ubuntu 14.04.'
}

# Content of .verified-install; the upgrade code uses the same function.
installation_record() {
	local package="$1" checksum="$2" root="$3" digest
	digest="$(verified_tree_digest "$root")" || fail 'The installation failed ownership/mode/integrity validation.'
	cat -- "$package/PACKAGE"
	printf 'package=%s\ntree=%s\n' "$checksum" "$digest"
}

activate_package() {
	mv -- "$PACKAGE_DIR/runtime" "$PACKAGE_DIR/app" "$PACKAGE_DIR/bin" "$STAGE_ROOT/"
	normalize_staged_install_permissions
	installation_record "$PACKAGE_DIR" "$PACKAGE_SHA256" "$STAGE_ROOT" > "$STAGE_ROOT/.verified-install"
	chmod 0644 -- "$STAGE_ROOT/.verified-install"
	rm -rf -- "$STAGE_ROOT/.work"
	mv -T --no-clobber -- "$STAGE_ROOT" "$INSTALL_ROOT"
	[[ ! -d "$STAGE_ROOT" ]] || fail 'Agent application appeared during activation; existing installation was preserved.'
	STAGE_ROOT=''
}

job_text() {
	cat <<EOF
# Written by install-agent-ubuntu1404.sh. Upgrades require this exact text.
description "Pluton remote agent"

start on runlevel [2345]
stop on runlevel [!2345]

respawn
normal exit 0 HUP INT PIPE TERM
kill timeout 90
umask 077
console log

exec $RUNTIME_DIR/libexec/agent-service $1
post-stop exec $RUNTIME_DIR/libexec/agent-service --post-stop
EOF
}

running_process() {
	local status
	status="$(initctl status "$SERVICE_NAME" 2>/dev/null)" || return 1
	[[ "$status" == "$SERVICE_NAME start/running, process "* ]] || return 1
	printf '%s' "${status##* }"
}

# Upstart reports "running" while the start script still prepares the process.
agent_is_ready() {
	local process="$1" expected='unconfined'
	if grep -Fx "exec $RUNTIME_DIR/libexec/agent-service --apparmor" "$JOB_FILE" >/dev/null; then expected='pluton-agent (enforce)'; fi
	[[ "$(tr '\0' ' ' < "/proc/$process/cmdline" 2>/dev/null)" == *"/runtime/libexec/node $APP_DIR/dist/index.js run " ]] &&
		[[ "$(cat "/proc/$process/attr/current" 2>/dev/null)" == "$expected" ]]
}

start_service() {
	if [[ "$CONFINEMENT" == '--apparmor' ]]; then ln -s -- "$PROFILE_FILE" "$PROFILE_LINK"; fi
	job_text "$CONFINEMENT" > "$JOB_FILE"
	chmod 0644 -- "$JOB_FILE"
	initctl reload-configuration
	initctl start "$SERVICE_NAME" >/dev/null || fail "The Upstart job did not start. Inspect: $LOG_FILE"
	local process attempt
	process="$(running_process)" || fail "The Agent stopped immediately. Inspect: $LOG_FILE"
	for attempt in {1..20}; do
		if agent_is_ready "$process"; then break; fi
		sleep 1
	done
	sleep 3
	[[ "$(running_process)" == "$process" ]] && agent_is_ready "$process" || fail "The Agent did not keep running. Inspect: $LOG_FILE"
}

enroll() {
	local token
	token="$(read_enrollment_token)"
	agent_command_arguments 'enroll'
	AGENT_COMMAND+=(--token-stdin)
	printf '%s\n' "$token" | runuser -u "$AGENT_USER" -- "$RUNTIME_DIR/bin/node" "$APP_DIR/dist/index.js" "${AGENT_COMMAND[@]}"
	unset token
	[[ -f "$STATE_DIR/identity.json" ]] || fail 'Enrollment did not create an agent identity.'
}

install_agent() {
	preflight_install
	if [[ "$CHECK" == 'true' ]]; then
		printf '%s  %s\n' "$PACKAGE_SHA256" "$PACKAGE_FILE" | sha256sum --check --status - || fail 'Package checksum verification failed.'
		log 'PASS: Ubuntu 14.04 x86_64, Upstart, AppArmor choice, utilities, free space, canonical roots, no existing installation, package checksum.'
		log 'Not checked: access of the pluton-agent account to the roots, the server connection and enrollment. Nothing was changed or sent.'
		return
	fi
	unpack_verified_package
	ensure_agent_account
	validate_account_is_unused
	validate_agent_access_to_roots
	validate_fresh_install
	create_agent_state
	activate_package
	validate_installed_runtime_access
	write_config
	enroll
	verify_control_plane
	start_service
	log "Installation complete. Status: sudo bash $0 status. Log: $LOG_FILE"
}

require_installed() {
	[[ -d "$INSTALL_ROOT" && ! -L "$INSTALL_ROOT" && "$(stat -c '%u' -- "$INSTALL_ROOT")" == 0 &&
	   -f "$PROVENANCE" && ! -L "$PROVENANCE" && "$(stat -c '%u:%a' -- "$PROVENANCE")" == '0:644' ]] &&
		grep -Fx "$MARKER" "$PROVENANCE" >/dev/null ||
		fail 'No Agent installed from the Ubuntu 14.04 package was found.'
}

tree_is_unchanged() {
	local digest
	digest="$(verified_tree_digest "$INSTALL_ROOT")" && grep -Fx "tree=$digest" "$PROVENANCE" >/dev/null
}

interrupted_upgrade() {
	local id
	[[ -e "$INSTALL_ROOT/.upgrade-lock" ]] || return 1
	id="$(sed -n 's/.*"id":"\([0-9a-f-]*\)".*/\1/p' "$INSTALL_ROOT/.upgrade-lock/owner.json" 2>/dev/null)" || true
	printf '%s' "${id:-unknown-id}"
}

# The Agent keeps this file for the time of one operation. After a crash or power loss
# it stays and, by design, blocks the Agent until an operator has looked. Its process
# ID may belong to another process by then, but only to one that started later.
operation_was_interrupted() {
	local owner written running
	written="$(stat -c '%Y' -- "$STATE_DIR/source-access-activity.json" 2>/dev/null)" || return 1
	owner="$(sed -n 's/.*"pid":\([0-9]*\).*/\1/p' "$STATE_DIR/source-access-activity.json" 2>/dev/null)" || return 1
	written=$(($(date +%s) - written))
	running="$(ps -o etimes= -p "${owner:-0}" 2>/dev/null)" || running=0
	((written > running + 5))
}

show_status() {
	require_installed
	local result=0 process confinement upgrade
	grep -E '^(version|commit|package|node|restic|rclone|libc6)=' "$PROVENANCE"
	if tree_is_unchanged; then
		log 'Installed files: unchanged since installation or upgrade.'
	else
		log 'Installed files: DIFFERENT from the installation record.'
		result=3
	fi
	log "Upstart: $(initctl status "$SERVICE_NAME" 2>&1)"
	if process="$(running_process)"; then
		confinement="$(cat "/proc/$process/attr/current" 2>/dev/null)" || confinement='unknown'
		log "AppArmor: $confinement"
		if ! agent_is_ready "$process"; then
			log 'The running process or its AppArmor profile is not the expected one.'
			result=3
		fi
	else result=3; fi
	if upgrade="$(interrupted_upgrade)"; then
		log "Interrupted upgrade or rollback: $upgrade. The Agent does no work until \"rollback\" with this ID has finished."
		result=3
	elif operation_was_interrupted; then
		log "BLOCKED: an operation was interrupted and left $STATE_DIR/source-access-activity.json. See \"After a crash\" in docs/UBUNTU_1404.md."
		result=3
	fi
	log "Log: $LOG_FILE"
	return "$result"
}

change_version() {
	require_installed
	local mode="$ACTION" variant='--without-apparmor' upgrade
	if [[ "$CHECK" == 'true' ]]; then mode='check'; fi
	if grep -Fx "exec $RUNTIME_DIR/libexec/agent-service --apparmor" "$JOB_FILE" >/dev/null 2>&1; then variant='--apparmor'; fi
	[[ -f "$JOB_FILE" && "$(<"$JOB_FILE")" == "$(job_text "$variant")" ]] || fail "$JOB_FILE differs from the text this installer wrote and requires review."
	if [[ "$ACTION" == 'upgrade' ]]; then
		if upgrade="$(interrupted_upgrade)"; then fail "An upgrade or rollback was interrupted. Finish it first with \"rollback $upgrade\"; nothing was changed."; fi
		tree_is_unchanged || fail 'The installed files differ from the installation record and require review; nothing was changed.'
		if grep -Fx "package=$PACKAGE_SHA256" "$PROVENANCE" >/dev/null; then
			log 'This package is already installed; nothing was changed.'
			return
		fi
	fi
	unpack_verified_package
	env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C \
		"$PACKAGE_DIR/runtime/bin/node" "$PACKAGE_DIR/installers/ubuntu-14.04/upgrade-ubuntu1404.cjs" \
		"$mode" "$PACKAGE_DIR" "$PACKAGE_SHA256" ${ROLLBACK_ID:+"$ROLLBACK_ID"}
}

uninstall_agent() {
	if [[ "$PURGE" == 'true' && ! -e "$INSTALL_ROOT" && ! -L "$INSTALL_ROOT" && ! -e "$JOB_FILE" ]]; then
		# Left by an earlier uninstall without --purge, or by a failed installation.
		[[ -e "$STATE_DIR" || -e "$CONFIG_FILE" ]] || fail 'No Agent installation or state was found.'
	else require_installed; fi
	if [[ "$PURGE" == 'true' ]]; then confirm_destructive_action 'PURGE'; fi
	if [[ -e "$JOB_FILE" ]]; then
		# Also stops a job that is only waiting for its next start.
		if [[ "$(initctl status "$SERVICE_NAME" 2>&1)" != "$SERVICE_NAME stop/waiting" ]]; then initctl stop "$SERVICE_NAME" >/dev/null || true; fi
		[[ "$(initctl status "$SERVICE_NAME" 2>&1)" == "$SERVICE_NAME stop/waiting" ]] || fail 'The Agent did not stop; nothing was removed. Try again.'
		rm -f -- "$JOB_FILE"
		initctl reload-configuration
	fi
	if [[ "$(readlink -- "$PROFILE_LINK" || true)" == "$PROFILE_FILE" ]]; then
		apparmor_parser --remove "$PROFILE_FILE" || log 'The AppArmor profile was not loaded.'
		rm -f -- "$PROFILE_LINK"
	fi
	rm -rf -- "$INSTALL_ROOT"
	if [[ "$PURGE" == 'true' ]]; then
		rm -rf -- "$STATE_DIR"
		rm -f -- "$CONFIG_FILE"
		log 'Agent application, configuration, and local identity were removed. No server-side device was revoked.'
	else
		log "Agent application was removed. The identity remains at $STATE_DIR/identity.json and no server-side device was revoked."
	fi
	if [[ -e "$UPGRADE_BACKUPS" ]]; then log "Copies kept by earlier upgrades remain in $UPGRADE_BACKUPS."; fi
}

main() {
	umask 022
	parse_arguments "$@"
	require_root
	if [[ "$ACTION" != 'install' ]]; then validate_platform; fi
	case "$ACTION" in
		install) install_agent ;;
		status) show_status ;;
		upgrade|rollback) change_version ;;
		uninstall) uninstall_agent ;;
	esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	main "$@"
fi
