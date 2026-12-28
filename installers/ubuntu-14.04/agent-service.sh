#!/bin/bash
# Started as root by the Upstart job /etc/init/pluton-agent.conf. It reads the
# protected configuration, drops to the unprivileged account, enters the AppArmor
# profile and becomes the Agent, always with the process ID that Upstart watches.
set -euo pipefail

readonly AGENT_USER='pluton-agent'
readonly CONFIG_FILE='/etc/pluton-agent.env'
readonly INSTALL_ROOT='/opt/pluton-agent'
readonly STATE_DIR='/var/lib/pluton-agent'
readonly PROFILE='pluton-agent'
readonly RESTART_DELAY=10

fail() {
	printf 'pluton-agent service: %s\n' "$*" >&2
	exit 78
}

declare -a ENVIRONMENT=()

# Literal KEY=value lines only, the format the installer writes. The file is never
# evaluated by a shell; the upgrade code applies the same rules (parseEnvironment).
read_configuration() {
	local line key value rest plain seen=' '
	local entry='^([A-Z][A-Z0-9_]*)=(.*)$' quoted='^"(([^"\\]|\\["\\])*)"$'
	[[ -f "$CONFIG_FILE" && ! -L "$CONFIG_FILE" && "$(stat -c '%u:%a' -- "$CONFIG_FILE")" == '0:600' ]] ||
		fail "$CONFIG_FILE must be a regular file owned by root with mode 0600."
	while IFS= read -r line || [[ -n "$line" ]]; do
		line="${line#"${line%%[![:space:]]*}"}"
		line="${line%"${line##*[![:space:]]}"}"
		if [[ -z "$line" || "$line" == '#'* ]]; then continue; fi
		[[ "$line" =~ $entry ]] || fail "$CONFIG_FILE contains an unsupported line."
		key="${BASH_REMATCH[1]}"
		value="${BASH_REMATCH[2]}"
		[[ "$key" == PLUTON_* || "$key" == ALLOW_INSECURE_HTTP ]] || fail "$CONFIG_FILE contains an unsupported setting: $key"
		[[ "$seen" != *" $key "* ]] || fail "$CONFIG_FILE repeats $key."
		seen+="$key "
		if [[ "$value" == '"'* ]]; then
			[[ "$value" =~ $quoted ]] || fail "$CONFIG_FILE has unsupported quoting for $key."
			rest="${BASH_REMATCH[1]}"
			plain=''
			while [[ "$rest" == *\\* ]]; do
				plain+="${rest%%\\*}"
				rest="${rest#*\\}"
				plain+="${rest:0:1}"
				rest="${rest:1}"
			done
			value="$plain$rest"
		else
			[[ "$value" != *[[:space:]\'\"\\]* ]] || fail "$CONFIG_FILE has unsupported quoting for $key."
		fi
		ENVIRONMENT+=("$key=$value")
	done < "$CONFIG_FILE"
	((${#ENVIRONMENT[@]} > 0)) || fail "$CONFIG_FILE contains no settings."
}

run_agent() {
	local -a command=("$INSTALL_ROOT/runtime/bin/node" "$INSTALL_ROOT/app/dist/index.js" run)
	read_configuration
	umask 077
	if [[ "$1" == '--apparmor' ]]; then
		/sbin/apparmor_parser --replace --skip-cache "$INSTALL_ROOT/runtime/apparmor/$PROFILE" ||
			fail 'The AppArmor profile could not be loaded; the Agent was not started.'
		# The unprivileged shell asks for the profile on its next exec. Without that
		# profile the kernel refuses the exec, so the Agent never runs unconfined.
		command=(/bin/sh -c 'printf "exec %s" "$0" > /proc/self/attr/exec && exec "$@"' "$PROFILE" "${command[@]}")
	fi
	# start-stop-daemon only changes the account here (initgroups, setgid, setuid)
	# and then executes the command in this same process.
	exec /usr/bin/env -i \
		PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
		HOME="$STATE_DIR" USER="$AGENT_USER" LOGNAME="$AGENT_USER" SHELL=/usr/sbin/nologin \
		"${ENVIRONMENT[@]}" \
		/sbin/start-stop-daemon --start --quiet --pidfile /nonexistent/pluton-agent.pid \
		--chuid "$AGENT_USER:$AGENT_USER" --chdir / --startas "${command[0]}" -- "${command[@]:1}"
}

# Processes of the account on this host. A container may use the same numeric user ID
# for something else (999 is common for databases); its processes have another PID
# namespace and are never touched.
agent_processes() {
	local process namespace
	namespace="$(readlink /proc/self/ns/pid)"
	for process in $(/usr/bin/pgrep -U "$AGENT_USER"); do
		if [[ "$(readlink "/proc/$process/ns/pid" 2>/dev/null)" == "$namespace" ]]; then printf '%s\n' "$process"; fi
	done
}

signal_agent_processes() {
	local process result=1
	for process in $(agent_processes); do
		kill "-$1" "$process" 2>/dev/null || true
		result=0
	done
	return "$result"
}

# Upstart has no cgroup to stop. The Agent stops its own children; anything it
# could not stop (for example after SIGKILL) is ended here by account.
end_leftover_processes() {
	local attempt
	signal_agent_processes TERM || return 0
	for attempt in 1 2 3 4 5 6 7 8 9 10; do
		sleep 1
		[[ -n "$(agent_processes)" ]] || return 0
	done
	signal_agent_processes KILL || true
}

# Same pause as RestartSec in the systemd unit. "stop" ends the pause early.
wait_before_respawn() {
	local second
	for ((second = 0; second < RESTART_DELAY; second++)); do
		[[ "$(/sbin/initctl status pluton-agent)" == *' start/'* ]] || return 0
		sleep 1
	done
}

case "${1:-}" in
	--apparmor|--without-apparmor) run_agent "$1" ;;
	--post-stop)
		end_leftover_processes
		wait_before_respawn
		;;
	*) fail 'This program is started by the pluton-agent Upstart job.' ;;
esac
