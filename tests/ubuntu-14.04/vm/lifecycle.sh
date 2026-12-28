#!/bin/bash
# One phase of the real life cycle inside a booted, disposable Ubuntu 14.04 virtual
# machine. Started by run.sh in the same order as the functions below.
# Packages: /root/packages/current (installed), next (upgrade), broken (cannot run).
set -Eeuo pipefail
[[ -f /opt/pluton-disposable-ubuntu-1404-vm && $EUID == 0 && "$(initctl version)" == 'init (upstart '* ]] || exit 90
trap 'printf "FAIL line %s: %s\n" "$LINENO" "$BASH_COMMAND"' ERR

readonly JOB='pluton-agent' ROOT='/opt/pluton-agent' STATE='/var/lib/pluton-agent' CONFIG='/etc/pluton-agent.env'
readonly LOG='/var/log/upstart/pluton-agent.log' FENCE="$STATE/source-access-activity.json"
readonly CA='/usr/local/share/pluton-test-ca.pem' SERVER='https://pluton.example.internal:18443'
installer=(bash /root/packages/current/install-agent-ubuntu1404.sh)

pass() { printf 'PASS %s\n' "$*"; }
package() {
	local file
	file="$(ls "/root/packages/$1/"*.tar.gz)"
	PACKAGE=(--package "$file" --sha256 "$(sha256sum "$file" | cut -d ' ' -f 1)")
}
connection=(--server "$SERVER" --allowed-root /srv/app-01 --ca-file "$CA")
# refused <expected text> <command...>: must fail for exactly this reason.
refused() {
	local text="$1" output
	shift
	if output="$("$@" 2>&1 < /dev/null)"; then printf 'FAIL accepted: %s\n' "$*"; return 1; fi
	grep -F -- "$text" <<< "$output" >/dev/null || { printf 'FAIL other reason: %s\n%s\n' "$*" "$output"; return 1; }
}
nothing_installed() {
	local pathname
	for pathname in "$ROOT" "$CONFIG" "$STATE" /etc/init/pluton-agent.conf /etc/apparmor.d/pluton-agent /opt/.pluton-agent-stage.*; do
		[[ ! -e "$pathname" && ! -L "$pathname" ]]
	done
}
main_process() { initctl status "$JOB" | sed -n 's/^pluton-agent start\/running, process //p'; }
# Waits until the job runs the Agent itself with another process ID than $1.
wait_for_agent() {
	local second process
	for second in {1..60}; do
		process="$(main_process)"
		if [[ -n "$process" && "$process" != "$1" ]] && grep -qa 'dist/index.js' "/proc/$process/cmdline" 2>/dev/null; then return; fi
		sleep 1
	done
	initctl status "$JOB"
	return 1
}
# Between two requests; see "After a crash" in docs/UBUNTU_1404.md.
wait_until_idle() { while [[ -e "$FENCE" ]]; do sleep 0.1; done; }
as_agent() { start-stop-daemon --start --quiet --pidfile /nonexistent/x --chuid pluton-agent --startas "$@"; }
# Prints the process ID of a program with the user ID of the Agent in another PID
# namespace, as in a container.
container_process() {
	python3 - "$(id -u pluton-agent)" <<'EOF'
import ctypes, os, sys
assert ctypes.CDLL(None).unshare(0x20000000) == 0  # CLONE_NEWPID
child = os.fork()
if child:
    print(child)
    sys.exit()
os.setsid()
null = os.open("/dev/null", os.O_RDWR)
for descriptor in 0, 1, 2:
    os.dup2(null, descriptor)
os.setuid(int(sys.argv[1]))
os.execv("/usr/bin/tail", ["tail", "-f", "/dev/null"])
EOF
}
installed_version() { sed -n 's/^version=//p' "$ROOT/.verified-install"; }
preserved() { sha256sum "$CONFIG" /etc/init/pluton-agent.conf; python3 -c 'import json; print(sorted((k, v) for k, v in json.load(open("/var/lib/pluton-agent/identity.json")).items() if k != "completedCommands"))'; }

phase_errors() {
	package current
	"${installer[@]}" --check "${PACKAGE[@]}" "${connection[@]}" > /dev/null
	nothing_installed
	pass 'preflight on a clean host changes nothing'
	local wrong
	wrong="$(printf 'a%.0s' {1..64})"
	refused 'Package checksum verification failed.' "${installer[@]}" --check --package "${PACKAGE[1]}" --sha256 "$wrong" "${connection[@]}"
	refused 'nothing was extracted or changed' "${installer[@]}" --package "${PACKAGE[1]}" --sha256 "$wrong" "${connection[@]}"
	refused 'Allowed root does not exist' "${installer[@]}" "${PACKAGE[@]}" --server "$SERVER" --allowed-root /srv/missing
	refused 'HTTP requires --allow-insecure-http' "${installer[@]}" "${PACKAGE[@]}" --server http://pluton.example.internal --allowed-root /srv/app-01
	refused 'is not valid with install' "${installer[@]}" "${PACKAGE[@]}" "${connection[@]}" --purge
	install -m 0644 "${installer[1]}" /tmp/installer.sh
	refused 'Run this installer with sudo or as root' su -s /bin/bash nobody -c 'bash /tmp/installer.sh status'
	refused 'No Agent installed' "${installer[@]}" status
	refused 'No Agent installed' "${installer[@]}" upgrade "${PACKAGE[@]}"
	refused 'cannot traverse allowed root' "${installer[@]}" "${PACKAGE[@]}" --server "$SERVER" --allowed-root /srv/private --ca-file "$CA" --token-stdin
	nothing_installed
	pass 'wrong checksum, missing or unreadable root, plain HTTP and wrong options are refused without a trace'
	local other
	other="$(container_process)"
	refused 'Other processes already run with user ID' "${installer[@]}" "${PACKAGE[@]}" "${connection[@]}" --token-stdin
	kill -KILL "$other"
	nothing_installed
	pass 'a user ID that a container already uses is refused'
}

phase_install() {
	package current
	"${installer[@]}" "${PACKAGE[@]}" "${connection[@]}" "$@" --token-stdin <<< 'synthetic-enrollment-token-01'
	"${installer[@]}" status
	[[ "$(stat -c '%U:%a' "$CONFIG")" == root:600 && "$(stat -c '%U:%a' "$STATE")" == pluton-agent:700 && "$(stat -c '%U:%a' "$STATE/identity.json")" == pluton-agent:600 ]]
	refused 'Fresh installation only' "${installer[@]}" "${PACKAGE[@]}" "${connection[@]}"
	pass 'install, enrollment and signed heartbeat; a second installation is refused'
}

phase_service() {
	local process other
	process="$(main_process)"
	grep -E '^CapEff:\s+0+$' "/proc/$process/status" >/dev/null
	[[ "$(stat -c %U "/proc/$process")" == pluton-agent ]]
	if tr '\0' '\n' < "/proc/$process/environ" | grep -E '^(LD_|UPSTART)'; then return 1; fi
	pass 'the Agent runs unprivileged, with a clean environment, as the process Upstart watches'

	# shellcheck disable=SC2016
	as_agent /bin/sh -- -c 'printf "exec pluton-agent" > /proc/self/attr/exec && exec /bin/sh -c "
		! ping -c 1 127.0.0.1 && ! touch /etc/x /usr/x /opt/pluton-agent/x && cat /srv/app-01/file"' > /dev/null 2>&1
	service apparmor reload > /dev/null
	[[ "$(cat "/proc/$process/attr/current")" == 'pluton-agent (enforce)' ]]
	pass 'the AppArmor profile blocks setuid gain and system writes, and survives an AppArmor reload'

	start-stop-daemon --start --quiet --background --pidfile /nonexistent/x --chuid pluton-agent --startas /bin/sleep -- 500
	other="$(container_process)"
	wait_until_idle
	kill -KILL "$process"
	wait_for_agent "$process"
	if pgrep -U pluton-agent sleep; then return 1; fi
	kill -KILL "$other"
	pass 'after SIGKILL the leftover child is ended, a container is left alone, and the Agent is started again'

	process="$(main_process)"
	wait_until_idle
	kill -KILL "$process"
	sleep 3
	initctl stop "$JOB" > /dev/null
	[[ "$(initctl status "$JOB")" == 'pluton-agent stop/waiting' && -z "$(pgrep -U pluton-agent)" ]]
	pass 'stop works during the pause before a restart'

	cp -p "$CONFIG" /root/config.saved
	printf 'BASH_ENV=/tmp/x\n' >> "$CONFIG"
	initctl start "$JOB" > /dev/null
	sleep 5
	[[ -z "$(pgrep -U pluton-agent)" ]]
	grep -F 'unsupported setting: BASH_ENV' "$LOG" >/dev/null
	cp -p /root/config.saved "$CONFIG"
	wait_for_agent 0
	pass 'an unsupported configuration line is refused; the job recovers when it is corrected'

	wait_until_idle
	initctl stop "$JOB" > /dev/null
	# The second owner is this script: a process ID that is in use again.
	for process in 999999 "$$"; do
		printf '{"version":1,"agentId":"x","pid":%s,"operationId":"x"}' "$process" > "$FENCE"
		touch -d '1 hour ago' "$FENCE"
		refused 'BLOCKED: an operation was interrupted' "${installer[@]}" status
	done
	rm -f "$FENCE"
	initctl start "$JOB" > /dev/null
	wait_for_agent 0
	"${installer[@]}" status > /dev/null
	pass 'status names an operation that a crash interrupted'
}

phase_databases() {
	export DEBIAN_FRONTEND=noninteractive
	{ apt-get update && apt-get install -y --no-install-recommends mysql-server-5.5 postgresql-9.3; } > /root/apt.log 2>&1
	mysql -uroot <<'EOF'
CREATE DATABASE shop; USE shop;
CREATE TABLE items(id INT PRIMARY KEY, name VARCHAR(50)) ENGINE=InnoDB; INSERT INTO items VALUES (1,'one'),(2,'two');
CREATE PROCEDURE hello() SELECT 'hello';
CREATE EVENT tick ON SCHEDULE EVERY 1 DAY DO SELECT 1;
GRANT SELECT, LOCK TABLES, SHOW VIEW, EVENT, TRIGGER ON shop.* TO 'backup_reader'@'localhost' IDENTIFIED BY 'synthetic-db-password-01';
GRANT SELECT ON mysql.proc TO 'backup_reader'@'localhost';
EOF
	su postgres -c 'cd / && psql -q' <<'EOF'
CREATE ROLE backup_reader LOGIN PASSWORD 'synthetic-db-password-02';
CREATE DATABASE ledger;
\c ledger
CREATE TABLE entries(id int primary key, amount numeric); INSERT INTO entries VALUES (1, 10.5),(2, 20);
GRANT SELECT ON ALL TABLES IN SCHEMA public TO backup_reader;
EOF
	useradd --create-home --shell /bin/bash sftpbackup
	echo 'sftpbackup:synthetic-sftp-password-01' | chpasswd
	printf '\nMatch User sftpbackup\n  PasswordAuthentication yes\n  ForceCommand internal-sftp\n' >> /etc/ssh/sshd_config
	service ssh reload > /dev/null
	pass "servers ready: $(mysqldump --version), $(/usr/lib/postgresql/9.3/bin/pg_dump --version)"
}

phase_restore() {
	local restic=("$ROOT/bin/restic" --no-cache --repo /home/sftpbackup/managed/app-01)
	export RESTIC_PASSWORD='synthetic-repository-password-01'
	"${restic[@]}" check > /dev/null
	"${restic[@]}" dump latest /srv/app-01/file | cmp - /srv/app-01/file
	"${restic[@]}" dump latest /pluton/database/shop.sql > /root/shop.sql
	"${restic[@]}" dump latest /pluton/database/ledger.sql > /root/ledger.sql
	mysql -uroot -e 'DROP DATABASE shop'
	mysql -uroot < /root/shop.sql
	[[ "$(mysql -uroot -N -e 'SELECT COUNT(*) FROM shop.items; SELECT COUNT(*) FROM information_schema.routines WHERE routine_schema="shop"; SELECT COUNT(*) FROM information_schema.events WHERE event_schema="shop"')" == $'2\n1\n1' ]]
	su postgres -c 'cd / && dropdb ledger && createdb ledger && psql -q -v ON_ERROR_STOP=1 ledger' < /root/ledger.sql > /dev/null
	[[ "$(su postgres -c 'cd / && psql -At ledger -c "SELECT sum(amount) FROM entries"')" == 30.5 ]]
	pass 'files and the MySQL 5.5 and PostgreSQL 9.3 dumps restore completely'
}

phase_reboot() {
	wait_for_agent 0
	[[ ! -e "$FENCE" ]] || wait_until_idle
	"${installer[@]}" status
	pass "the Agent started by itself after a reboot; kernel $(uname -r)"
}

phase_upgrade() {
	local before output id process other
	before="$(preserved)"
	other="$(container_process)"
	package next
	"${installer[@]}" upgrade --check "${PACKAGE[@]}"
	touch "$ROOT/bin/extra"
	refused 'differ from the installation record' "${installer[@]}" upgrade "${PACKAGE[@]}"
	rm "$ROOT/bin/extra"
	cp -p /etc/init/pluton-agent.conf /root/job.saved
	printf '# edited\n' >> /etc/init/pluton-agent.conf
	refused 'requires review' "${installer[@]}" upgrade "${PACKAGE[@]}"
	cp -p /root/job.saved /etc/init/pluton-agent.conf
	start-stop-daemon --start --quiet --background --pidfile /nonexistent/x --chuid pluton-agent --startas /bin/sleep -- 500
	refused 'Failed stage: PREFLIGHT' "${installer[@]}" upgrade "${PACKAGE[@]}"
	pkill -U pluton-agent sleep
	package current
	"${installer[@]}" upgrade "${PACKAGE[@]}" | grep -F 'already installed' >/dev/null
	[[ "$(installed_version)" == "$CURRENT" && "$(preserved)" == "$before" ]]
	pass 'upgrade refuses changed files, an edited job and a busy Agent, and skips the installed package'

	wait_until_idle
	package broken
	refused 'Rollback: SUCCESS' "${installer[@]}" upgrade "${PACKAGE[@]}"
	[[ "$(installed_version)" == "$CURRENT" && "$(preserved)" == "$before" ]]
	"${installer[@]}" status > /dev/null
	pass 'a version that cannot run is rolled back automatically'

	package next
	wait_until_idle
	if compgen -G "$ROOT/.previous-runtime-*-$NEXT_COMMIT-*"; then return 1; fi
	"${installer[@]}" upgrade "${PACKAGE[@]}" > /dev/null 2>&1 &
	while ! compgen -G "$ROOT/.previous-runtime-*-$NEXT_COMMIT-*" > /dev/null; do kill -0 $!; sleep 0.05; done
	pkill -KILL -f upgrade-ubuntu1404.cjs
	wait $! || true
	id="$(sed -n 's/.*"id":"\([^"]*\)".*/\1/p' "$ROOT/.upgrade-lock/owner.json")"
	refused "Interrupted upgrade or rollback: $id" "${installer[@]}" status
	refused "Finish it first with \"rollback $id\"" "${installer[@]}" upgrade "${PACKAGE[@]}"
	"${installer[@]}" rollback "$id" "${PACKAGE[@]}"
	[[ "$(installed_version)" == "$CURRENT" && "$(preserved)" == "$before" ]]
	"${installer[@]}" status > /dev/null
	pass 'an upgrade killed in the middle is recovered with rollback'

	wait_until_idle
	process="$(main_process)"
	output="$("${installer[@]}" upgrade "${PACKAGE[@]}")"
	id="$(sed -n 's/.*Upgrade ID: \([0-9a-f-]*\)\..*/\1/p' <<< "$output")"
	[[ "$(installed_version)" == "$NEXT" && "$(preserved)" == "$before" && "$(main_process)" != "$process" ]]
	"${installer[@]}" status > /dev/null
	"${installer[@]}" rollback "$id" "${PACKAGE[@]}" > /dev/null 2>&1 &
	while [[ ! -e "$ROOT/.failed-runtime-$id" ]]; do kill -0 $!; sleep 0.05; done
	pkill -KILL -f upgrade-ubuntu1404.cjs
	wait $! || true
	refused "Interrupted upgrade or rollback: $id" "${installer[@]}" status
	"${installer[@]}" rollback "$id" "${PACKAGE[@]}"
	[[ "$(installed_version)" == "$CURRENT" && "$(preserved)" == "$before" ]]
	"${installer[@]}" status > /dev/null
	pass "upgrade $CURRENT to $NEXT and a rollback that was killed and repeated keep identity, configuration and job"

	"${installer[@]}" upgrade "${PACKAGE[@]}" > /dev/null
	package current
	"${installer[@]}" upgrade "${PACKAGE[@]}" > /dev/null
	[[ "$(installed_version)" == "$CURRENT" && "$(preserved)" == "$before" ]]
	"${installer[@]}" status > /dev/null
	[[ -d "/proc/$other" ]]
	kill -KILL "$other"
	pass 'the older package can be installed as an upgrade; a container with the same user ID was left alone'
}

phase_uninstall() {
	wait_until_idle
	kill -KILL "$(main_process)"
	sleep 3
	[[ -z "$(main_process)" ]]
	"${installer[@]}" uninstall
	[[ ! -e "$ROOT" && ! -e /etc/init/pluton-agent.conf && ! -L /etc/apparmor.d/pluton-agent && -f "$STATE/identity.json" && -f "$CONFIG" ]]
	refused 'Unknown job' initctl status "$JOB"
	[[ -z "$(pgrep -U pluton-agent)" ]]
	if grep pluton-agent /sys/kernel/security/apparmor/profiles; then return 1; fi
	"${installer[@]}" uninstall --purge --force
	nothing_installed
	pass 'uninstall keeps the identity; --purge removes it'
}

phase_unconfined() {
	phase_install --without-apparmor
	[[ "$(cat "/proc/$(main_process)/attr/current")" == unconfined && ! -L /etc/apparmor.d/pluton-agent ]]
	"${installer[@]}" uninstall --purge --force
	nothing_installed
	pass 'installation without AppArmor only on explicit request'
}

phase_enrollment_failure() {
	package current
	local output
	if output="$("${installer[@]}" "${PACKAGE[@]}" "${connection[@]}" --token-stdin <<< 'synthetic-used-token-02' 2>&1)"; then return 1; fi
	grep -F 'uninstall --purge' <<< "$output" > /dev/null
	if grep -F 'synthetic-used-token' <<< "$output"; then return 1; fi
	[[ ! -e "$STATE/identity.json" && ! -e /etc/init/pluton-agent.conf ]]
	"${installer[@]}" uninstall --purge --force
	nothing_installed
	pass 'a failed enrollment explains the recovery and starts nothing'
}

# The complete Agent suite on this kernel, from the files of ../Dockerfile. Its Node.js
# is the patched test copy; everything above uses the package as it is shipped.
more_time() {
	[[ "$(grep -cF -- "$2" "/workspace/agent/dist/$1.test.js")" == 1 ]]
	sed -i "s/$2/$3/" "/workspace/agent/dist/$1.test.js"
}
phase_suite() {
	{ apt-get update && apt-get install -y --no-install-recommends acl; } > /root/apt.log 2>&1
	useradd --uid "$(stat -c %u /workspace)" --create-home tester
	ln -s /patched/bin/node /usr/local/bin/node
	# Three limits are shorter than the emulated processor needs to get as far as the
	# behaviour under test: 25 ms for a first request, 300 ms for a snapshot lookup and
	# 400 ms until a hook has started its child. Only this disposable copy gets more; the
	# suite containers run unchanged.
	more_time commandStatus "AgentTransport(local, 25)" "AgentTransport(local, 250)"
	more_time backupFilesystem "parentLookupTimeoutMs: 300" "parentLookupTimeoutMs: 3000"
	more_time backupLifecycle "Date.now() - started > 400" "Date.now() - started > 3000"
	su tester -c "PATH=/patched/bin:$PATH PLUTON_PHASE5_TEST_TOOLS=/opt/pluton-phase5-tools \
		PLUTON_EXCLUSIONS_RESTIC=/opt/pluton-agent/bin/restic bash /workspace/tests/ubuntu-14.04/run-suite.sh --test-shard=$1"
	pass "Agent suite, part $1, on kernel $(uname -r)"
}

if [[ "$1" == suite ]]; then
	phase_suite "$2"
	exit
fi
CURRENT="$(tar -xzOf "$(ls /root/packages/current/*.tar.gz)" pluton-agent-ubuntu1404/PACKAGE | sed -n 's/^version=//p')"
NEXT="$(tar -xzOf "$(ls /root/packages/next/*.tar.gz)" pluton-agent-ubuntu1404/PACKAGE | sed -n 's/^version=//p')"
NEXT_COMMIT="$(tar -xzOf "$(ls /root/packages/next/*.tar.gz)" pluton-agent-ubuntu1404/PACKAGE | sed -n 's/^commit=\(.\{12\}\).*/\1/p')"
"phase_$1"
