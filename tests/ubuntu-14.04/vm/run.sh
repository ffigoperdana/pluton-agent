#!/bin/bash
# Boots the official Ubuntu 14.04.6 cloud image under QEMU inside the container of
# the Dockerfile beside this file, and runs every phase of lifecycle.sh against a
# synthetic server. No KVM is needed, only patience.
# Usage: run.sh 3.13|4.4 lifecycle
#        run.sh 3.13|4.4 suite <n>/<count>     one part of the test files, for parallel runs
#   /packages/{current,next,broken}   three built packages, for "lifecycle"
#   /suite/suite.tar                  files of the ubuntu-1404 suite image, for "suite"
#   /cache                            the verified cloud image is kept here
set -Eeuo pipefail
trap 'printf "FAIL run.sh line %s: %s\n" "$LINENO" "$BASH_COMMAND"' ERR
kernel="$1"
task="$2"
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
image=ubuntu-14.04-server-cloudimg-amd64-disk1.img
image_sha256=3c4ad0defbe729dd3c16d2851d775575d1c5351c85734418d3b89bfdfd28ebd1
mkdir -p /vm/server
cd /vm

if [[ ! -f "/cache/$image" ]]; then
	curl --fail --silent --show-error --location --retry 3 --output "/cache/$image.part.$$" "https://cloud-images.ubuntu.com/releases/trusty/release/$image"
	mv "/cache/$image.part.$$" "/cache/$image"
fi
sha256sum --check --quiet <<< "$image_sha256  /cache/$image"
cp "/cache/$image" base.img
qemu-img create -q -f qcow2 -b base.img -F qcow2 disk.qcow2 16G
ssh-keygen -q -t ed25519 -N '' -f id
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=pluton.example.internal' \
	-addext 'subjectAltName=DNS:pluton.example.internal' -keyout server/key.pem -out server/cert.pem 2>/dev/null
cat > user-data <<EOF
#cloud-config
hostname: app-01
ssh_pwauth: false
disable_root: false
users:
  - name: root
    ssh_authorized_keys:
      - $(<id.pub)
EOF
printf 'instance-id: app-01\nlocal-hostname: app-01\n' > meta-data
cloud-localds seed.img user-data meta-data
machine=(-accel tcg,thread=multi -smp 4 -m 2048)
# The suite has limits as short as 250 ms, too short for an emulated processor. Here
# the guest clock counts instructions (1 ns each) while the guest is busy, so the
# unchanged tests see a processor of normal speed. One processor is all this allows.
if [[ "$task" == suite ]]; then machine=(-accel tcg,thread=single -icount shift=0 -smp 1 -m 1024); fi
qemu-system-x86_64 "${machine[@]}" -cpu max -display none \
	-drive file=disk.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
	-nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 -serial file:console.log &

options=(-q -i id -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15)
guest() { ssh "${options[@]}" -p 2222 root@127.0.0.1 "$@"; }
wait_for_guest() {
	local attempt
	for attempt in {1..90}; do
		# cloud-init writes this file last; before that it still restarts the SSH server.
		if guest 'test -e /run/cloud-init/result.json && initctl status rc | grep -q stop/waiting' 2>/dev/null; then return; fi
		sleep 2
	done
	tail -n 40 console.log
	return 1
}
reboot_guest() {
	guest reboot || true
	sleep 10
	wait_for_guest
}
phase() {
	printf '== %s\n' "$*"
	guest bash /root/lifecycle.sh "$@"
}

wait_for_guest
guest 'touch /opt/pluton-disposable-ubuntu-1404-vm; mkdir -p /srv/app-01 /srv/private; echo data > /srv/app-01/file
	chmod 0700 /srv/private; echo "10.0.2.2 pluton.example.internal" >> /etc/hosts'
scp "${options[@]}" -P 2222 "$here/lifecycle.sh" root@127.0.0.1:/root/
if [[ "$kernel" == 4.4 ]]; then
	# Only the drivers of this machine: a complete initial RAM disk takes ten minutes here.
	guest 'echo MODULES=dep > /etc/initramfs-tools/conf.d/this-machine; export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --no-install-recommends linux-image-generic-lts-xenial' > kernel.log 2>&1
	reboot_guest
fi
[[ "$(guest uname -r)" == "$kernel".* ]]
printf 'Ubuntu 14.04 virtual machine: kernel %s, %s\n' "$(guest uname -r)" "$(guest initctl version)"

if [[ "$task" == suite ]]; then
	guest tar -xf - -C / < /suite/suite.tar
	phase suite "$3"
	exit
fi

scp "${options[@]}" -P 2222 server/cert.pem root@127.0.0.1:/usr/local/share/pluton-test-ca.pem
guest chmod 0644 /usr/local/share/pluton-test-ca.pem
# The old SSH server cannot create a directory for a current scp.
tar -cf - -C / packages | guest tar -xf - -C /root
# The packaged runtime also starts on this current system, so it runs the server.
tar -xzf /packages/next/*.tar.gz -C /vm
/vm/pluton-agent-ubuntu1404/runtime/bin/node "$here/../control-plane.mjs" /vm/server &
new_token() { printf 'synthetic-enrollment-token-01' > server/token; }

phase errors
new_token
phase install
phase service
phase databases
cp "$here/backup-command.json" server/command.json
for attempt in {1..180}; do
	if grep -F '"event":"complete"' server/proof.jsonl > completion.json; then break; fi
	sleep 1
done
grep -F '"success":true' completion.json > /dev/null || { cat completion.json; tail -n 5 server/proof.jsonl; exit 1; }
phase restore
reboot_guest
phase reboot
phase upgrade
phase uninstall
new_token
phase unconfined
phase enrollment_failure
# Rejected requests: only the enrollment with a used token, nothing else.
[[ "$(grep -c '"event":"enroll"' server/proof.jsonl)" == 2 && "$(grep -c '"event":"rejected"' server/proof.jsonl)" == 1 ]]
printf 'PASS complete life cycle on kernel %s\n' "$kernel"
