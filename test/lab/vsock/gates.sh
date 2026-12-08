#!/usr/bin/env bash
# Validation gates of .specs/lxd-vsock-attestor.md (Testing → Validation
# gates), run against this host's own LXD: no libvirt lab needed. Gates that
# need an LXD VM are reported SKIP when the host has no /dev/kvm.
#
# usage: test/lab/vsock/gates.sh [--keep]
#   --keep  leave the instances, project and modules in place for inspection
#
# Creates instances vgate-*, project vgate, /run/vgate-issuer, and may load
# the vhost_vsock and vsock_loopback modules; all removed at the end. Needs
# sudo and the lxd group. Prints one PASS/FAIL/SKIP line per check; exits 1
# if any check fails.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
STATE="$REPO_DIR/test/lab/.state/vsock"
PROBE="$STATE/vprobe"
SOCKDIR=/run/vgate-issuer
PORT=9441
IMAGE="${VGATE_IMAGE:-ubuntu:26.04}"
KEEP="${1:-}"
FAILED=0
LOADED=()

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILED=1; }
skip() { echo "SKIP $*"; }
# check GATE DESCRIPTION EXPECTED ACTUAL
check() { if [[ "$4" == "$3" ]]; then pass "$1 $2: $4"; else fail "$1 $2: got '$4', want '$3'"; fi; }

cleanup() {
	[[ "$KEEP" == "--keep" ]] && return
	for i in vgate-c1 vgate-cp vgate-v1; do lxc delete -f "$i" >/dev/null 2>&1 || true; done
	lxc delete -f vgate-c2 --project vgate >/dev/null 2>&1 || true
	lxc project delete vgate >/dev/null 2>&1 || true
	sudo pkill -f "$PROBE serve-" >/dev/null 2>&1 || true
	sudo rm -rf "$SOCKDIR"
	for m in "${LOADED[@]}"; do sudo modprobe -r "$m" || true; done
}
trap cleanup EXIT

mkdir -p "$STATE"
(cd "$REPO_DIR" && CGO_ENABLED=0 go build -o "$PROBE" ./test/lab/vsock/vprobe)
echo "host: $(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), LXD $(lxc version | awk '/Server/{print $3}')"

# serve KIND ARG COUNT: start a listener in the background, its JSON lines in $STATE/KIND.log
serve() {
	sudo "$PROBE" "serve-$1" "$2" "$3" >"$STATE/$1.log" 2>&1 &
	for _ in $(seq 50); do
		if [[ "$1" == unix ]]; then [[ -S "$2" ]] && return; else sudo ss -lH --vsock | grep -q ":$2\b" && return; fi
		sleep 0.1
	done
	fail "listener $1 $2 did not start: $(cat "$STATE/$1.log")"
	exit 1
}

# gexec INSTANCE [PROJECT] -- CMD...: run in an instance
gexec() {
	local inst=$1 project=default
	shift
	[[ "$1" != -- ]] && { project=$1; shift; }
	shift
	lxc exec "$inst" --project "$project" -- "$@"
}

# launch NAME PROJECT [CONFIG...]: a container with the probe and the socket directory shared read-only
launch() {
	local name=$1 project=$2
	shift 2
	local cfg=()
	for c in "$@"; do cfg+=(-c "$c"); done
	lxc launch "$IMAGE" "$name" --project "$project" "${cfg[@]}" >/dev/null
	lxc config device add "$name" vgate disk source="$SOCKDIR" path="$SOCKDIR" readonly=true --project "$project" >/dev/null
	lxc file push "$PROBE" "$name/usr/local/bin/vprobe" --mode 0755 --project "$project" >/dev/null
	for _ in $(seq 60); do gexec "$name" "$project" -- systemctl is-system-running --wait >/dev/null 2>&1 && break || sleep 1; done
}

# cgtop JSON: the first component of the peer's cgroup v2 path
cgtop() { jq -r .cgroup <<<"$1" | sed -E 's|^0::/([^/]*).*|\1|'; }

# idmap_root NAME PROJECT: the host uid of container uid 0
idmap_root() {
	lxc config get "$1" volatile.idmap.current --project "$2" | jq -r '[.[] | select(.Isuid and .Nsid == 0)][0].Hostid'
}

[[ $EUID -ne 0 ]] || { echo "run as a non-root user with sudo" >&2; exit 2; }
echo "== V4: only root binds a vsock port below 1024 =="
check V4 "non-root binds port 600" EACCES "$("$PROBE" vsock-bind 4294967295 600 | jq -r .bind)"
check V4 "root binds port 600" ok "$(sudo "$PROBE" vsock-bind 4294967295 600 | jq -r .bind)"
check V4 "non-root binds port 1024" ok "$("$PROBE" vsock-bind 4294967295 1024 | jq -r .bind)"
skip "V4 inside an LXD VM: the same af_vsock check runs in the guest kernel; confirm on a KVM host"

echo "== V3, V6: Unix-socket peers in containers =="
sudo rm -rf "$SOCKDIR" && sudo install -d -m 0755 "$SOCKDIR"
lxc project create vgate -c features.images=false -c features.profiles=false >/dev/null
launch vgate-c1 default
launch vgate-c2 vgate
launch vgate-cp default security.privileged=true
gexec vgate-c1 -- id -u ubuntu >/dev/null

# connections, in order: c1 root, c1 uid 1000, c1 root in a nested cgroup,
# c2 root (project vgate), cp root (privileged), the host itself
serve unix "$SOCKDIR/sock" 6
r1=$(gexec vgate-c1 -- vprobe connect-unix "$SOCKDIR/sock")
r2=$(lxc exec vgate-c1 --user 1000 -- vprobe connect-unix "$SOCKDIR/sock")
r3=$(gexec vgate-c1 -- sh -c "mkdir -p /sys/fs/cgroup/vgate && echo \$\$ > /sys/fs/cgroup/vgate/cgroup.procs && exec vprobe connect-unix $SOCKDIR/sock")
r4=$(gexec vgate-c2 vgate -- vprobe connect-unix "$SOCKDIR/sock")
r5=$(gexec vgate-cp -- vprobe connect-unix "$SOCKDIR/sock")
r6=$(sudo "$PROBE" connect-unix "$SOCKDIR/sock")
wait
cat "$STATE/unix.log" >"$STATE/v3.jsonl"

[[ -n "$r1" ]] && pass "V6 connect to a socket on a read-only disk device (unprivileged)" || fail "V6 unprivileged connect"
[[ -n "$r5" ]] && pass "V6 connect to a socket on a read-only disk device (privileged)" || fail "V6 privileged connect"
root1=$(idmap_root vgate-c1 default)
root2=$(idmap_root vgate-c2 vgate)
check V3 "c1 root: peer uid = host uid of container root" "$root1" "$(jq -r .uid <<<"$r1")"
check V3 "c1 uid 1000: peer uid = root + 1000" "$((root1 + 1000))" "$(jq -r .uid <<<"$r2")"
check V3 "c1 cgroup (default project, $(jq -r .cgroup <<<"$r1"))" lxc.payload.vgate-c1 "$(cgtop "$r1")"
check V3 "c1 nested cgroup stays under the payload ($(jq -r .cgroup <<<"$r3"))" lxc.payload.vgate-c1 "$(cgtop "$r3")"
# a fresh cgroup2 mount in the container shows its own subtree, not the host's root
fresh=$(gexec vgate-c1 -- sh -c 'mkdir -p /mnt/cg && mount -t cgroup2 none /mnt/cg && ls -a /mnt/cg; umount /mnt/cg')
if grep -q '^lxc.payload' <<<"$fresh" || ! grep -qx vgate <<<"$fresh"; then fail "V3 fresh cgroup2 mount in c1 shows: $(echo "$fresh")"; else pass "V3 a fresh cgroup2 mount in c1 shows only its own subtree"; fi
check V3 "c2 root: peer uid = host uid of container root" "$root2" "$(jq -r .uid <<<"$r4")"
check V3 "c2 cgroup (project vgate, $(jq -r .cgroup <<<"$r4"))" lxc.payload.vgate_vgate-c2 "$(cgtop "$r4")"
check V3 "privileged container root: peer uid" 0 "$(jq -r .uid <<<"$r5")"
check V3 "privileged container cgroup ($(jq -r .cgroup <<<"$r5"))" lxc.payload.vgate-cp "$(cgtop "$r5")"
case "$(jq -r .cgroup <<<"$r6")" in
0::/lxc.payload.*) fail "V3 host process has an lxc.payload cgroup: $(jq -r .cgroup <<<"$r6")" ;;
*) pass "V3 host process has no lxc.payload cgroup: $(jq -r .cgroup <<<"$r6")" ;;
esac
for r in "$r1" "$r2" "$r3" "$r4" "$r5"; do
	if [[ "$(jq -r '.pidfd_error // ""' <<<"$r")" == "" && "$(jq -r .pidfd_pid <<<"$r")" == "$(jq -r .pid <<<"$r")" && "$(jq -r .pidfd_alive_after_read <<<"$r")" == true ]]; then
		pass "V3 SO_PEERPIDFD names the peer (pid $(jq -r .pid <<<"$r"))"
	else
		fail "V3 SO_PEERPIDFD: $r"
	fi
done
echo "== V8: containers reaching a host vsock listener =="
for m in vhost_vsock vsock_loopback; do
	lsmod | grep -q "^$m " || { sudo modprobe "$m" && LOADED+=("$m"); }
done
check V8 "host local CID with vhost_vsock loaded" 2 "$("$PROBE" vsock-cid | jq -r .cid)"
serve vsock "$PORT" 4
v1=$(gexec vgate-c1 -- vprobe connect-vsock 1 "$PORT" || true)
v2=$(gexec vgate-c1 -- vprobe connect-vsock 2 "$PORT" || true)
v3=$(gexec vgate-c1 -- vprobe connect-vsock 1 "$PORT" 600 || true)
v4=$(gexec vgate-cp -- vprobe connect-vsock 1 "$PORT" 600 || true)
sudo pkill -f "$PROBE serve-vsock" >/dev/null 2>&1 || true
wait || true
echo "     c1 root -> CID 1: $v1"
echo "     c1 root -> CID 2: $v2"
echo "     c1 root -> CID 1 from port 600: $v3"
echo "     privileged root -> CID 1 from port 600: $v4"
for v in "$v1" "$v2" "$v4"; do
	cid=$(jq -r '.cid // empty' <<<"$v")
	if [[ -z "$cid" ]] || ((cid <= 2)); then
		pass "V8 a container is never seen with a VM's CID (seen: ${cid:-no connection})"
	else
		fail "V8 container seen with CID $cid: $v"
	fi
done
check V8 "unprivileged container root cannot bind vsock port 600" "bind EACCES" "$(jq -r '.connect // empty' <<<"$v3")"

echo "== V1, V2: VM gates =="
if [[ -e /dev/kvm ]]; then
	lxc init --empty --vm vgate-v1 >/dev/null
	if out=$(lxc config set vgate-v1 volatile.vsock_id 42 2>&1); then
		fail "V2 an API user set volatile.vsock_id"
	else
		pass "V2 an API user cannot set volatile.vsock_id: $out"
	fi
	skip "V1, V2 (uniqueness and stability across restarts): not automated yet"
else
	skip "V1, V2, V5 (guest side): need an LXD VM, and this host has no /dev/kvm"
fi

echo "== V5: port $PORT on the host =="
if sudo ss -lH --vsock | grep -q ":$PORT\b"; then fail "V5 port $PORT already in use"; else pass "V5 port $PORT is free on the host"; fi

exit "$FAILED"
