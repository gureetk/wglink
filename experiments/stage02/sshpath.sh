#!/bin/sh
# Stage 0.2 item 6 (CF-31): wglink's ssh invocation with control sockets in
# directories of growing length. Runs sshd on 127.0.0.1:2222 inside its own
# network namespace. Run as root: sh sshpath.sh HARNESS ["LENGTHS"]
set -u
h=${1:?usage: sshpath.sh path/to/stage02 [lengths]}
lengths=${2:-$(seq 40 2 70) 71 72 73 74 75 76 77 78 79 80 90 100 110}
ns=s02-ssh
t=$(mktemp -d /tmp/s02ssh.XXXXXX)
made_run_sshd=0
cleanup() {
	for p in $(ip netns pids $ns 2>/dev/null); do kill "$p" 2>/dev/null; done
	sleep 1
	ip netns del $ns 2>/dev/null
	rm -rf "$t"
	if [ "$made_run_sshd" = 1 ]; then rmdir /run/sshd 2>/dev/null; fi
}
trap cleanup EXIT
[ -d /run/sshd ] || { mkdir -p /run/sshd && chmod 755 /run/sshd && made_run_sshd=1; }
ip netns add $ns || exit 1
N() { ip netns exec $ns "$@"; }
N ip link set lo up
ssh-keygen -q -t ed25519 -N '' -f "$t/hostkey"
ssh-keygen -q -t ed25519 -N '' -f "$t/userkey"
cp "$t/userkey.pub" "$t/authorized_keys"; chmod 600 "$t/authorized_keys"
cat >"$t/sshd_config" <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $t/hostkey
AuthorizedKeysFile $t/authorized_keys
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PidFile $t/sshd.pid
StrictModes no
EOF
N /usr/sbin/sshd -f "$t/sshd_config" -E "$t/sshd.log" || { cat "$t/sshd.log"; exit 1; }
printf '[127.0.0.1]:2222 %s\n' "$(cut -d' ' -f1,2 "$t/hostkey.pub")" >"$t/known_hosts"
cat >"$t/ssh_config" <<EOF
Host s02
	HostName 127.0.0.1
	Port 2222
	User root
	IdentityFile $t/userkey
	IdentitiesOnly yes
	UserKnownHostsFile $t/known_hosts
EOF
echo "RESULT $(ssh -V 2>&1)"
echo "== baseline: no shared connection (wglink's Fresh path: ControlPath=none)"
N "$h" ssh -dest s02 -ssh-config "$t/ssh_config" -- echo hello | sed 's/^/  /'

echo "== control socket directory length sweep (ControlPath = DIR/%C, %C is 40 hex characters)"
base="$t/m"
mkdir -p "$base"
last_ok=0
first_fail=0
for len in $lengths; do
	pad=$((len - ${#base} - 1))
	[ "$pad" -ge 1 ] || continue
	d="$base/$(printf '%*s' "$pad" '' | tr ' ' 'd')"
	mkdir -p "$d"; chmod 700 "$d"
	out=$(N "$h" ssh -dest s02 -ssh-config "$t/ssh_config" -muxdir "$d" -- echo ok 2>&1)
	rc=$?
	sock=$(ls "$d" 2>/dev/null | head -n 1)
	if [ $rc -eq 0 ]; then
		last_ok=$len
		echo "RESULT dirlen=$len ok socket=$( [ -n "$sock" ] && echo "$d/$sock" | awk '{print length($0)}' || echo none)"
	else
		[ "$first_fail" = 0 ] && first_fail=$len
		echo "RESULT dirlen=$len FAIL controlpath-len=$((len + 41)) :: $(printf '%s' "$out" | tr '\n' '|' | sed "s|$base/d*|<DIR>|g" | cut -c1-300)"
	fi
done
echo "RESULT longest working socket directory: $last_ok characters; first failing tried: $first_fail"

echo "== what MuxDir picks without XDG_RUNTIME_DIR, for a given HOME"
for home in /home/jdoe /home/firstname.lastname /home/CORP.EXAMPLE.COM/firstname.lastname; do
	env -u XDG_RUNTIME_DIR -u XDG_CACHE_HOME HOME="$t/h$home" "$h" muxdir | sed "s|$t/h||" |
		awk -v home="$home" '{ print "RESULT HOME=" home " (" length(home) "): dir " $3 " (" length($3) "), ControlPath length " length($3) + 41 }'
done
mkdir -p "$t/r/run/user/1000"
XDG_RUNTIME_DIR="$t/r/run/user/1000" "$h" muxdir | sed "s|$t/r||" |
	awk '{ print "RESULT XDG_RUNTIME_DIR=/run/user/1000: dir " $3 " (" length($3) "), ControlPath length " length($3) + 41 }'
echo "== done"
