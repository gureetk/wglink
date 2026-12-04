#!/bin/sh
# Stage 0.2 item 5 (CF-06): confirm.sh against the revert timer, under real
# systemd, with wglink's own write.sh (which generates the revert script and
# timer) and confirm.sh, driven through the stage02 harness.
# Needs root, systemd, wireguard-tools and the kernel module. Changes this
# machine's /etc/wireguard and units: throwaway machines only.
# Usage: sh race.sh HARNESS [COARSE_TRIALS [FINE_TRIALS]]
set -u
h=${1:?usage: race.sh path/to/stage02 [coarse [fine]]}
trials=${2:-15}
fine=${3:-50}
I=wgr
D=/etc/wireguard
t=$(mktemp -d)
ORIG=$PATH
real_sr=$(command -v systemd-run)
real_sc=$(command -v systemctl)
cleanup_units() {
	systemctl stop wglink-revert-$I.timer wglink-revert-$I.service s02-gate.service 2>/dev/null
	systemctl reset-failed wglink-revert-$I.timer wglink-revert-$I.service s02-gate.service 2>/dev/null
	rm -f $D/.$I.revert $D/$I.conf.revert
}
trap 'cleanup_units; systemctl disable --now wg-quick@$I 2>/dev/null; rm -f $D/$I.*; rm -rf "$t"' EXIT

# Wrappers, used only where a variant says so.
mkdir -p "$t/gate" "$t/pre" "$t/slow"
# Holds the revert service's start job in the queue while s02-gate.service runs.
printf '#!/bin/sh\nexec %s --property=After=s02-gate.service "$@"\n' "$real_sr" >"$t/gate/systemd-run"
# Keeps the revert service "activating" for 4 s before its script starts.
printf '#!/bin/sh\nexec %s "--property=ExecStartPre=/bin/sleep 4" "$@"\n' "$real_sr" >"$t/pre/systemd-run"
# Makes confirm.sh slow between its check and its rm: it calls reset-failed there.
printf '#!/bin/sh\ncase "$1" in reset-failed) sleep 5 ;; esac\nexec %s "$@"\n' "$real_sc" >"$t/slow/systemctl"
chmod +x "$t"/*/*

printf '{"Network":"race","Addresses":["198.18.40.1/24"],"ListenPort":51990}\n' | "$h" render >"$t/A"
printf '{"Network":"race","Addresses":["198.18.40.1/24"],"ListenPort":51991}\n' | "$h" render >"$t/B"

now() { date +%s.%N; }
rel() { awk -v a="$(now)" -v b="$t0" 'BEGIN { printf "t+%.3f", a - b }'; }
log() { echo "  $(rel) $*"; }
svc() { systemctl show -p ActiveState -p SubState -p Result wglink-revert-$I.service 2>/dev/null | tr '\n' ' '; }
pending_jobs() { systemctl list-jobs --no-legend --plain 2>/dev/null | awk '/wglink-revert|s02-gate/ {printf "%s:%s:%s ", $2, $3, $4}'; }
state() {
	printf 'port=%s conf=%s unit=%s/%s conf.revert=%s script=%s conf.prev=%s' \
		"$(wg show $I listen-port 2>/dev/null || echo none)" \
		"$(sed -n 's/^ListenPort = //p' $D/$I.conf 2>/dev/null | grep . || echo missing)" \
		"$(systemctl is-enabled wg-quick@$I 2>/dev/null)" "$(systemctl is-active wg-quick@$I 2>/dev/null)" \
		"$([ -f $D/$I.conf.revert ] && echo yes || echo no)" "$([ -f $D/.$I.revert ] && echo yes || echo no)" \
		"$(sed -n 's/^ListenPort = //p' $D/$I.conf.prev 2>/dev/null | grep . || echo missing)"
}
classify() { # confirm-output
	port=$(wg show $I listen-port 2>/dev/null || echo none)
	cport=$(sed -n 's/^ListenPort = //p' $D/$I.conf 2>/dev/null)
	en=$(systemctl is-enabled wg-quick@$I 2>/dev/null)
	case $1 in *"confirm ok"*) c=ok ;; *"already undid"*) c=refused ;; *) c=other ;; esac
	if [ "$cport" = "" ] || [ "$en" != enabled ] || [ "$port" = none ]; then
		echo "BAD-2 (confirm=$c, but the config was deleted or the unit disabled/stopped: $(state))"
	elif [ $c = ok ] && [ "$port" = 51991 ] && [ "$cport" = 51991 ]; then
		echo "GOOD-confirmed (change kept)"
	elif [ $c = refused ] && [ "$port" = 51990 ] && [ "$cport" = 51990 ]; then
		echo "GOOD-refused (timer undid the change and confirm said so)"
	elif [ $c = ok ] && { [ "$port" = 51990 ] || [ "$cport" = 51990 ]; }; then
		echo "BAD-1 (confirm reported success but the old config is back: $(state))"
	else
		echo "OTHER (confirm=$c, $(state))"
	fi
}
baseline() {
	cleanup_units
	systemctl reset-failed wg-quick@$I 2>/dev/null # many restarts in a row hit the start limit
	PATH=$ORIG "$h" write -iface $I -config "$t/A" -service systemd >/dev/null 2>&1 ||
		PATH=$ORIG "$h" write -iface $I -config "$t/A" -service systemd
}
arm() { # PATH-for-write revert
	PATH=$1 "$h" write -iface $I -config "$t/B" -mode live -revert "$2" -service systemd 2>&1 | sed -n 's/^ERROR/  ERROR/p'
}
wait_until() { # seconds test...
	n=$(awk -v s="$1" 'BEGIN { print int(s * 20) }'); shift
	while [ "$n" -gt 0 ]; do
		if "$@"; then return 0; fi
		sleep 0.05; n=$((n - 1))
	done
	return 1
}
svc_started() { case $(systemctl show -p ActiveState --value wglink-revert-$I.service 2>/dev/null) in active | activating | deactivating) return 0 ;; esac; return 1; }
job_waiting() { systemctl list-jobs --no-legend --plain 2>/dev/null | grep -q "wglink-revert-$I.service"; }
revert_done() { ! svc_started && ! job_waiting; }

echo "RESULT systemd: $(systemctl --version | head -n 1)"
PATH=$ORIG "$h" key -iface $I -service systemd | sed 's/^/  /'
baseline
echo "RESULT baseline: $(state)"
echo "RESULT the revert script write.sh generates:"; arm "$ORIG" 3600s; sed 's/^/    /' $D/.$I.revert
echo "RESULT the timer and service:"; systemctl cat wglink-revert-$I.timer wglink-revert-$I.service 2>/dev/null | grep -v '^#' | grep . | sed 's/^/    /'
cleanup_units

echo "== 5a: 'sleep 8' at the start of the revert script; confirm runs while it sleeps"
baseline; t0=$(now)
arm "$ORIG" 3s
sed -i '1a sleep 8' $D/.$I.revert
log "armed; script now starts: $(sed -n '1,3p' $D/.$I.revert | tr '\n' '|')"
wait_until 10 svc_started && log "revert service started: $(svc)"
sleep 1
log "is-active says: $(systemctl is-active wglink-revert-$I.service)"
out=$(PATH=$ORIG "$h" confirm -iface $I -service systemd 2>&1); log "confirm: $out"
wait_until 20 revert_done; sleep 1; log "revert finished: $(svc)"
echo "RESULT 5a: $(classify "$out")"

echo "== 5b: start job held in the queue (After=s02-gate.service, gate runs 8 s); plain confirm"
baseline; t0=$(now)
arm "$t/gate:$ORIG" 3s
log "After= on the revert service: $(systemctl show -p After --value wglink-revert-$I.service | tr ' ' '\n' | grep s02-gate)"
systemd-run --quiet --collect --no-block --unit=s02-gate --service-type=oneshot /bin/sleep 8
wait_until 10 job_waiting && log "timer fired; jobs: $(pending_jobs); service: $(svc)"
log "is-active says: $(systemctl is-active wglink-revert-$I.service)"
out=$(PATH=$ORIG "$h" confirm -iface $I -service systemd 2>&1); log "confirm: $out"
wait_until 20 revert_done; sleep 1; log "revert finished: $(svc)"
log "revert service journal: $(journalctl -u wglink-revert-$I.service --since "@${t0%.*}" -o cat --no-pager | tr '\n' '|' | cut -c1-300)"
echo "RESULT 5b: $(classify "$out")"

echo "== 5c: job held by the gate (6 s); confirm slowed between check and rm (5 s); 'sleep 4' at the start of the revert script"
baseline; t0=$(now)
arm "$t/gate:$ORIG" 3s
sed -i '1a sleep 4' $D/.$I.revert
systemd-run --quiet --collect --no-block --unit=s02-gate --service-type=oneshot /bin/sleep 6
wait_until 10 job_waiting && log "timer fired; jobs: $(pending_jobs); service: $(svc)"
(PATH=$t/slow:$ORIG "$h" confirm -iface $I -service systemd >"$t/c.out" 2>&1; echo "  $(rel) confirm returned: $(cat "$t/c.out")") &
wait_until 15 svc_started && log "revert service started: $(svc); conf.revert=$([ -f $D/$I.conf.revert ] && echo yes || echo no)"
wait
log "after confirm: $(state)"
wait_until 20 revert_done; sleep 1; log "revert finished: $(svc)"
log "revert service journal: $(journalctl -u wglink-revert-$I.service --since "@${t0%.*}" -o cat --no-pager | tr '\n' '|' | cut -c1-400)"
echo "RESULT 5c: $(classify "$(cat "$t/c.out")")"

echo "== 5d: as 5c but the revert script unchanged (no sleep)"
baseline; t0=$(now)
arm "$t/gate:$ORIG" 3s
systemd-run --quiet --collect --no-block --unit=s02-gate --service-type=oneshot /bin/sleep 6
wait_until 10 job_waiting && log "timer fired; jobs: $(pending_jobs); service: $(svc)"
(PATH=$t/slow:$ORIG "$h" confirm -iface $I -service systemd >"$t/c.out" 2>&1; echo "  $(rel) confirm returned: $(cat "$t/c.out")") &
wait_until 15 svc_started && log "revert service started: $(svc)"
wait
wait_until 20 revert_done; sleep 1; log "revert finished: $(svc)"
log "revert service journal: $(journalctl -u wglink-revert-$I.service --since "@${t0%.*}" -o cat --no-pager | tr '\n' '|' | cut -c1-400)"
echo "RESULT 5d: $(classify "$(cat "$t/c.out")")"

echo "== 5e: revert service kept 'activating' 4 s by an ExecStartPre; plain confirm"
baseline; t0=$(now)
arm "$t/pre:$ORIG" 3s
wait_until 10 svc_started && log "timer fired; service: $(svc)"
log "is-active says: $(systemctl is-active wglink-revert-$I.service) (exit $(systemctl is-active --quiet wglink-revert-$I.service; echo $?))"
out=$(PATH=$ORIG "$h" confirm -iface $I -service systemd 2>&1); log "confirm: $out"
wait_until 20 revert_done; sleep 1; log "revert finished: $(svc)"
log "revert service journal: $(journalctl -u wglink-revert-$I.service --since "@${t0%.*}" -o cat --no-pager | tr '\n' '|' | cut -c1-300)"
echo "RESULT 5e: $(classify "$out")"

trial() { # label offset: confirm at t0+offset, classify, count
	baseline; t0=$(now)
	arm "$ORIG" 3s
	while awk -v a="$(now)" -v b="$t0" -v o="$2" 'BEGIN { exit !(a - b < o) }'; do sleep 0.002; done
	out=$(PATH=$ORIG "$h" confirm -iface $I -service systemd 2>&1)
	at=$(rel)
	wait_until 15 revert_done; sleep 0.5
	r=$(classify "$out")
	echo "RESULT $1 offset ${2}s confirm-done $at: $r"
	case $r in GOOD-confirmed*) good=$((good + 1)) ;; GOOD-refused*) refused=$((refused + 1)); [ -n "$boundary" ] || boundary=$2 ;; BAD*) bad=$((bad + 1)) ;; *) other=$((other + 1)) ;; esac
}
echo "== 5f: no stretching: confirm started at stepped offsets after arming (revert 3s, AccuracySec=1s)"
good=0; refused=0; bad=0; other=0; boundary=
k=0
while [ $k -lt "$trials" ]; do
	trial "5f coarse $k" "$(awk -v k=$k -v n="$trials" 'BEGIN { printf "%.3f", 2.9 + 1.3 * k / n }')"
	k=$((k + 1))
done
boundary=${boundary:-3.2}
echo "RESULT 5f coarse: confirmed=$good refused=$refused bad=$bad other=$other; first refusal at offset $boundary"
k=0
while [ $k -lt "$fine" ]; do
	trial "5f fine $k" "$(awk -v k=$k -v b="$boundary" 'BEGIN { printf "%.3f", b - 0.060 + 0.0015 * k }')"
	k=$((k + 1))
done
echo "RESULT 5f summary (coarse + fine): confirmed=$good refused=$refused bad=$bad other=$other"

echo "== 5g: systemd's own timing between the timer elapsing and the script running (debug log, 3 firings, no confirm)"
systemctl log-level debug
for k in 1 2 3; do
	baseline; since=$(date +%s)
	arm "$ORIG" 3s
	wait_until 10 svc_started; wait_until 20 revert_done; sleep 0.5
	echo "  firing $k:"
	journalctl --since "@$since" -o short-monotonic --no-pager | grep -F 'wglink-revert-wgr' |
		grep -v -e 'Failed to send unit' -e 'Sent message' | head -n 40 | cut -c1-220 | sed 's/^/    /'
done
systemctl log-level info

echo "== done"
