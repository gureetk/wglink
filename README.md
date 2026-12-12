# wglink

[![ci](https://github.com/gureetk/wglink/actions/workflows/ci.yml/badge.svg)](https://github.com/gureetk/wglink/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/gureetk/wglink)](https://github.com/gureetk/wglink/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Connect Linux machines over WireGuard from one inventory file.** List your
machines in `wglink.yaml`, preview the change with `wglink plan`, make it
with `wglink apply`, and check each tunnel with `wglink status`.

wglink is one static binary with no agent, no coordination server and no
account. It reaches machines the way you already do: SSH, local commands,
`docker exec`, and Proxmox containers and VMs. What it leaves behind are
ordinary `wg-quick` configs that keep working without it, and for a hub
under systemd, a drop-in that turns on its forwarding. Private keys are
made on the machines that use them and never leave.

```sh
wglink connect pve1 nas pi --name lab
wglink apply
```

```console
$ wglink status
network lab   wg-lab   10.99.0.0/24   udp/51820
  pve1  10.99.0.1       up
  nas   10.99.0.2       up
  pi    10.99.0.3       up

  pve1 <-> nas  ok  handshake 14s ago, ping 0.4 ms  rx 1.2 MiB  tx 880.0 KiB
  pve1 <-> pi   ok  idle, ping 1.1 ms
  nas <-> pi    ok  handshake 1m ago, ping 0.9 ms   rx 52.3 KiB  tx 61.0 KiB

All 3 links are ok.
```

## Features

- **Full-mesh or hub-and-spoke networks** between any Linux machines: bare
  metal, VMs, containers, Raspberry Pis, Proxmox hosts and their guests, plus
  phones and other devices you set up by hand.
- **Automatic addressing that stays put.** Subnets, ports and tunnel
  addresses are picked for you, kept across runs, and chosen to avoid
  addresses, routes and ports already in use on each machine. Pin any of them
  when you care: a host part (`.10`), a full address, a subnet or a port.
- **IPv6, preshared keys and key rotation.** Give any network a unique local
  IPv6 subnet and every pair of peers a preshared key, and replace keys with
  one command.
- **Plan before you apply.** Every change is previewed. Peer changes load
  live with `wg syncconf`; a change to the interface itself, such as its
  address, port, MTU or forwarding, or to the routes it carries, restarts
  it.
- **Drift detection.** Edits made by hand on a machine show up in `plan` and
  `status`, and `apply` puts the file back.
- **Health at a glance.** `status` judges every link from handshakes and pings
  through the tunnel. It prints JSON for scripts, gives exit codes for
  monitoring, and has `--local` mode for checking one machine by itself.
  `wglink ui` keeps it all on screen, with plan and apply a key away (in
  the wglink-ui build).
- **Agentless.** wglink sends small POSIX `sh` scripts over stdin to the
  machines it manages. Besides `wireguard-tools` they need only what a base
  Linux system has (see [Install](#install)), and nothing of wglink's stays
  running on them.
- **Careful by default.** wglink won't overwrite configs it didn't write or
  take over interfaces it didn't set up, removes only what its own state
  file records, keeps a copy of each config it replaces (none of one whose
  key it replaced), and lets only one command that changes an inventory run
  at a time. A change that cuts wglink off from an SSH node with systemd is
  undone by the node itself a minute later; other nodes have no such undo
  (step 5 of [How it works](#how-it-works)).

## Install

From v0.4.0, each release has `.deb` and `.rpm` packages for amd64, arm64
and armv7. They install shell completions for bash, zsh and fish, and
recommend `openssh-client` and `wireguard-tools`:

```sh
VERSION=0.4.0
# Debian, Ubuntu and relatives: amd64, arm64 or armhf
curl -fsSLO "https://github.com/gureetk/wglink/releases/download/v$VERSION/wglink_${VERSION}-1_amd64.deb"
sudo apt install "./wglink_${VERSION}-1_amd64.deb"
# Fedora, RHEL and relatives: x86_64, aarch64 or armv7hl
curl -fsSLO "https://github.com/gureetk/wglink/releases/download/v$VERSION/wglink-${VERSION}-1.x86_64.rpm"
sudo dnf install "./wglink-${VERSION}-1.x86_64.rpm"
```

Or download the archive for Linux on amd64, arm64 or armv7:

```sh
VERSION=0.4.0 ARCH=amd64
curl -fsSLO "https://github.com/gureetk/wglink/releases/download/v$VERSION/wglink_${VERSION}_linux_$ARCH.tar.gz"
curl -fsSLO "https://github.com/gureetk/wglink/releases/download/v$VERSION/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "wglink_${VERSION}_linux_$ARCH.tar.gz"
sudo install "wglink_${VERSION}_linux_$ARCH/wglink" /usr/local/bin/
```

Or build it with Go 1.26 or newer:

```sh
go install github.com/gureetk/wglink/cmd/wglink@latest
```

The dashboard, `wglink ui`, is in a build of its own, **wglink-ui**. The
`wglink` packages and archives and `go install` above leave it out, so the
binary that reaches your nodes links only cobra and the YAML library
besides Go's own packages; the modules only the dashboard needs are in
wglink-ui alone. In the default build, `wglink ui` says where to get the
other one. wglink-ui has every command, and its binary is called `wglink`
too, so install one or the other. Releases after v0.4.0 have wglink-ui
packages and archives next to wglink's, named `wglink-ui` where those are
named `wglink` (`wglink-ui_${VERSION}-1_amd64.deb`,
`wglink-ui-${VERSION}-1.x86_64.rpm`,
`wglink-ui_${VERSION}_linux_$ARCH.tar.gz`); the package replaces the
`wglink` package. With Go, the `ui` build tag makes it:

```sh
go install -tags ui github.com/gureetk/wglink/cmd/wglink@latest
```

wglink runs on one machine, the *controller*, which can be one of the nodes
too. Every node needs:

- Linux with a POSIX `sh` (dash, bash and busybox's are tested), `ip`
  (iproute2) and `wireguard-tools` (`wg` and `wg-quick`), and the everyday
  tools that coreutils and busybox have, such as `awk`, `sed`, `install`
  and, for `discover` on a Proxmox host, `mktemp`.
- Root, or passwordless `sudo` for the user wglink connects as.
- The WireGuard kernel module, which Linux has included since 5.6, or
  `wireguard-go`. Where wglink runs `wg-quick` itself (a node without
  systemd), it runs it without `LOG_LEVEL`, so a `wireguard-go` started
  there writes no log.
- Optionally `ping` (for `status`; without it, a node's links are judged by
  handshakes alone, and `status` says they weren't tested), `flock` (so that
  two inventories' commands can't change the node at the same time; see
  "More than one inventory on a node") and systemd (so tunnels come back
  after a reboot, and a change that cuts wglink off from an SSH node can be
  undone; see step 5 of [How it works](#how-it-works)).
- For a network with preshared keys, `sha256sum` (from coreutils or
  busybox) on each member wglink runs scripts on.

## Quick start

```sh
wglink init                                         # writes wglink.yaml here
wglink node add pve1 --ssh root@192.168.1.10
wglink node add nas  --ssh admin@192.168.1.20 --sudo
wglink node add pi   --ssh pi@192.168.1.30 --sudo
wglink connect pve1 nas pi --name lab
wglink plan
```

`node add` connects once to check the machine and tells you if anything is
missing:

```console
$ wglink node add nas --ssh admin@192.168.1.20 --sudo
Added node nas.
nas is reachable (debian; wireguard-tools installed).
```

`plan` connects to every node, works out addresses and shows what would
change. Nothing is changed yet:

```console
$ wglink plan
network lab   wg-lab   10.99.0.0/24   udp/51820
  + pve1  10.99.0.1       new interface, 2 peers, new key
  + nas   10.99.0.2       new interface, 2 peers, new key
  + pi    10.99.0.3       new interface, 2 peers, new key

3 to create, 0 to change live, 0 to restart, 0 to remove.
Run "wglink apply" to make these changes.
```

`apply` shows the same plan, asks for confirmation, then makes the change:

```console
$ wglink apply
...
Apply these changes? [y/N] y

  pve1: created a key for wg-lab
  nas: created a key for wg-lab
  pi: created a key for wg-lab
  pve1: created wg-lab
  nas: created wg-lab
  pi: created wg-lab
Done.
```

Then `wglink status` checks every pair; [Status](#status) says what it
reports. After that, change `wglink.yaml` with commands or by hand, and run
`plan` and `apply` again. For example, giving `pi` a fixed address restarts
only `pi`'s interface:

```console
$ wglink ip lab pi .50
$ wglink plan
network lab   wg-lab   10.99.0.0/24   udp/51820
  ~ pve1  10.99.0.1       peer pi: allowed IPs 10.99.0.3/32 -> 10.99.0.50/32 (live)
  ~ nas   10.99.0.2       peer pi: allowed IPs 10.99.0.3/32 -> 10.99.0.50/32 (live)
  ~ pi    10.99.0.50      address 10.99.0.3/24 -> 10.99.0.50/24 (restart)

0 to create, 2 to change live, 1 to restart, 0 to remove.
Run "wglink apply" to make these changes.
```

## Reaching machines

| How | Example | Notes |
| --- | --- | --- |
| SSH | `--ssh root@192.168.1.10`, `--ssh pi-garage` | Uses your OpenSSH client, keys and `~/.ssh/config`. Runs in batch mode, so it needs key-based login. Opens one connection per node and reuses it; ssh keeps it open for 60 seconds after wglink ends, so the next command starts at once. |
| Local | `--local` | The machine wglink runs on. |
| Exec | `--exec "docker exec -i web"` | Any command that runs `sh -s` with stdin attached. |
| Proxmox container | `--pct 101 --via pve1` | Runs `pct exec` on the Proxmox host node `pve1`. |
| Proxmox VM | `--qm 200 --via pve1` | Runs commands through the QEMU guest agent (`qm guest exec`), so the VM needs `qemu-guest-agent` and no SSH. |

Add `--sudo` to SSH and local nodes to use `sudo -n` when the login isn't
root. wglink never asks for or stores a password.

An SSH node's destination is a host or address, `user@host`,
`ssh://user@host:port` or the name of a `Host` entry in `~/.ssh/config`. A
host name or alias, and a user, may hold letters, digits and `.`, `_` and
`-`. A user may also contain `+` and `@` (`me@example.com@host`), outside a
URI: ssh reads a `+` in a URI's user as a space. An IPv6 address is
written as it is, with the zone of a link-local one if it has one
(`root@fe80::1%eth0`), and not in a URI, where ssh doesn't read it.
A port goes in the URI form only, as `host:port` isn't one ssh reads.
Nothing else is accepted, so a value can't hold a character that a
`ProxyCommand` or `Match exec` line of your ssh config, which can expand the
user and host into a shell command, would read as more than a word. A jump
host, an IPv6 address with a port or a login with other characters belong
in a `Host` entry of `~/.ssh/config`, which the `ssh:` value then names.
wglink runs `ssh` and `ssh -G` with your own `~/.ssh/config` and the
system's `/etc/ssh/ssh_config`. Set `WGLINK_SSH_CONFIG` to the path of
another file to use that one instead of both: wglink passes it to `ssh -F`,
for every SSH node, and with `-F` ssh reads neither of the others. So put
what you need from `/etc/ssh/ssh_config` in that file, or end the file with
a `Host *` line and `Include /etc/ssh/ssh_config`, which reads the system
file after your own entries, as ssh does without `-F` (an `Include` under
another `Host` line counts for that host only).

The shared connections' sockets are in a `wglink-ssh` directory that only you
can enter: in `$XDG_RUNTIME_DIR` if that is set, else in your cache directory
(`~/.cache`, or `~/Library/Caches` on a Mac). A socket's path can't be long (104
bytes on macOS, 108 on Linux), and ssh adds 58 to the directory's, so wglink
uses a directory only if its own path is at most 45 bytes. A directory it
can't make, or can't keep to you alone (a link, or one that isn't yours), is
passed over too. If neither fits or can be used, as with a long home
directory and no `$XDG_RUNTIME_DIR`, or a `$XDG_RUNTIME_DIR` you can't
write, it uses `/tmp/wglink-ssh-UID`, with your user number as UID, and
refuses one that is a link or isn't yours. If none fits or can be used, it
says so, with each directory and why, and what to do: set
`XDG_RUNTIME_DIR` to a short directory of yours.

On a Proxmox host that is already a node, `wglink discover` lists its
containers and VMs with their addresses. With `--add`, it adds the running
ones as nodes, reached through the host:

```console
$ wglink discover pve1 --add
VMID   TYPE   NAME             STATUS    ADDRESS         NODE
101    lxc    media            running   192.168.1.101   media (added)
102    lxc    test             stopped   -               -
200    qemu   home-assistant   running   192.168.1.200   home-assistant (added)
201    qemu   win11            running   -               QEMU guest agent is not running

Added media, home-assistant. Next, put them in a network: wglink net join NETWORK media home-assistant
Left out win11 201 (QEMU guest agent is not running); add it by hand, for example with --ssh.
```

A guest is named after itself. If a node already has that name, the VM ID
goes after it (`web-101`), and if that is taken too, a number from 2 on
(`web-101-2`). `--add` never replaces a node that is already there.

Peers dial each node at its **endpoint**. For SSH nodes the endpoint is the
host that SSH connects to (as `ssh -G` resolves it), so most nodes need
nothing more. Other nodes need `--endpoint ADDRESS`. A machine behind NAT that
nobody can dial gets `--endpoint none --keepalive 25`: it dials out to the
others and keeps the path open.

## Phones and other devices

Some peers are devices wglink can't reach, such as phones, tablets or a
friend's laptop. Add them as **manual** nodes. wglink gives them an address
and adds them to every other member's config, and you load their own config
on the device:

```sh
wglink node add phone --manual --keepalive 25
wglink net join lab phone
wglink export lab phone -o phone.conf    # makes the phone's key pair
qrencode -t ansiutf8 < phone.conf        # scan it with the WireGuard app
wglink apply                             # the other members accept the phone
```

The phone's private key is only in that exported config; wglink keeps just
the public key. If the device already has a key, pass its public key with
`--pubkey` instead. When the phone's config changes, for example because a
member joined or moved, `wglink plan` says so and `wglink export` gives the
new one.

`export` writes the config before it changes anything else: the peers'
preshared keys, the state file and a new public key in `wglink.yaml` follow
only once it is written. A config that can't be written, say because `-o`
names a directory or the program reading the output isn't there, leaves
everything as it was, so the export can just be run again.

An exported config holds the device's private key, so keep it out of git
if the inventory's directory is a repository: `wglink init` writes a
`.gitignore` there that lists `*.conf` (and the state file's backups and
the lock file), and leaves `wglink.yaml` and `wglink.state.json` to git.
`*.conf` also takes the file `-o` writes the config to first (below). A
directory that already has a `.gitignore` keeps it as it is; add those
lines to it, or write the config somewhere else with `-o`.

`-o` writes a new file that only you can read,
`.wglink-export-NUMBER.conf` beside the path, and moves it into place.
Stopping `export` with Ctrl+C or `kill` leaves no such file; if it is
killed outright in between (`kill -9`, the OOM killer, a power cut), the
file stays, with the private key in it, until you delete it. A path that
is already there must be a regular file: `export` refuses a symlink, a
FIFO or a device (`-o /dev/stdout` included), which the move would
replace with a file holding the private key. Leave `-o` out, or give
`-o -`, to print the config.

A device has one key pair for all its networks. When an export makes it a
new one, its configs for its other networks need the new private key too:
`export` names them, and `plan` lists each as needing an export until it is
exported again.

`plan` marks a device whose config needs an export with `!`. When that is
all that is left, `apply` has nothing to do, and `plan` ends "Nothing for
apply to change; 1 manual config to export." instead of "Everything is up
to date."; `plan --exit-code` exits 2 for it, as for a change.

## Hub and spoke

By default every member of a network connects to every other. With a hub,
members connect only to the hub, which passes traffic between them. This
helps when only one machine can be reached from everywhere, such as a VPS,
or for laptops and phones on the road:

```sh
wglink connect vps laptop phone --name road --hub vps
```

Spokes send the whole network's traffic to the hub, which passes it on.
wglink turns forwarding on for the hub's WireGuard interface alone, not for
the machine, and writes no firewall rule. Forwarding on an interface covers
what arrives on it, and that goes wherever the hub's routes lead: to the
other spokes, and also to the hub's own LAN or the internet, unless a
firewall rule on the hub stops it. Where a spoke must not reach beyond the
hub, add such a rule there. What arrives on the hub's other interfaces isn't
forwarded because of this.

wglink turns the forwarding on outside wg-quick, because on Ubuntu 26.04
AppArmor confines wg-quick and its `PostUp` hooks can't:
- each time wglink starts or restarts the interface;
- under systemd, each time `wg-quick@IFACE` starts, at boot too, through a
  drop-in that wglink adds,
  `/etc/systemd/system/wg-quick@IFACE.service.d/wglink-forwarding.conf`, and
  removes with the interface or when the node stops being the hub.

Something else that brings the interface up, such as `wg-quick up` by hand
or an rc script at boot on a node without systemd, makes it anew with
forwarding off, and the spokes can't reach each other through the hub.
`plan` then lists the hub: "forwarding is off, turn it on (live)", counted
as a change, so `plan --exit-code` exits 2 for it. `status` notes it on the
hub's line ("forwarding is off", or which of IPv4 and IPv6 is), says so
under the report, and its `--exit-code` exits 2 until it is on. `apply`
turns it on, and nothing else: it writes no file and doesn't restart or
reload the interface, so there is no change for the node's timer to undo,
and it sets none. Until then, or for good, you can turn it on yourself, as
in `sysctl -w net.ipv4.conf.wg-road.forwarding=1` after `wg-quick up`. A
manual hub's exported config still turns it on with `PostUp` lines, since
wglink can't run anything there.

Hubs set up by wglink 0.4 or earlier have those `PostUp` lines. For them,
`plan` shows "forwarding set outside wg-quick", and `apply` moves them over
live, without restarting the tunnel.

## Routed subnets

A member can carry traffic for a subnet behind it, such as its LAN, so the
other members can reach machines that don't run WireGuard:

```sh
wglink routes lab nas 192.168.50.0/24
```

The other members then send 192.168.50.0/24 through `nas`. For that to work:
- `nas` needs IP forwarding on. `plan` warns if it's off.
- Hosts on that LAN need a route back to the network through `nas`, for
  example on the router.
- No other member can be on that subnet itself, since it couldn't also route
  it through `nas`. `plan` stops you if one is.

In `wglink.yaml` the routes live on the member:
`nas: {routes: [192.168.50.0/24]}`.

## IPv6

Networks carry IPv4 by default. Add IPv6 inside the tunnels with `--ipv6`:

```sh
wglink connect pve1 nas vps --name lab --ipv6       # a random unique local /64
wglink net set lab --ipv6=fd12:3456:789a::/64       # or a fixed subnet
```

Each member gets the IPv6 address with the same host number as its IPv4
one, so `10.99.0.5` goes with `fd12:3456:789a::5`. The random subnet follows
RFC 4193: its 40-bit global ID comes from the operating system's random
source, so networks set up apart, by one controller or by several, are very
unlikely to clash if you join them later. `plan` shows it as `IPv6 not
chosen yet`, since each plan would draw another. The first `apply`, or
`export` for a manual node, picks it and records it, like the IPv4 subnet,
and it's kept from then on.

In a hub network, the hub forwards IPv6 for its WireGuard interface alone on
Linux 6.17 and later. Older kernels forward IPv6 only with it on for the
whole machine (`net.ipv6.conf.all.forwarding=1`), and `plan` warns until it
is. Endpoints can be IPv6 addresses too.

## Preshared keys

WireGuard can mix a preshared key into each pair's handshake on top of the
key pairs, a second layer that guards against a future break of Curve25519.
Turn it on for a network:

```sh
wglink connect pve1 nas vps --name lab --psk
wglink net set lab --psk          # or for an existing network
```

`apply` then makes a key for every pair of peers and stores it on both, as
`/etc/wireguard/IFACE.psk.PEER` with mode 0600, before either config uses
it. `plan` compares keys by their SHA-256 hashes, so it can tell when a pair
doesn't match, or a new key isn't loaded yet, without the keys leaving the
nodes. The nodes need `sha256sum` for that: `plan` reports a member without
it as a problem, and `apply` makes no keys until it's installed.
`wglink rotate` replaces a member's preshared keys along with its key pair.
An `apply` that writes only one member of a pair, with `--node` or while the
other is unreachable, keeps the key the two share in its config: it loads a
key it has stored for the other only if its own config has that key already
or the other's config has it. So when an `apply` stops after storing a new
key on one member and before the other, the pair goes on with the key it
had, `plan` says so, and the next `apply` of both loads or replaces it. The
same goes for a member whose key file for the other is gone: it keeps the
key its config has until both are applied.
A key file that `wg` can't read, say after a hand edit, gets a new key when
`apply` covers both members of the pair; an `apply --node` that covers only
one keeps the key its config has and leaves the file alone, as above. A node
never puts such a file into a config: it stops with an error that names the
file, and `wglink rotate` replaces it. For a phone, each `wglink export`
makes new keys: its peers store theirs, and the config carries the phone's. A peer that can't store its key once
the config is written doesn't stop the others; `plan` then asks for the
phone to be exported again, naming that peer.

## Rotating keys

`wglink rotate` makes new key pairs on the members themselves and gives the
new public keys to their peers:

```sh
wglink rotate lab          # every member of lab that wglink reaches
wglink rotate lab nas pi   # only these
```

Like `apply`, it shows the plan and asks before changing anything. Members
load their new keys live. In a network with preshared keys, a rotated member
also gets a new one for each of its pairs. If a rotation stops partway, the
next `plan` finds the configs and interfaces still on an old key, and
`apply` finishes the job.

A manual node's private key is only on the device, so it gets a new pair
from `wglink export lab phone --new-key`. Load that config on the device,
then run `wglink apply` so its peers take the new public key. If the device
is in other networks too, export it for each of them and fill in the new
private key: `plan` lists them until then.

## Removing nodes and networks

`apply` also takes away what `wglink.yaml` no longer has. On each node it
stops the interfaces that this inventory set up and that aren't wanted any
more, and deletes their configs and keys, and a hub's drop-in:

```sh
wglink net leave lab pi    # pi loses wg-lab, and the others drop it as a peer
wglink net rm road         # every member loses wg-road
wglink apply
```

Take a node out of its networks and apply before `wglink node rm`, since
wglink can't reach a node once it's out of the inventory. If the node is
removed first, `plan` names the interfaces left on it, to delete by hand,
and `apply` forgets them.
wglink never removes a config it didn't write, and takes down only WireGuard
interfaces: where the name of a config it wrote is that of some other kind
of link on the node, it deletes its own files and leaves the link, and both
`plan` and `apply` say so.

"This inventory" means what `wglink.state.json` records: wglink removes an
interface only if the state file has the node as a member of the
interface's network. The marker in a config says that wglink wrote it and
for which network, but not from which inventory, and a node can be in more
than one (see "More than one inventory on a node"). An interface with the
marker that the state file doesn't record is left alone, and `plan` lists
it in a warning:

```
warnings
  pve1: wg-road there has wglink's marker, for a network named road, but this
  inventory's state file doesn't record it, so wglink leaves it alone; it may
  be another inventory's. If it is a leftover of this one, "wglink apply
  --node pve1 --prune wg-road" removes it
```

Such leftovers are what remains of a network that was deleted from
`wglink.yaml` while the state file was lost. `--prune IFACE` on `plan` and
`apply` removes the interface of that name, with its config and its keys,
on every node the plan asks where it has the marker and isn't recorded;
`--node` narrows that to some nodes, and the plan lists each removal before
anything happens. The flag can be repeated. wglink asks only nodes that are
members of a network being planned, so a leftover on a node that is in no
network any more isn't seen: delete it there by hand.

Some removals change only the state file, and `plan` marks them
"forget only": a node taken out of `wglink.yaml`; a manual node in a
network it left, whose config you delete on the device; and a member whose
interface is already gone from its node, as when the connection dropped
after the node had removed it and before `apply` heard back. `apply`
forgets those members without running anything on the node, and a network
deleted from `wglink.yaml` leaves the state file with its last member. A
node that can't be reached keeps its record until it can, and one that
`--node` leaves out keeps it until a run that includes it: `apply` forgets
only what its plan lists.

```
remove
  - nas wg-old   network removed from wglink.yaml; its config is no longer on nas (forget only)

0 to create, 0 to change live, 0 to restart, 0 to remove. 1 to forget in the state file only.
```

## The inventory

Commands such as `wglink node add` and `wglink connect` edit `wglink.yaml`
for you, keeping its comments and layout. You can also edit it by hand.
wglink looks for it in the directory given by `--dir` or `$WGLINK_DIR`, or
else in the current directory, then `~/.config/wglink`. When it takes the
one in the current directory, it says which file on stderr, once per
command (stdout, and what `--json` prints, stay as they are); `--dir` and
`$WGLINK_DIR` name the inventory you mean and leave the notice out. Treat a
`wglink.yaml` as you would a script: wglink runs what it says (see
"Security" below). A typical file:

```yaml
version: 1

defaults:
  pool: 10.99.0.0/16 # automatic subnets come from here
  prefix: 24 # size of each automatic subnet
  port: 51820 # first listen port tried

nodes:
  pve1:
    ssh: root@192.168.1.10
  nas:
    ssh: admin@nas.lan
    sudo: true
    endpoint: 192.168.1.20
  ct101:
    pct: {via: pve1, vmid: 101}
    endpoint: 192.168.1.101
  laptop:
    local: true
    endpoint: none
    keepalive: 25

networks:
  lab:
    members:
      pve1: auto
      nas: ".10" # pinned: last octet 10, so 10.99.0.10 in 10.99.0.0/24
      ct101: auto
  laptop-nas:
    members: [laptop, nas]
```

Each node is reached one way, with `ssh`, `local`, `exec`, `pct`, `qm` or
`manual`; see [Reaching machines](#reaching-machines) and
[Phones and other devices](#phones-and-other-devices). Its other settings
are optional:

| Setting | Default | |
| --- | --- | --- |
| `sudo` | off | become root with `sudo -n`, on `ssh` and `local` nodes |
| `endpoint` | for `ssh` nodes, the host SSH connects to | address peers dial: a host, with `:port` if it isn't the network's, or `none` |
| `keepalive` | the network's | seconds between keepalives to its peers, for a node behind NAT |
| `service` | `auto` | how tunnels start: `systemd` uses `wg-quick@IFACE`, so they come back after a reboot; `none` runs `wg-quick` alone; `auto` picks systemd where it runs |

Each network becomes one WireGuard interface on each member (`wg-lab` here)
with every other member as a peer. A node can be in several networks. A
network's members are a list of node names, or a map from each name to its
address: `auto`, a host part such as `".10"`, or a full address. A host
part replaces the last octets of the subnet's address: `.10` is `10.99.0.10`
in `10.99.0.0/24`, and `.1.10` is `10.99.1.10` in `10.99.0.0/16`. It is not
a count from the start of the subnet: in `10.99.0.64/26`, `.74` is
`10.99.0.74`, and `.10` is outside the subnet, which the error says along
with the subnet's usable addresses. A member that routes subnets is written
`nas: {ip: ".10", routes: [192.168.50.0/24]}`, where `ip` can be left out.
Each value is a single value, and each key is given once. The commands
turn a list into a map when a member first gets an address or routes,
keeping each member's comments, and leave a map a map from then on. When a
member's routes are cleared (`wglink routes lab nas`), `{ip: ".10", routes:
[...]}` goes back to `".10"`, or to `auto` without an `ip`, unless the
member's map is laid out over lines or has a comment inside.

Network settings, all optional:

| Setting | Default | |
| --- | --- | --- |
| `subnet` | the first free `/24` in the pool | IPv4 subnet for tunnel addresses |
| `port` | the first port from 51820 free on every member | UDP listen port |
| `iface` | `wg-NAME` | interface name: 1 to 15 letters, digits, `-` and `_`, starting with a letter or digit, and not `all`, `default` or `interfaces` |
| `mtu` | chosen by wg-quick | |
| `keepalive` | off | seconds between keepalives, for members behind NAT |
| `hub` | none: a full mesh | member the others connect through |
| `psk` | off | a preshared key for each pair of peers |
| `ipv6` | off | `auto` for a random unique local /64, or a subnet |

A network's interface name must be free on each member, or belong to an
interface wglink set up there. `plan` reports a problem otherwise, and
`apply` changes nothing:

- A member already runs a WireGuard interface of that name without a config
  from wglink, as one set up by systemd-networkd, NetworkManager or
  `wg-quick up` with a config elsewhere does. `--adopt` replaces it: wglink
  takes it down and starts its own in its place. That can't be undone:
  wglink has no config to start the earlier interface from, so if the
  change cuts wglink off, the node's timer (see "How it works") takes
  wglink's interface down and the earlier one stays down too. `plan` warns
  of this. Don't replace the interface that your SSH connection to the node
  runs through. Or give the network another name with
  `wglink net set NETWORK --iface NAME`.
- The name is that of a link that isn't a WireGuard interface, such as
  `eth0`, `tun0` or a bridge. wglink never changes such a link, with or
  without `--adopt`: give the network another name.
- A member has a config of that name with wglink's marker that this
  inventory's state file doesn't record. It can be another inventory's,
  also for a network of the same name. Or it is this one's own: after the
  state file was lost, or on a node that was taken out of `wglink.yaml`
  with its interface still on it and added again. If it is this one's,
  `wglink state rebuild` records it again. `--adopt` takes it over: the
  plan line starts with "take over a config this inventory has no record
  of", and whoever else manages that interface will find it changed. Or
  give the network another name.

Whatever it takes over, `--adopt` gives the interface a new key pair, made
on the node, also when a key file of that name is there already: that file
may be someone else's. The plan line says "new key, as --adopt always
makes one".

What wglink picks is recorded in `wglink.state.json` next to the inventory, so
addresses don't move when you add members later. The state file holds public
keys, addresses and hashes, and no secrets. Keep both files together, for
example in a private git repository. The state file is also what tells
wglink which interfaces on a node are this inventory's: without it, `plan`
stops at every config it would otherwise change, and says so.

`wglink state rebuild` puts the state file back together from the configs
on the nodes, for the networks `wglink.yaml` has, when the file is lost,
damaged or out of date. It goes member by member:

- A member whose config it can read is recorded from that config: its
  address, its public key and the hash of the config.
- A member it can't read, because its node is unreachable or has no config
  wglink could have written for the network, keeps what the state file
  records for it. If the member's peers have another address or key for
  it, rebuild says so and keeps the record.
- A member it can't read that the state file doesn't know either, as after
  the file was lost, is taken from its peers' configs: its address only if
  every peer that gives it one gives the same, and its public key only if
  every peer that names it gives the same valid key and no other member has
  it. Otherwise rebuild records no address, or no key, and says which peers
  disagree; plan leaves a member without a key out of its peers' configs
  until it can be reached and applied again. Where one peer's config is all
  there is to go by, the output says so, as in "pve1's config alone": that
  is one node's word, with nothing to check it against.

A network's subnet and port are the ones its members' configs agree on. If
they disagree, as after one config was edited by hand, the value the state
file records decides, then the one `wglink.yaml` pins, then the one most
configs have. One config alone doesn't replace what the state file
records, as when the other members' nodes are down, unless it is the
network's only member; rebuild says so and keeps the state file's value.
Rebuild lists the members that differ, and `plan` shows the change that
brings them back. If none of these settles it, or no member's config could
be read, the network's record stays as it is, and rebuild says what to
pin. If it is the state file that is out of date, pin the subnet or port
the configs have (`wglink net set NETWORK --subnet SUBNET`) and rebuild
again. A config whose addresses wglink couldn't have written,
such as one without an IPv4 address, isn't used, and rebuild says why.
What else the state file records stays: networks you leave out with
`--net`, networks no longer in `wglink.yaml` and members that left a
network. What is left of a network deleted in the meantime takes `--prune`
(see "Removing nodes and networks").

Rebuild reads the nodes, shows what it found and then saves. If it couldn't
reach a node, which it lists as `unreachable:` with the reason, or couldn't
read the state file, it asks before it saves; `--yes` saves without asking.
Run it again once the node is back, to record that member from its own
config. The file rebuild replaces is kept beside the new one under a name
with the time in it, in UTC, such as
`wglink.state.json.20261205T143012Z.bak`, and with the file's permissions.
No rebuild writes over an earlier copy; delete the ones you no longer need.

Rebuild can't tell this inventory's interface from another inventory's for
a network of the same name: both configs carry the same marker (see "More
than one inventory on a node"). On a machine that is a node in both, it
records whichever config has this network's interface name as this
inventory's own. Where the state file records the network but not that
member, rebuild's line for the member says `its config, new to the state
file`. If that config isn't this inventory's, put back the copy rebuild
kept and give one of the two networks another interface name
(`wglink net set NETWORK --iface NAME`) before you apply. Without a state
file rebuild has nothing to compare with, so check such members yourself.

wglink checks the state file each time it reads it. A file that is cut off
or isn't JSON, one of another version, or a value wglink never records,
such as a `null` entry, a subnet of the wrong family or size, an interface
name no interface can have, or a member address with a zone, stops every
command but `state rebuild` with an error that says what is wrong and,
for a value, names the network and member. Correct the file, or run
`wglink state rebuild`: it shows the error, asks, keeps the file under
another name as above and starts from what the nodes have. `--net` isn't
for that case, as the networks left out would lose their records.

A member address outside its network's recorded subnet, or at the subnet's
network or broadcast address, is different: a change of subnet or prefix
that `apply` hasn't carried to every member yet leaves one behind, because
the apply was limited with `--node` or stopped partway. wglink drops such an
address when it reads the file, and `plan` warns about it, naming the
network and the member; the member gets a new address in the subnet at the
next `apply`. wglink no longer writes such addresses itself, but older
versions did.

### One command at a time

Only one wglink command at a time changes an inventory. A command that
changes `wglink.yaml`, the state file or a node holds a lock on the
directory while it does: `apply`, `rotate`, `export`, `state rebuild`, the
commands that edit `wglink.yaml` (`node add`, `net join`, `connect` and the
rest) and the dashboard's forms and its apply. A second such command
started in the meantime stops at once and says that another wglink is
changing the directory; run it again when the first is done. `plan`,
`status` and the other commands that only read take no lock.

The lock isn't held while `apply` waits for your answer, or while the
dashboard shows a plan, so another command can run then. That is why
`apply`, `export` and `state rebuild` look again once they have the lock:
if `wglink.yaml` or the state file is no longer what the command read when
it made its plan, because another command or an editor changed it, the
command stops with nothing changed and says to run it again. The new run
plans from the files as they are. `discover --add`, which asks a Proxmox
host for its guests before it writes `wglink.yaml`, checks the same way
before it saves.

The lock is the empty file `.wglink.state.json.lock` beside the state file.
It stays there; a wglink that is killed leaves nothing locked. A build for
a system without file locks, such as Windows, can't take it: it says so
once, and then it is up to you to run one command at a time.

### More than one inventory on a node

A machine can be a node in two inventories: two directories, each with its
own `wglink.yaml` and `wglink.state.json`, such as yours and a colleague's.
Each inventory changes and removes only what its own state file records on
that machine:

- The other inventory's interfaces are listed in a warning and left alone.
  Their addresses, routes and listen ports count as in use, like anything
  else on the machine, so a new network here gets a subnet and a port that
  are free there.
- A network here with the name of the other inventory's interface, which is
  what two networks with the same name get by default, is a plan problem on
  that machine: give one of them another name with
  `wglink net set NETWORK --iface NAME`.
- `--adopt` and `--prune` are the two ways to change what another inventory
  set up, and both say what they will do in the plan. The other inventory's
  next `plan` then shows the difference: an adopted interface as edited, or
  as one it has no record of, and a pruned one as missing, to be made again.
- Each inventory has its own lock (see "One command at a time"), so their
  commands can run at the same time. On the machine itself only one of
  them changes files at a time: a wglink script that changes something
  there takes a lock on `/etc/wireguard` with `flock` first. A script that
  finds another at work waits up to ten seconds for it, then stops with
  nothing changed, and the command says that another wglink run is
  changing that node; run it again. The lock goes when the script ends,
  however it ends, and leaves no file. A machine without `flock` (it
  comes with util-linux, and with busybox where its build includes the
  `flock` applet, which Ubuntu 24.04's doesn't), or whose `flock` says it
  can't lock `/etc/wireguard`, has no such lock: there, don't let two
  inventories' commands change the machine at the same moment.
- An interface that `plan` found no config for is created only if the
  machine still has none when `apply` gets there. A config that appeared
  in between, as when the other inventory set up a network of the same
  name meanwhile, is left as it is; `apply` stops, and the next `plan`
  shows it as a config this inventory has no record of. The same goes for
  the interface's key, which `apply` makes before any config: if the
  machine has one by then that `plan` didn't find, `apply` stops there,
  before it records anything of that machine in the network.
- `wglink state rebuild` can't tell this inventory's config from the
  other's for a network of the same name and interface name, since it is
  the command that makes the state file: see "The inventory" for what it
  shows and what to do.

### Renaming an interface

Run `wglink net set NETWORK --iface NEWNAME`, or change the network's
`iface` in `wglink.yaml`, and apply. On each member, `apply` removes the old
interface with its config, its key and its preshared keys, then creates the
new one with a new key; the plan lists both. Members keep their addresses,
and the network keeps its subnets and port. Because the keys are new, a
manual node in the network needs a new export; the plan says so. If the
`apply` stops partway, run it again: a member whose old interface is gone
gets the new one at the same address. A member that an `apply --node` left
out keeps the old interface until an apply reaches it. The state file has
the new name by then, and wglink knows the old interface as its own by the
public key it records for that member; if that key is gone from the state
file or from the member, the old interface is listed in a warning, and
`--prune` removes it.

Older versions took any name `wg-quick` takes. wglink now refuses an `iface`
with a dot, `+` or `=`, one that starts with `-` or `_`, and `all`, `default`
and `interfaces`: `wg`, systemd or wglink's own file names read these as
something else. Until such a name is changed, wglink stops with an error
naming the network whenever it reads `wglink.yaml`, except in
`wglink net set`, which checks the whole file after its change and saves
nothing the check refuses. So `wglink net set NETWORK --iface NEWNAME`
renames the interface when that network's name is the only one refused.
With refused names in more than one network, every `net set` is refused,
with an error naming another network than the one you gave: change each
`iface` in `wglink.yaml` by hand instead (`wglink plan` lists them all).
`apply` can still remove the interface with the old name: wglink probes and removes
interfaces by the names it used to take, and names their systemd units in
full, so removing an old `wg9.service` leaves an unrelated `wg-quick@wg9`
alone. A name that starts with `-` is the exception: wglink won't pass one to
any tool, so take that interface down and delete its files by hand, then run
`wglink state rebuild --net NETWORK`.

## Status

`wglink status` asks every member for its live WireGuard state and pings each
link through the tunnel. Each pair gets one of these states:

| State | Meaning |
| --- | --- |
| `ok` | A handshake in the last 3 minutes, or a ping reply through the tunnel. |
| `idle` | No recent handshake, and nothing tested the link: `--no-ping` was given, or neither end has `ping` (the note says "not tested: no ping on ..."). |
| `down` | Both ends are up, but nothing gets through. |
| `missing` | An end isn't applied yet, or its interface is down or isn't WireGuard. |
| `unknown` | Neither end could be reached, or `wg` could show neither. |

One reachable end is enough to judge a link. Handshake ages are measured with
the clock of the node that saw them, so clock differences between machines
don't skew the result. Each node pings before it reads its handshakes, so a
handshake that a ping brings about counts, also where the peer drops ICMP.
A link is pinged from one end, the member listed first in the network that
isn't a manual node. The other end pings it after that, in a second round,
if the first end can't be reached, has no `ping` or gets no reply: where
only one end can start a handshake, as with a member nobody can dial
(`--endpoint none`) or a port forward missing on one side, only that end's
ping gets through. The two ends never ping at once: pings from both at once
start two handshakes that cross, and WireGuard drops both. If the other end
can't be reached for the second round, the link's note says so ("nas
couldn't be reached again").

Each member's line says `up`, `down`, `unreachable`, `not applied yet` or
`manual`, and what else is known: a link under the network's interface
name that isn't WireGuard (`down`, and its links `missing`), an interface
that `wg` can't show (its links are judged from the other end), a hand
edit since the last apply, a change an apply couldn't confirm, which
the node's timer undoes unless an apply settles it first (step 5 of
[How it works](#how-it-works)), and a hub whose interface doesn't forward
(see [Hub and spoke](#hub-and-spoke)).

For scripts and monitoring:

```sh
wglink status --exit-code     # exits 2 unless every link is ok, every node
                              # was reached, every member is up and
                              # every hub forwards
wglink status --json          # stable JSON: states, handshake ages, round trips, bytes
wglink status --net lab       # only some networks
```

In a script or a cron job, name the inventory with `--dir` or
`$WGLINK_DIR` (as in `wglink --dir ~/homelab status --exit-code`). Run in
the inventory's directory without them, every command prints a line on
stderr that says which `wglink.yaml` it took (see "The inventory"), and
cron mails it each time.

In the JSON, a member's `pending` is `armed` or `stale` while a change waits
for its confirmation, its `forwarding_off` lists the address families
(`ipv4`, `ipv6`) a hub's interface doesn't forward, and its `note` says
what else is known.

On a node, `sudo wglink status --local` shows that machine's WireGuard
interfaces without needing the inventory. Peers are named from the comments
wglink writes in its configs; an interface whose config wglink didn't write
is shown as `wg` reports it, without addresses or peer names. An interface
whose name wglink doesn't read (one with characters other than letters,
digits and `_=+.-`, or a leading `-`) is listed as not read. Where `wg`
can't list the interfaces, as under Ubuntu 26.04's AppArmor profile with a
`/run/wireguard`, only those wglink wrote configs for are shown, and status
says so. It also runs when no `wglink.yaml` is found.

`status --local --exit-code` exits 2 unless every interface is up and read
and every peer is `ok`: an interface not read, one `wg` can't show, a link
that isn't WireGuard and an incomplete list each count. So on a node where
`wg` can't list its interfaces, it always exits 2, as status can't vouch
for what it can't see. In `status --local --json`, `list_failed` is `true`
when `wg` couldn't list the interfaces, and each interface has a `pending`
and a `note` as members do (all three are left out when there is nothing
to say).

## Dashboard

The dashboard is in the wglink-ui build (see [Install](#install)); the
default build's `wglink ui` says where to get it.

`wglink ui` opens a dashboard in the terminal with every network and the
health of its links, checked again every 10 seconds (`--every` changes
that). Pick a network with the arrow keys, press `p` to see its plan, and
`a` to apply it after a confirmation, the same as `wglink apply`. A check
of the nodes gives each node 30 seconds to answer, as `wglink status` does,
so a node that is down doesn't hold the dashboard up for longer.

`ctrl+c` while an apply runs stops it, as it does `wglink apply`: the step
that is running is cut off and what was done is recorded. An SSH node with
systemd puts back a change it couldn't confirm (its timer, step 5 of
[How it works](#how-it-works)). Exec, local, `pct` and `qm` nodes, and SSH
nodes without systemd, have no such timer: there, a stop in the middle of a
restart can leave that interface down until the next apply, as a stopped
`wglink apply` does. The dashboard shows what the apply did and says it was
stopped; plan again to see what is left, and apply goes on from there. A second `ctrl+c` leaves the dashboard at once. Other keys do
nothing while an apply runs. If a form's save is still on its way when you
close the form with `esc`, its result no longer changes the screen: a
failure is dropped with the form, and a change that went through is
mentioned on the dashboard.

You can build networks there too. `n` adds a node: one reached over SSH, the
machine wglink runs on (`local`), a Proxmox container or VM, or a phone
(`manual`); an `exec` node is added with `wglink node add --exec`. `c`
connects nodes: check the ones to join, name a new network or one that
exists, and pick a hub, IPv6 or preshared keys for a new one. The dashboard
plans it next, so `a` applies it. Both forms change `wglink.yaml` the way
`wglink node add` and `wglink connect` do.

```
wglink  ~/infra/wglink.yaml  checked 12:04:05

NETWORKS       network lab   wg-lab   10.99.0.0/24   udp/51820
 ✓ lab 3/3       pve1  10.99.0.1       up
 ✗ road 0/1      nas   10.99.0.2       up
                 vps   10.99.0.3       up

                 pve1 <-> nas  ok    rx 45.8 MiB  tx 3.0 MiB
                 pve1 <-> vps  ok    rx 2.1 MiB  tx 9.3 MiB
                 nas <-> vps   ok    rx 878.9 KiB  tx 1.1 MiB

               All 3 links are ok.

↑/↓ network · p plan · c connect nodes · n new node · r check now · q quit
```

## How it works

1. **Probe.** For `plan`, wglink connects to every node in parallel and runs
   a read-only script that reports addresses, routes, UDP ports in use,
   WireGuard interfaces and whether each forwards, and the configs wglink
   wrote there, with keys and any line wglink didn't write left out (see
   "Security"). If `wg` can't list its interfaces on a node, `plan` reports
   that as a problem and names the command to check there: wglink then
   can't tell which UDP ports on the node are WireGuard's, its own
   included. That happens on Ubuntu 26.04 while a `/run/wireguard`
   directory exists, which AppArmor's profile for `wg` may not read.
2. **Resolve.** Pinned values come first, then values recorded from earlier
   runs, then new picks that avoid everything the nodes reported. Each
   network is resolved on its own. One that can't be, as when its subnet
   now overlaps an address that appeared on a member, is a plan problem
   for that network, or a warning when `--net` leaves it out, and the
   other networks are planned and can be applied with `--net`. What the
   broken network pins or has recorded, its subnets and its port, stays
   taken, so no other network is given them in the meantime. An interface
   wglink set up that this run doesn't remove, as one of a network deleted
   from `wglink.yaml` while `--net` names another, keeps running, so its
   port and addresses count as in use too.
3. **Diff.** wglink renders each member's `wg-quick` config and compares it
   with what's on the node. Peer changes can load live, but `wg-quick` reads
   the rest of the config only when the interface starts, so a restart is
   needed for:
   - a new address, port or MTU, and forwarding turned on or off (an
     IPv6 forwarding hook that has gone missing from a hub's config too);
   - a change to the routes: the subnets that peers carry beyond their own
     addresses, as with `wglink routes`, are added as routes only at start;
   - any line in `[Interface]` that wglink doesn't write there, such as a
     `PostUp`, `DNS` or `Table` added by hand, since a live load would leave
     what it did as it is. The plan line says "settings in [Interface] that
     wglink doesn't write", without the line.

   The plan marks each member `live` or `restart`, with the reason. A hub
   whose interface is up without forwarding, as after a start wglink
   didn't make, is a `live` change that only turns forwarding on ("forwarding
   is off, turn it on"), with nothing written and no timer.
   A config whose hash no longer matches the last
   apply was edited by hand, unless it is exactly the config wglink would
   write: then an apply stopped after putting it in place and before
   loading it, or before it heard back, and the plan restarts the
   interface to load it ("load the config that is there"). Without that,
   a node with no timer to undo the change (step 5) kept running the
   earlier config while `plan` said it was up to date.
4. **Apply.** First, missing keys are created on their nodes with
   `wg genkey`. Only public keys come back. Then each config is sent without
   its private key, and the node inserts the key as it writes the file. The
   change is loaded with `wg syncconf` or by restarting `wg-quick`, through
   systemd's `wg-quick@IFACE` where it's available, so tunnels come back
   after a reboot. Each write there also enables the unit, every time: one
   you disabled by hand is enabled again by the next `apply` that writes
   that member (`service: none` leaves systemd out). `wg syncconf` loads
   peers and keys only, so a node takes a live change only over the config
   the plan compared it with. If the node holds another one by then,
   because someone edited it or the node undid an earlier change in the
   meantime (step 5), the node changes nothing, `apply` stops, and the
   next `plan` starts from what is there. In the same way a node creates an
   interface only if it still has no config for it. A restart loads the
   whole config, so it doesn't depend on what was there before; the node
   still checks, as before, that the config it replaces has wglink's marker
   or `--adopt` was given.

   `apply` holds the inventory's lock from its first change to its last,
   and each script that changes a node holds a lock on that node while it
   runs (see "One command at a time" and "More than one inventory on a
   node").
5. **Confirm.** Before changing an SSH node, wglink arms a systemd timer
   there that puts the previous config back. After the change, it opens a
   new SSH connection and cancels the timer. If the change cut off the route
   wglink uses, the new connection fails, and a minute later the node undoes
   the change by itself. `--no-revert` turns this off.

   Only a node that wglink reaches over its own SSH connection, and that
   has systemd with `systemd-run`, gets the timer; `plan` warns about an
   SSH node without it. A local node is the machine wglink runs on, and
   wglink can't tell what an `exec` command goes through. A guest reached
   through an SSH host (`pct`, `qm`) has its host's connection: its own
   tunnel can't cut that, but a change to the host's can, for the guest as
   well, and only the host's timer undoes it. A change that cuts off a
   node of these kinds is not undone.

   An SSH node that wglink reaches at an address inside the subnet of a
   network it changes there can fail every time: the connection runs
   through the tunnel being changed, and a new key or address has to reach
   both ends at once, so the end written first is cut off from the other.
   A `wglink rotate` of nodes reached as `root@10.99.0.2` in a network on
   10.99.0.0/24 ends that way: the new connection fails, the timer undoes
   the change a minute later, and the next attempt does the same. `plan`
   warns about each such node ("wglink reaches it at 10.99.0.2, an address
   in lab's subnet 10.99.0.0/24, so a change to wg-lab there can cut
   wglink off from it"); the subnet is the one the plan gives or the state
   file records. Point the node's `ssh:` at an address that doesn't run
   through the tunnel, such as its LAN address, and give the node an
   `endpoint:` if it has none, since an SSH node's endpoint is its SSH host
   unless set. `plan` reads the host only as an address, as `ssh -G` gives
   it, so a host name that resolves into the tunnel isn't caught.

   A confirmation that arrives just as the timer runs out can't cross it:
   the node keeps one file per unconfirmed change, the confirmation and
   the timer each rename it before they act, and only the one whose rename
   works goes on. So either `apply` reports the change as kept and it is,
   or it reports that the timer undid it and the previous config is back.

   The timer puts back what was there before the change: the config, the
   interface up or down, its unit enabled or not, and a hub's drop-in. An
   interface the change created is taken down and its config deleted. One
   thing it can't put back: a running interface without a config in
   `/etc/wireguard` that `--adopt` replaced. The timer takes wglink's
   interface down, and the earlier one doesn't come back. `plan` warns
   before such a change, and `apply` says what the timer does when it can't
   confirm one. Until
   a change is confirmed, the node keeps what going back takes, including
   the preshared key files the new config stopped using. While a change
   waits, `plan` and `status` say so, and `plan` writes that member again even if its
   config already matches: an `apply` inside the minute sets the timer
   anew and confirms, which settles the change. The node notes in the
   change's file once its config is loaded, and `plan` settles the change
   live only then, or if the change was a live one. Otherwise it restarts
   the interface, which may still run the config from before, as after an
   apply that was cut off between putting the config in place and loading
   it: a live write loads no address or MTU. If the timer runs out
   before that `apply` gets to write, the node is back on the old config
   and refuses a live write; plan again. A restart goes ahead over it and
   loads the new config. While the timer is still undoing the change, the
   node refuses any write; plan again in a moment. If that one can't be
   confirmed either, the timer still goes back to the last config that was
   confirmed, however many tries lie in between. The timer doesn't outlive
   a restart of the node: a change that waited then stays, and `plan` says
   that it is unconfirmed until an `apply` settles it. If a write fails
   after the timer is set, as when the new config doesn't load, `apply`
   says that the node undoes the change.

The scripts are embedded in the binary and fed to `sh -s` over stdin. They
are tested under dash, bash and busybox. Only a few `WG_*` variables change
between runs, and each is validated and quoted. wglink counts a script as
done only when it prints what it prints on success, such as its last line,
not just when it exits with status 0. Where a node's answer can't
be read, wglink takes the safe reading: a user id that isn't a number is
not root, and `status` leaves out a ping whose time isn't a plain number of
milliseconds.

wglink keeps at most 32 MiB of what a command on a node prints, and 1 MiB of
its error messages. A command that prints more is stopped, and the call
fails with an error that says so, and so does a report holding a single line
over 1 MiB. The probe prints every route in every routing table on the node,
about 60 bytes each, so it reaches the limit at roughly 500,000 routes: a
node holding a full Internet routing table, about a million IPv4 routes and
a quarter of a million IPv6 ones, fails every command that probes it, such
as `plan` and `apply`. There is no setting for the limit yet. A hub with
10,000 peers stays well under it. Once a command has
exited, or run out of time, wglink waits at most 5 seconds for its output
to close, so something it left running, such as an SSH `ProxyCommand`,
can't hold wglink up.

## Security

- **An inventory is as trusted as a script.** wglink runs what
  `wglink.yaml` says to run. The `exec:` prefixes of its nodes are commands
  that run on the machine wglink runs on, with your rights, for `plan`,
  `status` and `wglink ui` as much as for `apply`; its `ssh:` values go to
  your `ssh`, which expands them in any `ProxyCommand` or `Match exec` line
  of your ssh config (and of the file `WGLINK_SSH_CONFIG` names). So read a
  `wglink.yaml` that someone else wrote before you run wglink next to it.
  `ssh:` takes only a host, user and port in the forms ssh reads (see
  "Reaching machines"), so it can't carry a command into those lines; `exec:`
  is the field that runs commands. A `wglink.yaml` in the current directory
  outranks the one in `~/.config/wglink`, as a project you downloaded and
  entered may hold one, so a command that takes it says which file on
  stderr; `--dir` and `$WGLINK_DIR` choose the inventory instead.
- **Private keys stay on their nodes.** Each is created with `wg genkey` on
  the machine that uses it, stored as `/etc/wireguard/IFACE.key` with mode
  0600, and never printed. The scripts hide keys in everything they report.
  The integration tests check that no private key appears in wglink's
  output, inventory or state. The one exception is a manual node: wglink
  can't run anything there, so `wglink export` makes its key and writes it
  into that one config, readable only by you.
- **Keys you can replace.** `wglink rotate NETWORK [NODE...]` makes new keys
  on the members and hands their peers the new public keys, all loaded live.
  If a rotation is interrupted, the next `plan` notices a config or
  interface still using the old key and loads the new one. It also notices
  a config wglink wrote whose `PrivateKey` line was deleted, or damaged so
  that `wg` can't read it, and writes it again; the node tells wglink only
  that the key is missing or unreadable. A key file that is gone gets a new
  key: the plan line says "new key, as its key file is gone", and when the
  state file recorded the old key, a warning says that the member's peers
  need an `apply` to take the new one. A key file that is there but that
  `wg` can't read, say after a hand edit, is a plan problem instead: wglink
  doesn't replace a key it can't read on its own, and
  `wglink rotate NETWORK NODE` does. Once the new
  key is loaded and confirmed, no file on the node holds the old one:
  wglink keeps no `IFACE.conf.prev` of a config whose private or preshared
  key was replaced or dropped, however the key's line was written, if
  someone edited the config on the node.
- **No keys left on the way.** While a script works, a new key or a config
  with keys in it is in a file beside its place in `/etc/wireguard` for a
  moment: `IFACE.key.new`, `IFACE.psk.PEER.new`, `IFACE.conf.new`, and the
  stripped copies `.IFACE.strip` and `.IFACE.strip.raw` that a live change
  loads; what `wg` and `wg-quick` print, which can quote a key, waits in
  `.IFACE.err`. Each script deletes those files at its last line, when a
  command fails, and on HUP, INT, PIPE and TERM, which is how a dropped
  connection or a stopped wglink ends it. A `kill -9`, an OOM kill or a
  power cut ends a script before it can: then those files stay, readable
  only by root, until wglink next writes that interface's config or
  removes the interface, which deletes them. So does `IFACE.conf.revert`,
  the copy of the config a change with an undo timer replaced, when the
  script that sets the timer or confirms the change ends that way. `apply`
  writes a config only when it has a change for it; `wglink rotate` also
  deletes a leftover `IFACE.key.new`. Each such file is made anew, readable
  only by root, never written through a file or link that already has its
  name. Removing an interface deletes every file wglink makes for it, and
  the config last, so a removal that is cut off can be run again.
- **Optional preshared keys.** With `--psk`, wglink makes a key for each
  pair from the operating system's random source and sends it to both
  members over the same connection as the scripts, on standard input. It
  never writes them on the controller; nodes report only their hashes. The
  tests fail if a preshared key shows up in any script's output.
- **Only wglink's own lines leave a node.** A node sends wglink a config
  only if wglink wrote it, and only the lines wglink writes, in the form it
  writes them: the private key is left out and preshared keys read
  `(set)`. The values on those lines are sent as they stand, so an edited
  address, port or `Endpoint` shows in `plan` as it is. Any other line,
  such as a comment, a `PostUp` hook, or a key written with other spacing
  or case, reaches wglink as
  `# (wglink hid a line here that it did not write)`, so a hand edit still
  shows as one without its text. Of a config wglink didn't write, a node
  reports only that it exists, its listen port and the public key of its
  private key, and `plan` asks for `--adopt` as before. A config's listen
  port goes as a number, also from a line wglink hides: `wireguard-go` on a
  host without IPv6 reports port 0, and `plan` needs the port to know it's
  the interface's own. Of an interface's forwarding, a node sends only
  `0`, `1` or `unknown`, never what the file holds. When a unit fails to
  start, a node sends the journal lines of that start alone, not earlier
  ones, where `wg-quick` logged the hooks of a config wglink didn't write.
  The node scripts run in the C locale, so a byte that isn't UTF-8 can't
  make them miss a line. They turn off the shell options a node's
  `SHELLOPTS` can turn on before their first line (`noglob`, `noclobber`,
  `xtrace`, `verbose`, `allexport`, `pipefail`), and run `wg-quick`
  without `SHELLOPTS` and `BASH_ENV`: it is a bash script, and under
  `xtrace` it would print the config it reads, private key and all.
- **Damaged key files refused, not quoted.** `wg` quotes a key it can't read
  in its error message. Before a node puts its private key and preshared
  keys into a config, it checks each file with `wg pubkey`, which never
  quotes one, and refuses a damaged file with an error that names the file
  and shows nothing of it; nothing on the node changes. Should `wg` quote a
  value all the same, the scripts hide it in what they send back, including
  the journal lines of a unit that failed to start.
- **Every public key checked.** wglink takes a public key only in the form
  `wg` itself takes: the standard base64 of 32 bytes, 44 characters, with
  nothing before or after. That goes for keys from nodes, from the state
  file, from peers' configs during `state rebuild` and from `wglink.yaml`. A
  bad key from a node is a plan problem, and a bad key in the state file
  stops wglink with an error naming the network and member, as does any
  other value in it that wglink never records. Two members of a
  network with the same key are a plan problem too: `apply` and `export`
  refuse until one of them gets a new key. The last check before a config
  goes to a node refuses anything that isn't exactly what wglink renders.
- **Plain interface names.** wglink creates interfaces only with names of
  letters, digits, `-` and `_`, which `wg`, `ip`, systemd and its own file
  names all read the same way, and names systemd units in full. It never
  asks `wg` about an interface named `all` or `interfaces`, which `wg show`
  reads as keywords, and it masks `wg`'s output by field only where each
  line has the fields it expects.
- **No secrets on the controller.** The state file holds public keys,
  addresses, and hashes of configs and preshared keys, with the secrets
  removed before hashing.
- **No shell on the controller.** wglink runs commands as argument lists.
  Values sent to remote shells are validated and single-quoted.
- **Bounded output from nodes.** A node can't make wglink hold more than
  32 MiB of its output and 1 MiB of its messages per command, or keep a
  command running past its timeout by holding its output open; see "How it
  works".
- **Nothing a terminal acts on.** Text that comes from a node or the state
  file, such as error messages, host, interface and guest names, is shown
  with every character a terminal would act on written out instead:
  escape sequences, other control characters, invisible characters such as
  bidirectional overrides, and bytes that aren't UTF-8 appear as `\x1b`,
  `\u202e` and so on, in the terminal, in `status --json` and in the
  dashboard. A node can't rewrite the plan above the "Apply these changes?"
  question or hide part of it. Messages keep their line breaks; names are
  kept to one line. A message over 16 KiB, or a name over 256 bytes, is cut
  short and ends with `[...]`.
- **Few modules in the binary that reaches your nodes.** Besides Go's own
  packages, `wglink` links cobra (with its pflag) for the commands and the
  YAML library for `wglink.yaml`, nothing else. The dashboard and the 19
  modules only it needs, for the terminal, the clipboard and Unicode text,
  are in the wglink-ui build alone (see "Install"), so they don't run on a
  controller that doesn't use the dashboard. `go.sum` pins every module of
  both builds.
- **Your SSH setup, unchanged.** wglink uses your SSH client in batch mode
  with your keys, agent and known hosts, and only ever runs `sudo -n`.
- **Hands off what it didn't set up.** wglink marks the files it writes,
  and an interface on a node is wglink's only if the config of that name
  there has the marker. It won't replace a config without the marker, or an
  interface that runs without a config from wglink, unless you pass
  `--adopt`; `plan` reports either as a problem, and the node's scripts
  refuse again before they change anything. It never removes anything for a
  name without a config it wrote. The marker doesn't say which inventory
  wrote a config, so that takes the state file as well: wglink changes a
  config with the marker only if its state file records it, or with
  `--adopt`, and removes one only if its state file records it, or with
  `--prune` and the interface's name. What another inventory set up on a
  shared node is listed and otherwise left alone. And whatever the files
  say, it takes down, deletes or loads a config into a link only if `wg`
  lists it as a WireGuard interface: an `iface` that is the name of another
  link on a member, such as `eth0`, is a plan problem that `--adopt` doesn't
  lift. If `wg` can't list its interfaces on a node, wglink changes no
  running interface there. It keeps the config that the last change
  replaced as `IFACE.conf.prev`, once that change is confirmed; a change
  that is undone leaves the file as it was. The copy is readable only by
  root, also when the config it replaced, one wglink took over, wasn't.
  wglink keeps no copy of a config of its own in which a key was replaced
  (see "Keys you can replace").

## Compared with other tools

- **Writing `wg-quick` configs by hand:** wglink writes the same files, but it
  handles keys and addresses and keeps every peer list in sync across
  machines.
- **Mesh VPN platforms** (Tailscale, Headscale, Netmaker, NetBird): those run
  an agent and a coordination service and handle NAT traversal and
  roaming. wglink suits machines that can already reach each other, such as a
  homelab, a rack or a few VPS hosts. Its result is plain WireGuard with
  nothing running in the background.
- **Configuration management** (Ansible and similar): wglink is narrower and
  knows WireGuard. It picks non-conflicting addresses, generates keys on the
  nodes, loads changes live and checks link health.

## Development

```sh
go test ./...          # unit tests; node scripts run under dash, bash and busybox if present
go test -tags ui ./... # the same for the wglink-ui build, with the dashboard's tests
go vet ./... && go vet -tags ui ./...
```

The dashboard's code builds only with the `ui` tag, and the default
build's `wglink ui` without it (`internal/cli/uistub.go`); a test checks
which modules each build links.

The integration tests in `test/integration` build the binary and run it
against real WireGuard interfaces in network namespaces. They change the
machine they run on, so they need root (or passwordless sudo) and an explicit
opt-in:

```sh
WGLINK_INTEGRATION=1 go test -tags integration -v ./test/integration/
WGLINK_INTEGRATION=1 go test -tags integration,ui -v ./test/integration/  # wglink-ui
```

CI runs them on every pull request, with the runner itself as a systemd
node. Each CI job runs for both builds.

To release, add the version's section to `CHANGELOG.md`, then push a `vX.Y.Z`
tag, or run the **release** workflow from the Actions tab with the version
(and, optionally, a commit). Either way it tests, builds the archives and
packages with `scripts/release.sh`, and publishes them. The packages come
from [nfpm](https://nfpm.goreleaser.com/) and `packaging/nfpm.yaml`; CI
builds them on every pull request and installs them on Debian and Fedora. To
redo a release, run the workflow with **replace** ticked. It removes the old
release and tag only after the new build passes.

The website is plain HTML and CSS in `site/`. Its docs pages are made from
this README and the commands' help by `go -C scripts/docgen run .`, and CI
fails if they're out of date. The **pages** workflow publishes the site with
GitHub Pages whenever it changes on `main`.

| Package | Role |
| --- | --- |
| `cmd/wglink` | entry point |
| `internal/cli` | commands, flags and output |
| `internal/config` | `wglink.yaml`: parsing, validation and comment-preserving edits |
| `internal/edit` | adding nodes and connecting them, shared by the commands and the dashboard |
| `internal/ipam` | subnet, port and address selection |
| `internal/engine` | plan, apply and status |
| `internal/node` | the embedded scripts and their parsers |
| `internal/runner` | local, SSH, exec, `pct` and guest agent transports |
| `internal/wgconf` | rendering, parsing and comparing `wg-quick` configs |
| `internal/state` | `wglink.state.json` |
| `internal/tui` | the `wglink ui` dashboard, built only with the `ui` tag |

## Roadmap

Ideas for later:

- Removing nodes and leaving networks from the dashboard.

See [CHANGELOG.md](CHANGELOG.md) for what each release added.

## License

[MIT](LICENSE)
