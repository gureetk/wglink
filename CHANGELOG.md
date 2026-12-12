# Changelog

Notable changes to wglink. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- The dashboard is in a build of its own, wglink-ui. The default `wglink`,
  which `go install` makes and the `wglink` packages and archives hold,
  leaves it out, and with it 19 of the 22 modules the binary linked: Bubble
  Tea and the terminal, clipboard and Unicode modules under it, one of them
  at an untagged commit. Besides Go's own packages it links cobra, pflag
  and the YAML library, so a fault or a compromise in a dashboard module
  no longer runs on a controller that doesn't use the dashboard, and the
  binary is about 1.8 MB smaller (with Go 1.27.4, the release's toolchain,
  wglink is 5.7 MB and wglink-ui 7.5 MB). `wglink ui` (and `wglink tui`)
  in the default build says where to get wglink-ui, the same release's
  packages and archives, which replace wglink, or
  `go install -tags ui github.com/gureetk/wglink/cmd/wglink@VERSION`, and
  exits 1. wglink-ui has every command, and its `wglink ui` is the
  dashboard as before. Telling whether a file is a terminal, which `apply`
  needs before it asks, is now wglink's own code.
- Public keys are checked wherever wglink takes one: from a node's probe and
  status, from `wglink.state.json`, from peers' configs during
  `state rebuild`, and from `wglink.yaml`. A key must be the canonical
  base64 of 32 bytes, as `wg` requires. Before, keys from nodes and the
  state file weren't checked at all, so a compromised node or an edited
  state file could put any text into its peers' configs, including lines
  such as a `PostUp` that wg-quick runs as root. A bad key from a node is
  now a plan problem naming the node and the network; a bad key in the
  state file stops wglink with an error naming the network and the member.
  The last check before a config goes to a node refuses anything but
  exactly what wglink renders.
- Two members of a network with the same public key are a plan problem, and
  `export` refuses too. A node could report another member's key, and cut
  that member off from the others, which kept only one peer for the key.
  `apply` also stops if a node reports another member's key when it makes
  a new one.
- `state rebuild` takes a member's public key from its peers' configs only
  if every reachable peer that names it gives the same valid key and no
  other member has it. Otherwise it records no key for that member and
  reports a problem naming the member and its peers, and plan leaves the
  member out of its peers' configs until it is applied again. Before, the
  first peer's config won, so a peer could vouch for its own key and
  receive an unreachable member's traffic. Rebuild's output now says when a
  key came from peers; a manual node's key comes from `wglink.yaml`.
- Interface names follow one rule wherever wglink creates something for
  one: 1 to 15 letters, digits, `-` and `_`, starting with a letter or
  digit, and not `all`, `default` or `interfaces`. Before, any name
  `wg-quick` takes was accepted, and some broke things wglink doesn't
  manage: with `iface: wg9.service`, writes restarted, and removing stopped
  and disabled, the unrelated `wg-quick@wg9`; with `iface: wg0.psk` beside
  `iface: wg0`, every write to `wg0` deleted the other's config and key; a
  name starting with `-` stopped the timer that undoes an unconfirmed change
  from working; names with `+` or `=` never started under systemd.
- `status` doesn't ask `wg` about an interface named `all` or `interfaces`,
  which `wg show` reads as keywords. A link renamed to `all` made status run
  `wg show all dump`, which printed every interface with its fields shifted
  past the mask: the private key and preshared keys reached the controller,
  and `status --local --json` printed preshared keys. Every line of a dump
  is also checked for the fields `wg` prints for one interface; a line
  without them is neither passed on nor read.
- `wglink.state.json` is checked for values wglink never records: a `null`
  network or member, an IPv4 subnet that isn't an IPv4 network address from
  /1 to /30, an IPv6 subnet that isn't an IPv6 network address from /32 to
  /120, and a member address that isn't IPv4, has a zone, or is set without
  a subnet. Such a file stops wglink with an error naming the network and
  member, which says to correct the file or move it aside and run
  `wglink state rebuild`. Before, these values were read as they were: a
  `null` entry or an IPv6 subnet in the IPv4 field made `plan` and `apply`
  crash, a `null` network or an address without a subnet made `status` and
  `net show` crash too, and an IPv4 subnet in the IPv6 field gave members
  IPv4 addresses as their IPv6 ones.
- Nodes send wglink only the configs it wrote, and only the lines it writes
  in them. Before, `plan`, `apply`, `status` and `state rebuild` received
  every config they asked about, also one wglink didn't write, with only
  lines starting with `PrivateKey` or `PresharedKey` masked: commented-out
  keys, secrets in `PostUp` and other hooks, keys written as `Private Key =`
  (which `wg` reads as a key), and, with GNU sed in a UTF-8 locale, which
  SSH passes on from the controller, a `PresharedKey` line holding a byte
  that isn't UTF-8, all reached the controller. Now a config wglink wrote
  arrives with every line that isn't one wglink writes, in the form it
  writes it, replaced by `# (wglink hid a line here that it did not
  write)`, so a hand edit still shows as one in `plan` and `status`; for a
  config wglink didn't write, a node reports only that it exists, its
  listen port and the public key of its private key, enough for `plan` to
  ask for `--adopt`. A config's listen port is sent as a number, also from
  a line wglink hides, so that where `wg` reports port 0 (`wireguard-go` on
  a host without IPv6) `plan` still knows the interface's own port and
  doesn't call it taken. This holds for every WireGuard interface on the
  node, also one of a network that `--net` leaves out of the run: before,
  `plan --net lab` on such a host warned that another network's port was
  already in use on a node the two share, and to pin a different one.
  Preshared key hashes are named only by a peer name in the form wglink
  writes. Every node script now runs in the C locale. Hashes of configs
  wglink wrote, and of exports, are unchanged, so nothing reads as edited
  after the upgrade. `status --local` shows an interface whose config
  wglink didn't write as `wg` reports it, without addresses or peer names.
- When a systemd unit fails to start, a node sends wglink the journal lines
  of that start alone, found by the unit's invocation id. Before, it sent
  the unit's last 15 lines, whatever start they came from, and `wg-quick`
  logs each hook it runs, so with `--adopt` or after a hand edit they could
  hold the hooks of the config the start replaced, secrets and all.
- In a network with preshared keys, a member without `sha256sum` is a plan
  problem naming the member, and `apply` refuses until it's installed.
  Before, its probe reported no hashes, which read as "no key", so every
  `apply` made new preshared keys for all its pairs and `plan` never
  settled. With `--node`, a member outside the nodes named gets a warning,
  and its pairs keep their keys.
- A probe that reports no user id, or one that isn't a plain number, counts
  as not root, a plan problem. Before, anything that didn't read as a
  number read as 0, root.
- wglink keeps at most 32 MiB of what a command on a node prints and 1 MiB
  of its messages. A command that prints more is stopped at once, and the
  call fails with an error that says so; in `plan` it's a problem, as an
  unreachable node is. Before, wglink kept everything, so a compromised node could
  stream output for the whole two-minute timeout on every connection and
  run the controller out of memory. The probe prints the node's whole
  routing table, so it reaches the limit at roughly 500,000 routes: a node
  holding a full Internet routing table now fails every command that probes
  it, such as `plan` and `apply`, which worked before. There is no setting
  for the limit yet.
- Text from nodes and from the state file is shown with every character a
  terminal acts on written out as an escape such as `\x1b` or `\u009b`:
  control characters, including ESC, DEL and C1 controls, other invisible
  characters such as bidirectional overrides, and bytes that aren't UTF-8.
  That covers the errors nodes print, host, OS, interface, route and guest
  names, Proxmox's guest statuses and errors, and network and member names
  from the state file, in `plan`, `apply`, `status` (also with `--json`,
  where they become `\uXXXX`, the same JSON value), `node add`, `discover`,
  `state rebuild`, error messages and the dashboard. Before, they were
  printed as they were, so a compromised node or a hostile guest name could
  rewrite the plan shown above the "Apply these changes?" question, hide
  lines or set the terminal's title. Messages keep their line breaks and are
  cut at 16 KiB; names are kept to one line and cut at 256 bytes.
- A node checks its private key file and each preshared key file with
  `wg pubkey` before it puts them into a config, and refuses a damaged one
  with an error that names the file, changing nothing. Before, `wg` read the
  damaged key in the config and quoted it in full in its error
  (``Key is not the correct length or format: `...'``), which wglink
  printed, and which under systemd also stayed in the system journal. A
  damaged preshared key file got that far when `apply --node` covered only
  one member of the pair, and a private key file when it changed after the
  probe. Should `wg` quote a value all the same, the scripts hide it in
  their errors and in the journal lines they report for a unit that failed
  to start: `Key is not the correct length or format (wglink hid the value)`.
- After a command exits or times out, wglink waits at most 5 seconds for
  its output to close. Before, something the command left running with
  the output open, such as an SSH `ProxyCommand` that outlived a killed
  `ssh`, held wglink up for as long as it ran, timeout or not. A command
  that exits 0 but leaves its output open counts as failed.
- A node script that is cut off no longer leaves keys in files beside
  their place. `write.sh` cleaned up from an `EXIT` trap alone, and
  `key.sh` and `psk.sh` not at all; dash and busybox sh don't run an `EXIT`
  trap when a signal ends them. So when a connection dropped or a script
  was killed in the middle, `/etc/wireguard` kept `IFACE.conf.new` or the
  stripped copies `.IFACE.strip` and `.IFACE.strip.raw`, with the private
  key and the preshared keys, or `IFACE.key.new` or `IFACE.psk.PEER.new`,
  and removing the interface didn't delete them. Every script now deletes
  what it has on the way when it ends on HUP, INT, TERM or PIPE as well,
  and removing an interface deletes every file name wglink uses for it.
  When wglink itself gets SIGINT or SIGTERM, a script it runs on a local or
  `exec` node now gets SIGTERM, so that it cleans up, and is killed only if
  it still runs five seconds later. Before, it was killed at once. (Over
  SSH the remote shell gets a hang-up, as before.)
- A key rotation, or the storing of a preshared key, that is killed
  outright (`kill -9`, the OOM killer, a power cut) no longer leaves its
  key on the way, `IFACE.key.new` or `IFACE.psk.PEER.new`, through later
  applies: the next write of that interface's config deletes it, as it
  deletes the other files a script killed that way leaves
  (`IFACE.conf.new`, `.IFACE.strip`, `.IFACE.strip.raw`, `.IFACE.err`).
  Before, only that interface's next rotation, the next preshared key
  stored for it, or its removal deleted them, and an apply with no key to
  make or store does none of those. Nothing can clean up after a script
  killed outright, so README now says that such a kill leaves those files,
  readable only by root, until wglink next writes or removes that
  interface; it said each script deleted them however it ended.
- Removing an interface deletes its config last. Since wglink removes only
  what a config it wrote marks as its own, a removal that was cut off after
  the config had gone left the key, the preshared keys and a hub's drop-in
  with nothing that would delete them.
- wglink's copies of a config it replaces (`IFACE.conf.prev`, and the
  backup its undo timer uses) are new files that only root can read. They
  were made with `cp -p`, so the copy of a world-readable config that
  wglink took over with `--adopt` was world-readable too, with the private
  key in it.
- After `wglink rotate`, no file on a node holds the keys that were
  replaced. `IFACE.conf.prev` kept the previous config, with the retired
  private key and preshared keys. wglink now keeps no copy of a config it
  wrote in which a key was replaced or dropped, and deletes the copy it had
  when the change is confirmed. A config wglink took over is still kept
  whole, as the only copy of what was there.
  - wglink finds the keys of the config it replaces the way `wg` reads
    them, so this also holds for a config whose key line someone wrote
    another way on the node, such as `PrivateKey=...`.
  - An `IFACE.conf.prev` that an earlier version left after a rotation
    still holds the old key until wglink next changes that interface.
    Delete the file by hand if that matters before then; wglink doesn't
    need it.
- Files that get a key (`IFACE.key.new`, `IFACE.psk.PEER.new`,
  `IFACE.conf.new` and the copies above) are made anew each time. They
  were written through whatever had the name already, which kept that
  file's mode and followed a symbolic link.
- `wglink export -o PATH` refuses a path that exists and isn't a regular
  file: a symlink (whatever it points to), a FIFO, a device, a socket or a
  directory, before it makes a key pair. The config goes to a new 0600 file
  that is moved into place, and the move replaced such a path with a file
  holding the device's private key; run as root, `-o /dev/stdout` replaced
  `/dev/stdout` itself, and `-o /dev/null` replaced `/dev/null`. Leave `-o`
  out, or give `-o -`, to write the config to stdout. Before, `-o -` wrote a
  file named `-`.
- The file `wglink export -o` writes the config to before it moves it into
  place is now `.wglink-export-NUMBER.conf`, beside the path, so the
  `*.conf` line of the `.gitignore` that `wglink init` writes keeps it out
  of git. It holds the device's private key and preshared keys, and an
  export killed outright between the write and the move (`kill -9`, the
  OOM killer, a power cut) leaves it there. Named `.wglink-export-NUMBER`,
  it escaped that `.gitignore`, and `git add -A` in an inventory kept in
  git took it. Ctrl+C and `kill` stop `export` without leaving it, as
  before.
- `ssh:` takes only what ssh takes for a user, a host and an alias: a host
  name or address, or the name of a `Host` entry in `~/.ssh/config`, with an
  optional `user@` before it (letters, digits, `.`, `_` and `-` in a name;
  a user may also contain `+` and `@`, as in `me@example.com@host`, outside
  a URI), or `ssh://[user@]host[:port]` (not with an IPv6 address, which
  OpenSSH 9.6 doesn't read there, and not with a `+` in the user, which ssh
  reads as a space there; a link-local address may carry its zone, as in
  `root@fe80::1%eth0`). A value starting with `-` was refused before. Any
  printable character was accepted, such as `;`, `$`, `` ` `` and `%`, which
  OpenSSH before 9.6 let a `ProxyCommand` or `Match exec` line of an ssh
  config that expands `%h`, `%r` or `%u` hand to a shell, so a value in
  `wglink.yaml` could run a command from a field other than `exec:`. A value
  that doesn't fit is refused where `wglink.yaml` is read, by `node add`
  and in the dashboard, with the character named and the forms that work.
  `root@host:22` was accepted and then failed to connect (ssh reads
  `host:22` as a name); it is refused now, and `ssh://root@host:22` is the
  way to give a port. Anything else, such as a jump host or a login with
  other characters, goes in a `Host` entry of `~/.ssh/config`, which an
  alias names.
- The README says that an inventory is as trusted as a script: its `exec:`
  prefixes run on the machine wglink runs on, with your rights, for `plan`,
  `status` and `ui` as much as for `apply`, and its `ssh:` values are
  expanded by your ssh config. It also documents `WGLINK_SSH_CONFIG`, the
  file wglink hands `ssh -F` in place of both `~/.ssh/config` and
  `/etc/ssh/ssh_config`: with `-F`, ssh reads neither, so put what you
  need from the system file in the named one, or `Include` it.

### Changed

- The dashboard's `ctrl+c` stops an apply that is running, as it does
  `wglink apply`. Before, every key was ignored while an apply ran, so a
  stalled apply could be ended only by closing the terminal. The apply's
  context ends, the step that is running is cut off, what was done is
  recorded, and the dashboard shows the apply's log with "Apply stopped by
  ctrl+c"; plan and apply again go on from there. An SSH node with systemd
  undoes a change it hadn't confirmed (its revert timer). Exec, local, `pct`
  and `qm` nodes, and SSH nodes without systemd, have no timer: a stop in
  the middle of a restart can leave that interface down until the next
  apply, as stopping `wglink apply` does. A second `ctrl+c` leaves the
  dashboard at once.
- The dashboard's status checks give each node 30 seconds, as `wglink
  status` does. They had the two minutes of plan and apply, so a node that
  was down held each check up that long. `engine.StatusTimeout` is the one
  value both use.
- A command that takes the `wglink.yaml` in the current directory, rather
  than the one named by `--dir` or `$WGLINK_DIR` or the one in
  `~/.config/wglink`, says which file it uses, once, on stderr: "wglink:
  using /path/wglink.yaml from the current directory; its exec: commands
  run here (--dir or $WGLINK_DIR picks another inventory)". A project you
  downloaded can hold a `wglink.yaml` that outranks your own, and `plan`,
  `status` and `ui` run its `exec:` prefixes. Standard output, including
  `--json`, and the exit status are unchanged; use `--dir` or
  `$WGLINK_DIR` to leave the notice out. A script or cron job that runs
  wglink in the inventory's directory and keeps stderr (cron mails it)
  gets the line on every run; name the inventory with `--dir` or
  `$WGLINK_DIR` there. Working in `~/.config/wglink` itself doesn't count
  as the current directory.

- `status --exit-code` also exits 2 when a node can't be reached or a
  member's interface isn't up, not only when a link isn't ok. A network of
  one member has no link, so before, its node could be unreachable or its
  interface down and `--exit-code` exited 0; and a node that couldn't be
  reached didn't count where its peer vouched for the link.
  `status --local --exit-code` also exits 2 for an interface it couldn't
  read (a name wglink doesn't read, one `wg` can't show, a link that isn't
  WireGuard) and when `wg` couldn't list the interfaces, so on a node where
  `wg` can't list them it always does.
- `status` says when a change an apply made on a member waits for its
  confirmation, as `plan` does: "a change waits for its confirmation" while
  the node's timer runs, "a change wasn't confirmed, and no timer will undo
  it" once the timer is gone, on the member's line and in the summary. Such
  a member's config no longer shows as "edited on the node since the last
  apply". `status --json` gives each member `pending` (`armed` or `stale`)
  and a `note`; `status --local --json` gives each interface the same, and
  `list_failed` when `wg` couldn't list the interfaces.
- `plan` with only exports left (a `!` line for a manual device, and
  nothing for `apply` to change) ends "Nothing for apply to change; 1
  manual config to export." instead of "Everything is up to date.", and
  `plan --exit-code` exits 2 for it, as for a change; it exited 0. `apply`
  still has nothing to do then.
- A second wglink command on an inventory that another one is changing now
  stops at once ("another wglink is changing ..."), also the commands that
  edit `wglink.yaml`. `apply`, `export` and `state rebuild` stop with
  "changed since this command read it ... run the command again" when
  `wglink.yaml` or the state file was changed between their plan and their
  first change, as by an edit made while `apply` waited at its prompt.
  Nothing is changed in either case. See "One command at a time" in the
  README.
- A build for a system without file locks (Windows) says once, on standard
  error, that it can't lock the inventory.
- `state rebuild` shows what it found before it saves, and asks first if it
  couldn't reach a node or couldn't read the state file; `--yes` saves
  without asking. In those two cases, without a terminal, it stops and saves
  nothing unless `--yes` is given. When every node answered and the state
  file could be read, or there is none, it has nothing to ask and saves,
  with a terminal or without. Its output lists each unreachable node with
  the reason, says "the state file" for a member that kept its record, and
  "new to the state file" for a member it recorded from its config while the
  state file records the network without it: on a node two inventories
  share, that config can be the other's.
- `state rebuild` keeps the file it replaces as
  `wglink.state.json.TIME.bak`, with the time in UTC, such as
  `wglink.state.json.20261205T143012Z.bak`, with the file's permissions,
  and no longer as `wglink.state.json.bak`. It keeps none if the new file
  says the same.
- The error for a state file wglink can't read now says to correct it or
  run `wglink state rebuild`, without moving the file aside first.
- `apply` removes an interface only if this inventory's `wglink.state.json`
  records it: the node as a member of the interface's network. Before, the
  marker in the config was enough. So what is left of a network that was
  deleted from `wglink.yaml` while the state file was lost is no longer
  removed by itself: `plan` lists it in a warning, and `--prune IFACE`
  removes it.
- A config with wglink's marker that the state file doesn't record is a plan
  problem where a network of this inventory wants that interface name on
  the node. That is what `plan` now says for every member after the state
  file was lost, instead of planning from scratch, and for a node that was
  taken out of `wglink.yaml` with its interface still on it and added
  again: run `wglink state rebuild`, which records what the nodes have, or
  pass `--adopt`, which also writes each config again.
- `apply` saves the state file before it writes a member's config, not only
  after, so a write that fails with the file already in place leaves a
  config the state file records.
- An interface of wglink's whose config was deleted from `/etc/wireguard`
  while it kept running now needs `--adopt` to be written again, since
  nothing on the node says any more that it is wglink's; one that is down is
  made again as before.
- `--adopt` also replaces a running WireGuard interface that has no config
  from wglink, not only a config wglink didn't write.
- A member address in `wglink.state.json` outside its network's recorded
  subnet, or at the subnet's network or broadcast address, is dropped when
  wglink reads the file, and `plan` warns about it, naming the network and
  the member; the next `apply` gives the member a new address in the
  subnet. wglink left such addresses behind itself after a change of subnet
  or prefix: when `apply` was limited with `--node` or stopped partway, and
  when `export` or `state rebuild` ran while `wglink.yaml` named another
  subnet than the state file. It no longer saves them, and it never saves a
  state file it would refuse to read.
- An `iface` outside the rule above stops every command that reads
  `wglink.yaml`, with an error that names the network and the rule, except
  `net set`. `wglink net set NETWORK --iface NEWNAME` renames it when it is
  the only name refused; with refused names in more than one network, such
  as old names on every network, edit `wglink.yaml` by hand, because
  `net set` saves nothing while another one remains. See "Renaming an
  interface" in the README. wglink
  still probes and removes interfaces by the names it used to take, so
  `apply` cleans up the old one.
- `wglink net set` no longer checks `wglink.yaml` before its change, only
  after it, before saving. So it can correct a setting the check refuses,
  such as an interface name older versions took, when every refused setting
  is in the network it changes. It still saves nothing the check refuses,
  so with refused settings in more than one network it saves nothing at
  all, and it still refuses a file that isn't an inventory at all, such as
  one with an unknown setting.
- Scripts on nodes name systemd units in full, such as
  `wg-quick@wg0.service` and `wglink-revert-wg0.service`, so systemd takes
  the whole interface name as the instance. For the names wglink creates
  these are the units it used before.
- A manual node's `pubkey` must be the canonical form `wg` takes. A
  non-canonical one, which `wg` refuses on its peers anyway, used to pass
  `wglink.yaml` validation and `node add --pubkey`.
- `--adopt` always gives the interface it takes over a new key pair: a
  config wglink didn't write, a WireGuard interface running without a
  config, or a config with wglink's marker that this inventory's state file
  doesn't record. Before, it used a key file of that name if one was
  there, which could be someone else's. The plan line says "new key, as
  --adopt always makes one".
- `plan` warns about an SSH node that wglink reaches at an address inside the
  subnet of a network the plan changes on that node (a subnet the plan
  gives or the state file records), as when every node is reached as
  `root@10.99.0.N` for a network on 10.99.0.0/24: "wglink reaches it at
  10.99.0.2, an address in lab's subnet 10.99.0.0/24, so a change to wg-lab
  there can cut wglink off from it". Such a change, `wglink rotate` or a
  new address above all, needs both ends to move together, so the end
  written first is cut off from the other: the apply can't confirm the
  change and the node's timer undoes it a minute later, at every attempt.
  The warning says whether a timer is there to undo it (`--no-revert`, or a
  node without systemd, have none) and to point the node's `ssh:` at an
  address outside the tunnel first. Only a host that is an address is read
  (as `ssh -G` gives it), not a name that resolves into the tunnel. Nothing
  else about `plan` or `apply` changes.
- `wglink init` writes a `.gitignore` that lists `*.conf` and
  `wglink.state.json*.bak` as well as the lock file, so an exported config
  (with a device's private key), which the README has the user write into
  the inventory's directory, the file `export -o` writes first and a
  killed export can leave, and the state file's backups aren't committed
  with it. A directory that already has a `.gitignore` keeps it, as before.
- Writing `wglink.yaml` or the state file never leaves it wider than 0644:
  a file that keeps its mode when rewritten (a file made private stays
  private) loses any permission that 0644 lacks. Before, a file someone had
  made group- or world-writable, or executable, was written back the same.

### Fixed

- A change that waits for its confirmation is settled with a live write
  only if its config was loaded. When an `apply` was cut off on a node
  with an undo timer, by a kill, the OOM killer or a power cut, between
  putting the new config in place and loading it, the next `plan` inside
  the minute found the new config in the file and settled the change
  with a live write ("settle a change that wasn't confirmed (live)"). A
  live write loads peers and keys, not an address or the MTU: the
  interface kept the ones from before, the state file recorded the new
  config, and every later `plan` and `status` said all was up to date.
  The node now notes in `/etc/wireguard/.IFACE.pending` (lines `@live`
  and `@loaded`) whether the write was a live one and when its load is
  done, the probe reports it, and `plan` restarts a waiting change whose
  interface is up and that isn't noted as loaded, saying that the node
  doesn't record that config as loaded. A change that was loaded, as
  after a confirmation that failed, or a live one, is settled live as
  before. A change left by an earlier wglink, whose file has no such
  line, is restarted. Nodes without a timer are as before: there the
  state file tells such a config apart.
- Node scripts no longer run with the shell options of a node's
  environment. Where a node's `sh` is bash and its environment exports
  `SHELLOPTS`, bash turns on the options named there before a script's
  first line: with `xtrace` or `verbose` the script, with the private and
  preshared keys it writes into a config, went to the node's stderr, which
  wglink shows when a script fails; with `noclobber` writing a hub failed
  at its forwarding setting; with `allexport` each variable a script set,
  its preshared keys among them, went into the environment of the programs
  it ran. Every script now turns off `noglob`, `noclobber`, `xtrace`,
  `verbose` and `allexport` first, and `pipefail` (next entry).
- `wg-quick` no longer prints a node's private key when the node's
  environment turns on bash's tracing, and a large config no longer loses
  a preshared key file it uses. `wg-quick` is a bash script, and bash
  turns on the options `SHELLOPTS` names, and runs the file `BASH_ENV`
  names, before its first line, whatever started it. With `xtrace` in
  `SHELLOPTS` where `sh` is dash or busybox (where it is bash, the change
  above turns it off for `wg-quick` too), or `set -x` in a `BASH_ENV` file
  on any node, `wg-quick` printed each line of the config it read, the
  private key with it, on the node's stderr, which wglink shows when the
  write then fails. wglink now runs `wg-quick` without either variable.
  Where `sh` is bash and `SHELLOPTS` has `pipefail`, a write (or, with an
  undo timer, its confirmation) could delete the preshared key file of a
  peer its config still uses, once the config was bigger than a pipe
  holds (64 kB on Linux, some hundreds of peers), and the next write
  stopped with "no preshared key for PEER". Every script now turns
  `pipefail` off where the shell has it.
- `apply --node` dropped from the state file a member that its plan didn't
  list: one that had left a network, on a node that `--node` left out,
  when that node had nothing of the network any more or was a manual node.
  `apply` now forgets a member only where its plan lists it, so such a
  member keeps its record until a plan that includes its node, such as one
  without `--node`, lists it as "forget only". For a manual node that left
  a network, that plan and its `apply` also say to delete its config there
  by hand; the old cleanup dropped the record without either line.
- SSH nodes work when the directory for ssh's shared connections is too
  long. Their sockets went to `wglink-ssh` in `$XDG_RUNTIME_DIR`, or in the
  cache directory when that wasn't set, and a Unix socket's path is limited:
  104 bytes on macOS, 108 on Linux, and ssh adds 58 to the directory's. With
  no runtime directory and a long home directory, as with a long user name
  on a Mac, every ssh command failed with `ControlPath too long`, and
  `status`, `plan` and `apply` reported each SSH node unreachable.
  wglink now uses a directory only if its path is at most 45 bytes, so a
  socket fits on every system, and else `/tmp/wglink-ssh-UID`, which it makes
  for the user alone and refuses if it is a link or belongs to someone else.
  If none fits, the error says so, and to set `XDG_RUNTIME_DIR` to a short
  directory. The README now says where the sockets are and that ssh keeps a
  connection open for 60 seconds after wglink ends, as it did.
- The dashboard no longer panics when a form's save fails after `esc` closed
  the form: "enter, then esc" on the node form with a name that is taken
  wrote the error onto a form that was gone. A form's result, a failure or a
  success, now counts only for the form that was saved and is still open.
  After `esc` a failure is dropped, and a change that went through is
  mentioned on the dashboard; a success used to put the dashboard up over a
  plan or an apply in progress. In the same way, `n` and `c` open their
  form only if the dashboard is still showing when the inventory has been
  read: `n` and then `p` before that opened the form over the plan, and `n`
  and then `c` replaced the first form with the second.
- Editing members kept no member comments. `wglink ip`, `wglink routes`
  and the dashboard's forms turn a list of members into a map when a member
  first gets an address or routes, and built the map from bare names: `wglink
  ip lab nas .10` on a commented list dropped every member comment. Once
  every member was automatic again (`wglink ip lab nas auto`,
  `wglink routes lab nas`, `wglink net leave`), the map went back to a list
  the same way. The comments now go along, and a map stays a map; a
  member's `{ip: X, routes: [...]}` goes back to `X` when its routes are
  cleared, unless it is laid out over lines or has a comment inside, and
  an address set on a member with routes goes first, as README writes
  it (`ip` came last). Moving an address into `{ip: ...}` no longer
  writes its comment twice.
- A member's `ip` and its routes must be single values, and each of a
  member's keys must be given once: `nas: {ip: [1, 2]}` read as `auto`,
  and `nas: {ip: .10, ip: .11}` as `.11`. Both are errors now, naming the
  member. `ip: ~` reads as `auto`, as `nas: ~` does.
- `status` on a node without `ping` counted every ping as one without a
  reply, so an idle link between two such nodes was `down`, `--exit-code`
  exited 2 and the dashboard showed a cross, while `ping` is optional. Such
  a node now tests nothing: the link is `idle` (or `ok` after a recent
  handshake), with "not tested: no ping on NODE" in its note.
- `status` read each node's handshakes before its pings, so a handshake a
  ping brought about didn't count: a link to a peer that drops ICMP showed
  `down` though the ping had just woken it. Nodes now ping first.
- `status` pinged each link from both ends at once. Through an idle tunnel
  both ends then start a handshake, the two cross and WireGuard drops both,
  so a link that works could read `down` ("no handshake yet, no ping
  reply"). A link is now pinged from one end, and from the other, after
  the first is done, only if the first can't be reached, has no `ping` or
  got no reply, as where only one end can start a handshake (a member
  with `endpoint: none`). If that end can't be reached the second time,
  the link's note says so ("nas couldn't be reached again").
- `status` reported a link under the network's interface name that isn't
  WireGuard as an interface that is up without peers ("nas doesn't list
  pve1 as a peer; run wglink apply", which `apply` refuses). It now says
  the link isn't WireGuard, and the member is `down`. An interface `wg`
  can't show, as where Ubuntu 26.04's AppArmor profile keeps it from
  `/run/wireguard`, is no longer read as one without peers either: the
  other end judges the link, or it is `unknown`.
- `status --local` dropped `wg show interfaces`'s error and showed the
  configs wglink wrote as if they were all; it now says that `wg` couldn't
  list the interfaces. It stopped with "invalid ping target" when a
  WireGuard interface had a name wglink doesn't read, such as `wg@x`, and
  took a name such as `*` as a pattern on the node, listing that
  directory's files as interfaces. Such names are now listed as not read,
  and the others are shown.
- `status --net lab --net lab` showed `lab` twice.
- Standard input from `/dev/null`, as in a cron job or a CI step, passed
  for a terminal, being a character device: `apply`, `rotate` and
  `state rebuild` asked, read the end of the file as "no", said
  "Nothing changed." or "Nothing saved." and exited 0, and `wglink ui`
  started. They now stop with an error that names `--yes`, as they did
  with input from a pipe. (`state rebuild` asks only when it couldn't
  reach a node or read the state file; otherwise it saves without asking,
  as before.)
- One inventory no longer removes or rewrites what another inventory set up
  on a node they share. wglink's marker names a network, not an inventory,
  and wglink went by the marker alone:
  - Every config with the marker on a node, for a network that
    `wglink.yaml` didn't have, was planned for removal, as
    "network removed from wglink.yaml". With the node in network `lab` of
    one inventory and `home` of another, `apply --yes` in the second deleted
    the first one's `wg-lab` and its private key there, and the first one's
    next `apply` deleted `wg-home` in turn. Removals now come only from the
    inventory's own state file.
  - Where both inventories called their network the same, or gave two
    networks the same interface name, the second one's `apply` rewrote the
    first one's interface with its own peers, with no warning. That is now
    a plan problem naming the node and the config; `--adopt` takes the
    interface over, and the plan then says so.
  - Addresses, routes and listen ports of every interface with the marker
    were left out when picking subnets and ports, so a second inventory
    gave its network the subnet, and with kernel WireGuard the port, that
    the first one's interface already had on the shared node. Only this
    inventory's own interfaces are left out now. An inventory that already
    has such a clash gets a plan problem that names the subnet or port.

  An interface with the marker that the state file doesn't record is listed
  in a warning on every plan, with the command that removes it if it is a
  leftover. After a rename that `apply --node` carried to only some
  members, the others' old interfaces are still found: by the public key
  the state file records for each member.
- wglink no longer takes over or deletes what it didn't set up on a node.
  The marker protected config files only:
  - A WireGuard interface that ran without a config in `/etc/wireguard`, as
    one set up by systemd-networkd, NetworkManager or `wg-quick up` with a
    config elsewhere does, was planned as a new interface, with no warning,
    and `apply` took it down and started wglink's own in its place, without
    `--adopt`. It is now a plan problem that names the node and the
    interface; `--adopt` replaces it, and the plan then says so.
  - An `iface` that was the name of a link that isn't WireGuard, such as
    `eth0`, `tun0` or a bridge, was planned as a new interface too. `apply`
    installed its config and enabled `wg-quick@IFACE` before `wg-quick`
    refused the link, and on a node without the timer that undoes a change
    the config stayed. Once the name was corrected, removing the "renamed"
    interface ran `ip link del` on the link: for `eth0`, the node's way to
    the network. Such a name is now a plan problem that `--adopt` doesn't
    lift. Where a node still has such a config from an older wglink,
    removing it deletes wglink's files and leaves the link, and `plan` and
    `apply` say so.
  - The node's scripts check again before they change anything: a write
    refuses a link that isn't a WireGuard interface, and a WireGuard
    interface that has no config there unless told to adopt it, before it
    installs a file or enables a unit; removing refuses a name that has no
    config wglink wrote, and takes down and deletes only a link that `wg`
    lists as a WireGuard interface. Before, removing with no config there
    stopped the unit, deleted the link and deleted `IFACE.key`.

  "Is it WireGuard" goes by the interfaces `wg show interfaces` lists, which
  covers kernel and userspace (wireguard-go) interfaces alike. Where `wg`
  can't list them, a running interface is a plan problem and wglink changes
  nothing for it.
- When picking subnets and ports, wglink left out everything on a link named
  like any network's interface, on every node. It now leaves a name out only
  on the members of that network, so another link of that name on a node
  outside the network counts as in use, like any other.
- A probe that says anything but "managed" or "unmanaged" of a config
  fails. Before, any other answer read as "no config", for which wglink
  plans a new interface.
- An `apply` that renames an interface and stops after removing the old
  one, for example because a node can't be reached or the new interface
  fails to start, no longer gives members new addresses on the next run.
  Removing the old interface made wglink forget each member's recorded
  address, so the next `apply` numbered the automatic members afresh, from
  the start of the subnet in the order `wglink.yaml` lists them: gaps left
  by members that had left closed, and members could swap addresses.
  Now a rename forgets only what belonged to the old interface, the
  member's public key and the hash of its config; the member keeps its
  address, and the network its subnets and port.
- A line over 64 KiB in a node's report, such as its routes or `wg`'s dump,
  ended that part of the report without a word, so what followed was lost
  and, for example, addresses in use could go unseen when picking a subnet.
  Lines up to 1 MiB are now read, and a longer one makes the probe or
  status fail with an error naming the part.
- `apply` counts confirming a change, and removing an interface from a
  node, as done only when the node's script prints its last line. Before,
  exit status 0 was enough, so a connection that ended early, or a wrapper
  that exited 0 without running the script, passed for success: an
  unconfirmed change could be undone by its timer after `apply` said it was
  done, and a removal could be recorded while the interface kept running.
- The second run of Proxmox discovery is checked for its last line, as the
  first is. Before, output cut short gave guests without addresses.
- `status` leaves out a ping reply whose time isn't a plain number of
  milliseconds, such as `NaN`, an infinity, a negative number or an
  exponent. Before, such times were read as they were, and could show as
  negative or huge round trips.
- `state rebuild` takes a member's IPv4 and IPv6 addresses from its config
  by family. It used to take the first address as the IPv4 one, so a config
  that listed the IPv6 address first, by hand or from a compromised node,
  saved an IPv6 subnet as the network's IPv4 subnet, and every `plan` after
  that crashed. Rebuild now leaves out a config whose IPv4 address can't
  give a network's subnet, or an IPv6 subnet that can't be one, and says
  why; a member whose own config it leaves out is taken from its peers'
  configs. An address that can't be a member's, such as one outside the
  network's subnet, isn't recorded, and the next `apply` gives that member
  another. Its problems are shown even when no member's config could be
  used.
- `plan` no longer reports "port 51820 is already in use" for the port of
  wglink's own interface on a node where `wg` can't list its interfaces, as
  on Ubuntu 26.04 while a `/run/wireguard` directory exists. The probe
  dropped the error of `wg show all listen-port` and reported no WireGuard
  ports, so every UDP port on the node counted as someone else's, and the
  hint to pin another port would have moved the network on every member for
  nothing. The plan now names the failed command on that node as a problem,
  or as a warning for a node that `--node` leaves out, and leaves the node's
  ports out of the check until `wg` lists its interfaces again. The same
  goes for a node whose `wg` is gone: the plan says to install
  wireguard-tools, without a port clash next to it.
- A confirmation that reaches a node at the moment its undo timer runs out
  no longer crosses the timer. The confirmation checked that the timer's
  service wasn't running and then deleted the timer's backup of the old
  config; a service that systemd had queued or was starting passed that
  check, and the timer's script decided what to do from whether the backup
  was still there. So `apply` could report a change as confirmed while the
  node put the old config back, or, with the backup deleted under it, the
  script took an interface that had been there all along for a new one:
  it disabled `wg-quick@IFACE` and deleted the config. The window was a
  fraction of a millisecond, once per change, a minute after it. Now what
  the script does is fixed when the change is written; the confirmation
  and the script each rename `/etc/wireguard/.IFACE.pending` before they
  act, and only the one whose rename works goes on; and the confirmation
  leaves a change alone whose timer's service is queued, starting or
  running, and reports that the timer is undoing it.
- What a node's undo timer goes back to now survives until the change is
  confirmed, and a change that still waits shows in `plan`:
  - After a confirmation that failed, the node held the new config, so the
    next `plan` found nothing to do, and an `apply` inside the minute
    recorded the config as applied while the timer went on to undo it. The
    probe now reports a change that waits, and `plan` warns about it and
    plans to write that member again ("settle a change that wasn't
    confirmed"), which sets a new timer and confirms: live if the node
    noted the change's config as loaded, or the change was a live one, and
    with a restart otherwise (see the entry on a write cut off before its
    load, under Fixed). If the node restarted
    meanwhile, the timer is gone and the change stays; `plan` says that the
    change is unconfirmed until an `apply` settles it. A config that waits
    is no longer reported as edited by hand.
  - A second change while the first still waited, as when `apply` was run
    again after a failed confirmation or after a config that didn't load,
    took the first, unconfirmed config as its backup and as
    `IFACE.conf.prev`, so the timer put that one back and the last good
    config was in neither file. The node now keeps the backup and the
    timer's script of the first unconfirmed change until one is confirmed,
    and only starts the timer anew. `IFACE.conf.prev` is written when a
    change is confirmed, and is the config that change replaced.
  - A write without a timer (`--no-revert`, or from a machine that reaches
    the node another way) left an earlier change's timer running, which
    later put its backup over that write. Such a write now stops the timer
    and settles the earlier change.
  - The timer always restarted the interface and left its unit enabled. An
    interface that was stopped before the change, or whose unit wasn't
    enabled, is now stopped, or not enabled, again afterwards. The timer
    also puts the hub drop-in for `wg-quick@IFACE` back as it was before
    the first unconfirmed change, also when that was "none".
  - Preshared key files that a new config stopped using were deleted
    before the change was confirmed, so the config the timer put back
    named keys the node no longer had on file, and the next `apply` made
    new keys for both ends. They are deleted when the change is confirmed.
  - A write or a removal that reached a node while its timer was undoing a
    change ran across it. Both now stop first and say that the node is
    undoing a change.
  - A change is loaded live (`wg syncconf`) only over the config the plan
    compared it with. A live load sets peers and keys, not an address or
    the MTU, so over any other config it leaves the interface and its file
    apart, and the next `plan`, which compares files, finds nothing to do.
    A node can hold another config by the time `apply` writes: its timer
    may have undone an unconfirmed change since the plan was made, as when
    `apply`'s prompt is left open past the minute, or someone edited the
    file. The node now compares its config with the one the plan saw,
    changes nothing if they differ, and `apply` stops and says to plan
    again. Before, a config edited between `plan` and `apply` was
    overwritten and loaded live, whatever the edit had changed. The file
    alone doesn't say what the interface runs, though: after a write cut
    off before its load, the next `plan` saw the new config in the file and
    settled it live, with the same result. That case is now restarted (see
    the entry on a write cut off before its load, under Fixed).
  - When a write failed after the timer was set, as when the new config
    didn't load, or the node reported another config than it was sent, the
    error said nothing of the timer. It now says that the node undoes the
    change, and within what time.
  - When a change couldn't be confirmed, `apply` said that the node "puts
    the previous config back", whatever the change was. For an interface
    the change set up there is none: the timer takes the interface down
    and deletes its config, and `apply` now says so. That is also all the
    timer can do after `--adopt` replaced a WireGuard interface that ran
    without a config in `/etc/wireguard`: the earlier interface doesn't
    come back, since wglink has no config to start it from. What the timer
    does there hasn't changed; `apply`'s error now says it, `plan` warns
    before such a change on a node that sets a timer, and the README no
    longer says that the timer puts back whatever was there.
  - systemd starts a unit at most 5 times in 10 seconds by default, and a
    restart past that stops the unit and leaves it stopped. Changes that
    each restart an interface, and the timer's restart on top of them,
    could reach that. wglink now clears the unit's count before each of
    its restarts (`systemctl reset-failed`), in a write and in the timer's
    script.
- A confirmation that a signal cut off after it had taken the change left
  the backup, the timer's script and its own marker until the next write
  with a timer. It now finishes settling the change, which nothing undoes
  from that point on. A write also deletes a backup and a script that no
  waiting change belongs to.
- A write no longer waits for a program that keeps its error output open.
  On a node without systemd and without the kernel module, `wg-quick up`
  leaves wireguard-go running, and with `LOG_LEVEL` set that one kept the
  pipe wglink read `wg-quick`'s errors from, so the write didn't return.
  The errors now go to a file in `/etc/wireguard` first, which wglink reads
  and deletes. wglink runs `wg-quick` without `LOG_LEVEL` there, so that
  wireguard-go doesn't take that file for its log: it would keep the
  deleted file open and write to it for as long as the interface is up,
  where nothing on the node lists it.
- What a config's hooks print no longer passes for wglink's own output.
  Where wglink runs `wg-quick` itself (a node without systemd, and a
  removal that finds the interface still up), the output of `PostUp`,
  `PreDown` and the other hooks went out with the node script's lines. A
  hook that printed `@kept` made `apply` report that a link stayed, and
  one that printed a config section could stand in for the config the
  node reports back. All that `wg-quick` prints is now shown as error
  text, with keys hidden.
- Hubs start on Ubuntu 26.04. AppArmor confines wg-quick there, and the
  `PostUp` hook that turned on a hub's forwarding can't write to
  `/proc/sys`, so wg-quick deleted the interface again: when `apply`
  created or restarted a hub, when the undo timer restarted it, and at
  boot. wglink now turns forwarding on itself once the interface is up, and
  under systemd a drop-in for `wg-quick@IFACE` turns it on each time the
  unit starts. A hub's config marks it with a comment instead, and the next
  `apply` moves older hubs over live. A manual hub's exported config keeps
  the `PostUp` lines. A start that neither wglink nor that unit makes,
  such as `wg-quick up` by hand on any node or an rc script at boot on a
  node without systemd, leaves the hub's forwarding off, as the hook no
  longer turns it on (with `service: none` wglink writes no drop-in, so a
  start by systemd does the same); `plan` and `status` show that, and
  `apply` turns it on (next entry).
- A hub whose interface something other than wglink started, as above, ran
  without forwarding, so its spokes couldn't reach each other, while `plan`
  said "Everything is up to date", `status --exit-code` found every link
  ok and `apply` changed nothing. Nodes now report each interface's
  forwarding, as `0`, `1` or `unknown` and nothing else of the file. `plan`
  lists such a hub as a live change, "forwarding is off, turn it on" (or
  which of IPv4 and IPv6 is off), which `plan --exit-code` counts; `apply`
  turns forwarding on under the node's lock and changes nothing else: no
  file, no restart or reload, no timer. `status` notes it on the hub's line
  and under the report, `status --json` lists the families in the member's
  `forwarding_off`, and `status --exit-code` exits 2 until the hub
  forwards.
- Two wglink commands on one inventory could undo each other's work. The
  lock file beside the state file was held only while a command wrote, and
  only by `apply`, `export` and `state rebuild`:
  - A command went on from the `wglink.yaml` and state file it had read
    before another command changed them. An `apply` left at its prompt
    while `wglink rotate` ran wrote the configs of its older plan, with the
    replaced key in them, and saved its older state over the rotation's.
    `apply`, `export` and `state rebuild` now take the lock, read both
    files again and compare them with what they planned from; if either
    changed, they stop with nothing changed and say to run the command
    again.
  - The commands that edit `wglink.yaml` and the dashboard's forms took no
    lock, so of two that ran at once the later one saved the file without
    the earlier one's change, and an edit could land in the middle of an
    `apply`. They now hold the lock from before they read the file until
    they have written it. `discover --add`, which asks a node in between,
    compares the file before it saves instead.
  - `export` saved a new device key into `wglink.yaml` from the copy it
    had read at its start, after the lock was free again. It now saves it
    under the same hold of the lock as the state file.
  - `state rebuild` let go of the lock before it recorded manual nodes.
- Two wglink scripts could change one node at the same time, as when two
  inventories that share it ran `apply` together: the inventory's lock is
  per directory, and the scripts' files on their way have fixed names
  (`IFACE.conf.new`, `IFACE.key.new`, ...), so one could put the other's
  half-written file in place or delete it. The scripts that change a node
  now take a lock there first, with `flock` on `/etc/wireguard`. A second
  script waits up to ten seconds, then stops with nothing changed and says
  that another wglink run is changing the node. The kernel drops the lock
  when the script ends, however it ends, so nothing can be left locked,
  and programs that outlive the script, such as wireguard-go, don't get
  it. The script a revert timer runs takes no lock. A node without `flock`,
  or whose `flock` says it can't lock that directory, has none, as before.
- `apply` created an interface over a config that had appeared on the node
  since the plan, such as one another inventory wrote for a network of the
  same name: one with wglink's marker without asking, and with `--adopt`,
  which holds for the whole run, any config. The node now creates an
  interface only if it still has no config for it; otherwise it changes
  nothing, `apply` stops and drops the record it had just made of the
  member, and the next `plan` shows the config as one this inventory has
  no record of. `apply` also stops, before it records anything of the
  member, where the node has a key for the interface that wasn't there
  when wglink planned: `apply` makes keys before any config, and a member
  recorded with the other inventory's key made that inventory's interface
  this one's to the next `plan` if the `apply` stopped before it got to
  the node's config, as at another node that couldn't be reached.
- `state rebuild` replaced the state file with what the nodes said at that
  moment, so one run with a node down, or with one edited config, could
  lose what the file was there to keep. It now merges, member by member
  (see "The inventory" in the README):
  - A member whose node couldn't be reached, or has no usable config, keeps
    the address, key and config hash the state file records for it. Before,
    it was taken from its peers' configs, or dropped. A network none of
    whose members could be read keeps its whole record. Before, rebuild
    printed "not set up on any member" and deleted the network from the
    state file, so the next `apply` treated its interfaces as another
    inventory's.
  - Only a member the state file doesn't know is taken from its peers'
    configs: its key as before, only if all agree, and now its address by
    the same rule. Before, the first peer in name order decided the
    address. Where one peer's config is all there is, the output says whose
    it is.
  - A network's subnet and port are the ones its members' configs agree
    on; if they disagree, the state file's value decides, then the one
    `wglink.yaml` pins, then the one most configs have, and if that settles
    nothing the network's record stays as it is. One config alone, as with
    the other members' nodes down, doesn't replace the state file's value
    unless it is the network's only member. Before, the first member with a
    usable config decided, so one edited config renumbered the others at
    the next `apply`.
  - Members that left a network keep their records, by which `apply`
    removes their interfaces. Before, rebuild dropped them.
  - A manual node's record stays, with the hashes of the preshared keys
    its last export gave it. Before, each rebuild recorded an export that
    hadn't happened.
- `state rebuild` wrote the old state file over `wglink.state.json.bak`
  before it took the lock, so a second rebuild lost the first one's copy,
  and a rebuild that then failed had replaced the copy all the same. The
  copy now has the time in its name, is never written over, and is made
  under the lock just before the new file is saved.
- `state rebuild` stopped at a state file it couldn't read, like every
  other command, though it is the command that recovers the file. It now
  goes on without the file, says why it can't be read, and keeps it under
  another name; with `--net` it still stops, since the networks left out
  would lose their records.
- A state file whose `iface` for a network isn't a name an interface can
  have is refused when wglink reads it, with an error that names the
  network. Before, the first command on a node that used the name failed
  without saying which network it came from.
- One network whose addresses couldn't be worked out stopped the plan of
  every network: as when its recorded subnet came to overlap an address on
  one of its members, or a pinned subnet was too small, `plan` listed that
  problem and nothing else, with no removals and no checks of the nodes,
  also with `--net` naming only other networks, and `export` couldn't work
  out addresses for any network. Each network is now resolved on its own:
  the broken one is a problem, or a warning when `--net` leaves it out,
  and the others are planned, and can be applied with `--net`. Its pinned
  or recorded subnets and port stay taken while the others are resolved.
- The random IPv6 subnet of a network with `ipv6: auto` wasn't random: it
  was a hash of the controller's hostname, the inventory's directory and
  the network's name, so that `plan` and `apply` came to the same one. Two
  controllers with the same hostname and path, as two set up from one
  image, gave networks of the same name the same subnet, which clashes
  once they are joined. It now comes from the operating system's random
  source when the first `apply` or `export` records it, and `plan` shows it
  as `IPv6 not chosen yet` until then, since each plan would draw another;
  members of a network that gets IPv6 list "IPv6 addresses from a subnet
  chosen at apply", and `apply` logs the subnet it picked.
- README called a host-part pin such as `.10` "host 10 of the subnet". It
  is the address's last octets, as wglink has always read it: in a subnet
  that doesn't start on an octet boundary, such as `10.99.0.64/26`, `.74` is
  `10.99.0.74` and `.10` is outside the subnet. README now says so, and the
  error for a pin outside its subnet, or on its network or broadcast
  address, names the subnet's usable addresses.
- A node's IPv6 routes were read only after its IPv4 routes were, so on a
  node where `ip -4 route` failed, `plan` saw no IPv6 route either, and
  couldn't tell an IPv6 subnet that overlapped one. Each family is read on
  its own now.
- Three lists in a plan came in the order of a map, so the same plan read
  differently from one run to the next: the endpoint problems of several
  nodes, the networks a pinned or recorded subnet overlaps, and the network
  named when a port is taken by more than one. They are in name order now.
- An interface left from a network deleted from `wglink.yaml`, or from a
  network a node left, counted as free while it still ran, whenever `--net`
  or `--node` left its removal out of the run: `apply --net new` could give
  `new` the old interface's port or subnet, and `new` then couldn't start
  beside it. Such an interface now counts as in use until a run removes
  it. One that a network still has under its old name, after
  `net set --iface`, still holds that network's own port and subnet.
- An `apply` that was cut off can be run again to the end state it would
  have reached:
  - A removal whose answer was lost, with the interface already gone from
    the node, left the member in the state file for good: the next plan
    found nothing to remove, every plan asked the node about the interface
    again, and a network deleted from `wglink.yaml` stayed in the state
    file. The plan now lists such a member under "remove" as "forget
    only", and `apply` drops its record without running anything on the
    node. If a link of that name still runs there without a config, the
    plan says so and leaves it alone.
  - A manual node's record in a network deleted from `wglink.yaml` stayed,
    and the network with it. The plan now lists it as "forget only" and
    says to delete its config on the device by hand.
  - A plan whose only changes were "forget only", as for a node taken out
    of `wglink.yaml`, said "Everything is up to date", and `apply` stopped
    there, so the record was never dropped. Such a plan now counts them
    ("1 to forget in the state file only."), and `apply` makes them.
  - A network deleted from `wglink.yaml` goes from the state file in the
    same save as its last member, not at the end of the `apply`.
  - On a node without a timer to undo a change (no systemd, or
    `--no-revert`), a write that stopped after the new config was in place
    and before it was loaded left `plan` saying "Everything is up to date"
    while the interface ran the earlier config. The same went for a write
    or a confirmation whose answer was lost, after which the state file
    kept the earlier config's hash. When a member's config is the one
    wglink would write and the state file doesn't record it, the plan now
    restarts the interface: "load the config that is there".
- An `apply` that wrote only one member of a pair with a preshared key, as
  with `--node` or with the other member unreachable, loaded the key it had
  stored for the other even when the other didn't have it. `apply` stores a
  new key on one member, then on the other, then writes their configs, so
  one that stopped in between left a key stored on one side, or on both
  and loaded on neither; loading it on one side alone parted the pair. Now
  the member that is written loads a stored key only if its config has it
  already or the other member's config has it; otherwise it keeps the key
  its config has, the stored key stays in its file, and the plan says why.
  An `apply` of both loads or replaces it. Before, such a member that had
  no key file for the other also lost the key from its config. A key file
  damaged by hand is left alone the same way: `apply --node` used to stop
  at it with an error, and now goes on with the key the config has. A
  preshared key line edited by hand is read as `wg` reads it, both where
  the plan compares keys and where a member keeps its config's key: of two
  lines for one peer the last, and a comment after the key, or spaces
  around it, are not part of it.
- `export` delivers the config before it changes anything else. It used to
  store the new preshared keys on the peers, record the export in the state
  file and save a new public key in `wglink.yaml` first, and write the
  config last; when that failed, as with `-o` naming a directory or a pipe
  to a `qrencode` that isn't installed, the device's new private key was
  lost and its peers had moved on to keys it never got. Now the config is
  written first, under the inventory's lock, and nothing is stored or
  recorded if that fails. `-o` naming a directory is refused before
  anything is made.
- A peer that couldn't store its new preshared key during `export` stopped
  the export after the peers before it had stored theirs; the state file
  didn't know those keys, and the next `apply` dropped the preshared key on
  those peers. Now every peer it can reach stores its key, the export is
  recorded with the keys the config has, the command fails naming the peer
  that couldn't, and `plan` asks for the device to be exported again
  ("preshared key changed on PEER").
- `export --new-key` replaced the device's key pair, which all its networks
  share, without a word about its other networks, and `plan` went on
  calling their configs up to date, though they still had the old private
  key, which their peers stopped taking at the next `apply`. `export` now
  names those networks, and `plan` lists the device in each as needing an
  export ("its key pair changed since this config was exported") until it
  is exported there; `apply` no longer records the device's new public key
  for a network whose config it hasn't been given.
- A config whose `PrivateKey` line was deleted or damaged by hand counted
  as up to date: the text `plan` compares leaves the key out, so it looked
  the same, and the interface failed at its next start. A node now reports
  such a config's key as missing or as one `wg` can't read (no more than
  that word leaves the node), and `plan` writes it again: "put back the
  private key its config lacks", "replace a private key in its config that
  wg can't read". The node reads the key line as `wg` does: in
  `[Interface]`, the last one, in any case, with spaces and a comment taken
  out. Before, it read the first line in any section.
- A key file that was gone while the state file recorded the member's key,
  as after `/etc/wireguard` was cleaned out by hand, got a new key with the
  same plan line as a member that never had one. The plan now says "new
  key, as its key file is gone" and warns that the state file's key is
  being replaced and its peers need an `apply` too. A key file that is
  there but that `wg` can't read, say after a hand edit, is a plan problem
  that names `wglink rotate NETWORK NODE`, which replaces it: `apply` never
  replaces a key file that isn't empty, and used to plan "new key" and then
  stop at that node with "got no valid public key".
- A line added by hand to a config's `[Interface]`, such as a `PostUp`,
  `PreUp`, `DNS` or `Table` line, compared as "same settings": wglink
  knew only its own lines and the IPv4 forwarding hook. `plan` wrote the
  file back and loaded it live, which leaves what `wg-quick` did with the
  line at the last start, such as an MTU a hook set or routes `Table = off`
  kept out, as it is until the next restart. Such a line now needs a
  restart ("settings in [Interface] that wglink doesn't write"); so does
  one the node hides from wglink, as it can be any of these. The IPv6
  forwarding hook is parsed too: in a config that has `wg-quick` turn
  forwarding on, its absence is a restart ("IPv6 forwarding hook back"),
  and on an interface that wglink wouldn't give it, it counts as a line
  wglink doesn't write.
- `discover` gave a guest whose name was taken the name with its VM ID
  after it without checking that this one was free too, and `--add`
  replaced the node that had it: with `web` and `web-101` in
  `wglink.yaml`, a guest `web` with VM ID 101 overwrote `web-101`. It now
  adds a number from 2 on until the name is free (`web-101-2`), and
  `--add` refuses to replace a node whatever name it comes to.
- README statements that were too strong or incomplete, corrected to the
  code as it is now (CF-34):
  - Restarts: not only a new address, port or MTU restarts an interface, but
    also forwarding turned on or off, an IPv6 forwarding hook that has gone
    missing from a hub's config, a change to the routes, whether one is
    added or removed (`wg-quick` adds them only at start, and a live load
    removes none), and any `[Interface]` line wglink doesn't write. Peer
    changes that don't change the routes load live.
  - Every write on a node with systemd enables `wg-quick@IFACE` again, so a
    unit someone disabled is enabled by the next `apply` that writes the
    member; README said only that tunnels come back after a reboot.
  - The undo timer: only SSH nodes with systemd and `systemd-run` have one.
    Local, `exec`, `pct` and `qm` nodes and SSH nodes without systemd don't
    (a guest depends on its host's), and `--no-revert` turns it off.
    README, the features list and the site's front page said a change that
    cuts wglink off from a node is always undone (CF-35).
  - A hub forwards for its WireGuard interface alone, which is not "nothing
    else on the machine changes": what arrives through the tunnel is passed
    on to wherever the hub's routes lead, its LAN or the internet as well as
    other spokes, unless its firewall stops it. wglink touches no firewall
    rule.
  - The dashboard's `n` adds `local` nodes as well as SSH, `pct`, `qm` and
    manual ones.
  - The node scripts are POSIX `sh`, tested under dash, bash and busybox,
    and use a few common tools beyond the shell and `wireguard-tools`:
    `awk`, `sed`, `install`, `mktemp` (for `discover`), `sha256sum` (with
    preshared keys) and `flock` where there is one. README listed only
    `sh`, `ip` and `wireguard-tools`. A script that is cut off now cleans
    up under dash and busybox too (CF-16).
  - "Keeps a backup of every config it replaces": wglink keeps none of a
    config in which it replaced a key (CF-16), and the features list says
    so. It also says that one command at a time changes an inventory, not
    only one `apply`.
  - The Phones section says that an exported config holds a private key,
    and what `init`'s `.gitignore` keeps out of git.

### Added

- `plan --prune IFACE` and `apply --prune IFACE` remove the interface of
  that name on the nodes where its config has wglink's marker but isn't in
  this inventory's state file, such as a leftover after the state file was
  lost. The flag can be repeated, and `--node` limits where it applies. It
  can remove another inventory's interface, so the plan lists each removal
  with its reason before anything happens.
- Full docs on the website: every part of the README on its own page, and a
  reference of every command with the help it prints. The pages are made
  from the README and `wglink --help` by `scripts/docgen`, and CI fails if
  they're out of date.
- The README covers rotating keys, removing nodes and networks, every node
  setting, including `service`, and where wglink looks for `wglink.yaml`.

## [0.4.0] - 2026-11-17

Install with apt or dnf: `.deb` and `.rpm` packages come with each release,
and wglink has a website.

### Added

- `.deb` and `.rpm` packages on each release, for amd64, arm64 and armv7.
  They install shell completions for bash, zsh and fish, and recommend
  `openssh-client` and `wireguard-tools`. CI installs them on Debian and
  Fedora before a release can ship them.
- Release archives include the shell completions too.
- A website, published from `site/` with GitHub Pages: a home page and a
  quick start, in light and dark themes that follow the system unless you
  pick one.

## [0.3.0] - 2026-11-17

Build networks from the dashboard: add nodes and connect them there, then
plan and apply.

### Added

- The dashboard adds nodes and connects them. `n` opens a form for a new
  node, and `c` one that joins checked nodes in a new or existing network,
  then shows its plan to apply. Both make the same changes as
  `wglink node add` and `wglink connect`.

### Fixed

- `wglink connect` and `wglink net join` no longer reset the pinned
  address of a node that is already a member.

## [0.2.0] - 2026-11-16

Reach more machines and shape networks more ways: Proxmox VMs, phones, hubs,
routed subnets and IPv6, with key rotation, preshared keys, safer changes
over SSH and a terminal dashboard.

### Added

- Proxmox VMs as nodes, through the QEMU guest agent: `wglink node add vm200
  --qm 200 --via pve1`. The VM needs `qemu-guest-agent` and no SSH.
- Manual nodes for devices wglink can't reach, such as phones:
  - `wglink node add phone --manual` adds one.
  - `wglink export lab phone` prints its config and makes its key pair on
    the first run.
  - `plan` says when a device's config is out of date, and `status` judges
    its links from the other end.
- Safe changes over SSH:
  - Before changing an SSH node, `apply` arms a systemd timer there that
    restores the previous config, then cancels it over a new SSH connection.
  - If the change cut off the route wglink uses, the node undoes the change
    by itself after a minute.
  - `--no-revert` turns this off, and `plan` warns about SSH nodes without
    systemd.
- `wglink discover HOST` lists a Proxmox host's containers and VMs with their
  addresses. `--add` adds the running ones as nodes.
- `wglink state rebuild` recovers a lost or stale `wglink.state.json` from
  the configs on the nodes. It keeps the old file as `.bak`.
- Hub-and-spoke networks:
  - `--hub NODE` on `connect`, `net create` and `net set`.
  - Spokes connect only to the hub and send the whole network through it.
  - The hub turns on forwarding for its WireGuard interface alone.
  - `status` shows the hub's links.
- Routed subnets:
  - `wglink routes NETWORK NODE SUBNET...` lets the other members reach a
    member's LAN through it, through the hub in hub networks.
  - Auto subnets avoid routed ones.
  - `plan` stops you when a member is on a routed subnet itself, and warns
    when the routing member doesn't forward.
- `wglink rotate NETWORK [NODE...]` replaces members' keys:
  - New keys are made on the members and loaded live on them and their
    peers.
  - The probe now compares the key file with the keys in the config and in
    the running interface. `plan` loads a new key that hasn't been picked up,
    for example after an interrupted rotation.
- Preshared keys, with `--psk` on `connect`, `net create` and `net set`:
  - `apply` makes a key for each pair of peers and stores it on both before
    either config uses it.
  - Nodes report keys by their hashes, so `plan` finds pairs that don't
    match and keys that aren't loaded yet.
  - `rotate` replaces a member's preshared keys too, and `export` gives a
    phone new ones.
- IPv6 inside the tunnels, with `--ipv6` on `connect`, `net create` and
  `net set`:
  - A random unique local /64 by default, or a fixed subnet.
  - Each member's IPv6 address has the same host number as its IPv4 one.
  - Hubs forward IPv6 for their interface alone on Linux 6.17 and later;
    `plan` warns when an older hub forwards no IPv6.
  - Routed subnets can be IPv6 too.
- `wglink ui`, a terminal dashboard: every network with the health of its
  links, checked again every few seconds, with plan and apply for the
  selected network a key away.

### Fixed

- A config edited by hand without a final newline no longer breaks `plan`
  and `status` for its node.
- Turning a network's keepalive off now takes effect on a live update, not
  only after the interface restarts. `wg syncconf` keeps settings a config
  leaves out, so wglink sets them to zero.

## [0.1.0] - 2026-11-16

The first release: describe machines and networks, preview, apply, and check
that tunnels pass traffic.

### Added

- `wglink.yaml` inventory of nodes and networks. Edit it by hand, or with
  `init`, `node`, `net`, `connect` and `ip`, which keep comments and layout.
- Four ways to reach a node:
  - SSH, using the system OpenSSH client with connections reused across commands.
  - Local execution.
  - Any exec prefix, such as `docker exec -i`.
  - Proxmox containers, through `pct exec` on their host.
- Automatic subnets, ports and addresses that stay the same across runs.
  Any of them can be pinned: a host part (`.10`), a full address, a subnet or
  a port. Picks avoid addresses, routes and UDP ports already in use on each
  node.
- `plan` and `apply`:
  - Private keys are made on the nodes that use them and never leave them.
  - Configs are written for wg-quick, and systemd is used where present.
  - Peer changes load live with `wg syncconf`.
  - Edits made on a node are detected.
  - Configs wglink didn't write are left alone unless `--adopt` is given.
- `status`:
  - Health of each link from handshakes and pings through the tunnel, with
    traffic counters and drift.
  - `--json` output and `--exit-code` for scripts.
  - `--local` checks a node by itself, without an inventory.
- Tests:
  - Node scripts are tested under dash, bash and busybox sh.
  - End-to-end tests run against real WireGuard in network namespaces, over
    exec, SSH and systemd.

[Unreleased]: https://github.com/gureetk/wglink/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/gureetk/wglink/releases/tag/v0.4.0
[0.3.0]: https://github.com/gureetk/wglink/releases/tag/v0.3.0
[0.2.0]: https://github.com/gureetk/wglink/releases/tag/v0.2.0
[0.1.0]: https://github.com/gureetk/wglink/releases/tag/v0.1.0
