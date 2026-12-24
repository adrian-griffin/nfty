# nfty

<!-- SHIELDS -->
[![Version][version-shield]][version-url]
[![MIT License][license-shield]][license-url]  
[![Go Reference][reference-shield]][reference-url]
[![Go Version][goversion-shield]][goversion-url]
[![Go Report Card][reportcard-shield]][reportcard-url]

<br/>

A simple Linux firewall tool featuring diffs, user-friendly .toml config, ruleset logic validations, and reliable rollback/lockout-prevention; inspired by enterprise network routers, such as Arista/Juniper/MikroTik. Written in Go!

- uses `nftables` under the hood
- diffing planned changes pre-apply
- lockout prevention & logic validations
- automatic config rollback
- easily-readable packet counters
- a TUI for viewing status, pending changes, and config drift
- docker compatibility

## Why?

I wanted a one-shot, single-binary CLI tool to preview planned firewall changes, apply them, and revert if not approved in time. Think Junos' `commit-confirmed` or MikroTik's `Safe Mode`, used by network engineers (like me) every day. Handy for everything from preventing SSH lockout on a bad change to testing and hardening your existing setup. Make a change, `nfty apply` it, test if everything looks good, and `nfty confirm`. If you get locked out or forget to confirm, changes revert to the previous state.

Each time a ruleset is applied by nfty, automatic config rollback is put on a timer, stopped only with a `nfty confirm` (120s default). 

Additionally, nfty performs firewall flow and logic validations before apply, so unsafe changes will rbe flagged. The hope is to make hardening more approachable for those who are not as familiar with firewalling or to catch mistakes. A user more confident in their ruleset and with the safety of automatic rollbacks is a user who's more likely to firewall every box on their network - and a more secure world is a better world!

Additional details on how the rollback functionality works, its guards, and its failsafes can be found here [Commit Confirm/Rollback](#rollbackcommit-confirm-safety)

nfty uses simple `.toml` config for defining rulesets, chains, IP address lists, etc., and defining config is made as simple as possible. IPv6 filtering is native, SSH attempt logging is toggleable, and the `default_rules` option handles basic sanity rules (eg. `ICMP`, `Established, Related`, `Invalid`, `SLAAC`, and `DHCP (v4 & v6)`).

Tracking changes and their effect on traffic is made easy with colourized diffs, rollbacks, and human-readable packet counter tables (and eventually, packet graphs), so it's easy to tinker and troubleshoot when tightening up systems.

## Scope

nfty **only** edits and participates in its own NFTables tables, and doesn't write to, delete, or touch other user-defined tables or other services' tables. This includes rollbacks, and nfty never dumps or re-loads the full live ruleset. It re-applies the exact script you last confirmed, scoped to its own tables only.

Custom table names that conflict with those that other tools or services own (`nat`, `filter`, `docker-bridges`, `incus`, etc.) are rejected, since nfty wipes and recreates its own table on each apply.

## Requirements

- Linux with `nftables`
- `sudo`/`root` privileges (required for nftables interaction)
- `systemd` (for rollback timer functionality)

## Install

```bash
go install github.com/adrian-griffin/nfty/cmd/nfty@latest
```

Or build from source:

```bash
git clone https://github.com/adrian-griffin/nfty.git
cd nfty
go build -o nfty ./cmd/nfty
sudo mv nfty /usr/local/bin/
```

Requires `nft` (nftables) to be installed and available in PATH

```bash
sudo apt-get install nftables -y
```

## Rollback/Commit Confirm Safety

Importantly, the rollback timer is a systemd transient unit (`systemd-run`), **NOT** a sleep in the CLI process. Therefore, rollback survives shell death, SSH disconnect, or terminal crashes.

Upon `nfty confirm`, the exact script that was applied is promoted to `confirmed.nft` (checksum-verified, not re-rendered, and not read back from the kernel). Rollback fires if the set timer expires without any confirm, or with a manual `nfty rollback`. When it does, nfty:

1. re-applies the previously approved `confirmed.nft` (clears the pending table first, even if the table was renamed)
2. if it's a first-time run, nfty's tables are wiped instead, leaving the box as it was before nfty
3. if the revert fails to apply the previously confirmed ruleset, even after nfty's own internal checks and validations, nfty's tables are **removed** as an emergency fallback, and warns loudly
4. if even that goes south for whatever reason, nfty instead exits non-zero and holds its pending state so that `nfty status` shows it and further `apply` runs are refused

> Caveats!  
> A `nfty rollback` with nothing pending re-applies the confirmed ruleset. To go back further than the last confirm, revert your config (eg: `git revert`) and apply it again. Incremented and historic applies are on the roadmap.  
> Reboots: nfty does *not* load its own rulesets at boot, so after a reboot (mid-timer or not) the host comes up without them. Run `nfty rollback` to load the previous confirmed ruleset again.

## 101

```bash
# validate a nfty toml config
nfty check config.toml

# preview changes against the current, live ruleset
nfty diff config.toml

# apply with 5m rollback timer
nfty apply config.toml --commit-confirm=300

# if everything looks good, confirm
nfty confirm

# if something went wrong, rollback (or just wait for timer expire)
nfty rollback

# to view table of rules & statistics
nfty counters
```

## Brief Config Example

See [nfty/toml-templates](https://github.com/adrian-griffin/nfty/tree/main/toml-templates) for more examples and explanation

```toml
[core]
  name          = "my-firewall"
  description   = "homelab node - jan-01-1970"
  table         = "nfty-default"

  docker_compat = true
  default_rules = true
  icmp_limit  = "10/s"
  log_ssh_fails = true

[chains.policy]
  input   = "drop"
  forward = "drop"   # on Docker hosts, read "Docker Compatibility" below first
  output  = "accept"

[lists.ipv4.ssh]
  comment = "SSH allowlist"
  entries = [
    "10.0.0.0/24",
    "192.168.1.5/32",
  ]

[[chains.ipv4.input]]
  comment  = "Allow SSH from trusted hosts"
  protocol = "tcp"
  dport    = [22]
  src_list = "ssh"
  action   = "accept"

[[chains.ipv4.input]]
  comment    = "Rate-limited HTTPS/HTTP from all hosts"
  protocol   = "tcp"
  dport      = [443,80]
  action     = "accept"
  rate_limit = { rate = "20/second", burst = "40 packets" }
  over_limit = "drop"
```

## Usage

```bash
nfty version                          show version info
nfty check <config.toml>              validate config and show summary
    --list-ruleset                      show generated nftables script
nfty diff <config.toml>               diff proposed config against live ruleset
nfty apply <config.toml>              apply config with commit-confirm safety
    --commit-confirm=<seconds>          set rollback timer (default: 120, min: 20)
    --skip-confirm                      skip rollback timer (use with caution)
nfty confirm                          confirm pending apply
nfty rollback                         undo a pending apply, or re-apply the previous confirmed ruleset
nfty status                           show current nfty state and pending changes
    --list-ruleset                      show full live nftables ruleset
nfty counters                         display per-rule hit counters
nfty tui [config.toml]                interactive status view (also opens with no arguments)
```

## State Files

nfty stores state and metadata under `/var/nfty/`:

| File | Purpose |
|---|---|
| `pending.nft` | The script of an in-flight apply, awaiting confirmation |
| `pending.json` | Metadata for the in-flight apply (config path, who, when, deadline, checksum, table) |
| `confirmed.nft` | The exact script of the last confirmed apply approval; the rollback target |
| `last-apply.json` | Metadata from the most recent confirmed apply |

All state files are written atomically (temp file, fsync, rename).

## Docker Compatibility

When `docker_compat = true`, nfty sets its chain priorities to `filter + 10`, so nfty's chains evaluate *after* Docker's own auto-generated ones. A rollback never touches Docker's tables.

> Important note: an nftables `accept` is only final *within its own chain*. Every base chain on the same hook still runs, and a drop in any one of them wins. For example, with `forward = "drop"` in your nfty config, the tables *will still drop container traffic that Docker's rules already accepted*. This goes for nftables in general, and isn't just a nfty-ism.

On Docker hosts, either add `forward` rules for your containers' traffic to your nfty config, or leave the `forward` chain on `accept` (this can impose security risks if your machine acts as a forwarder on the network, prefer default `drop` + whitelisting unless you know what you're doing). Docker-published ports are DNAT'd, so they match in the `forward` chain, not in `input`.

## Testing

```bash
go test ./...

# test rollbacks against the live kernel, inside a throwaway network namespace
unshare -rn env PATH="$PATH:/usr/sbin" NFTY_NETNS_TEST=1 go test ./internal/commit -run NetNS -count=1
```

The netns suite runs the rollbacks next to a mock Docker table, and checks that: Docker's table survives, a renamed table never leaves both live, a rejected script changes nothing, and that re-applying the confirmed ruleset is idempotent.

<!-- SHIELD URLS -->
[version-shield]: https://img.shields.io/github/v/release/adrian-griffin/nfty?label=version
[version-url]: https://github.com/adrian-griffin/nfty/releases

[reference-shield]: https://pkg.go.dev/badge/github.com/adrian-griffin/nfty.svg
[reference-url]: https://pkg.go.dev/github.com/adrian-griffin/nfty

[reportcard-shield]: https://goreportcard.com/badge/github.com/adrian-griffin/nfty
[reportcard-url]: https://goreportcard.com/report/github.com/adrian-griffin/nfty

[license-shield]: https://img.shields.io/github/license/adrian-griffin/nfty
[license-url]: https://github.com/adrian-griffin/nfty/blob/main/LICENSE

[goversion-shield]: https://img.shields.io/github/go-mod/go-version/adrian-griffin/nfty
[goversion-url]: https://go.dev/dl/