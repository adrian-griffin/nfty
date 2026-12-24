# CHANGELOG

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

## [0.6.0] - 2026-Dec-23

### Added
- real-kernel tests for rollback path, in a throwaway network namespace
- CI: gofmt, build, vet, unit tests, netns rollback tests, and govulncheck
- interactive TUI for status display (`nfty tui`)
  - dynamic scaling for varying terminal widths
  - in-TUI config path editor
  - help and about page, with stubs for future pages
- dynamic `.toml` path resolution

### Changed
- rollback restores the previous confirmed ruleset (`confirmed.nft`) instead of a snapshot of the live ruleset
- `confirm` persists the exact script that was applied, rather than a dump of the live ruleset
- `nfty rollback` with nothing pending re-applies the confirmed ruleset
- if the confirmed ruleset fails to apply during rollback, nfty WIPES its own tables in emergency failstates
- status struct reworked to serve both the TUI and the CLI
- byte counts and file sizes are shown in KiB/MiB/GiB/TiB

### Fixed
- rollback no longer touches other, existing tables (eg: docker)
- renaming `[core] table` no longer leaves the old tables live
- table names owned by other tools (`nat`, `filter`, `docker-bridges`, `incus`, etc.) are rejected, since nfty deletes and recreates its own table on every apply
- README: state files, rollback behaviour, and Docker `forward` notes match the current build
- the rollback timer fires within a second of its deadline, systemd's default allowed up to 60s of delay
- warnings no longer count as errors, `check` exited 1 and non-interactive `apply` refused on any warning
- running `nfty` without arguments no longer crashes when the TUI closes

### Removed
- `rollback.nft` and `running.nft` state files
- `nfty restore`, which was a stub subcommand

## [0.5.1] - 2026-Aug-30
- fixed port-range validation logic bug
- rollback cancellation failure when missing/corrupt `pending.json` file fixed
- safety guards to prevent failed read from clearing `running.nft`
- fixed infinite prompt loop when stdin is non-interactive during `nfty apply`
- hardened apply and rollback logic
- `--skip-confirm` now requires interactive tty
- stale systemd units cleared before scheduling, fixes second `apply` failing to arm its timer
- `--commit-confirm` 20s minimum enforced, default raised 60s -> 120s
- init unit tests for prompt handling and commit-confirm duration
- hardened toml config escaping, add toml tests
- improved rate-limit, connection-state, and identifier validations
- +/- and zero rate limits handling improvements, signed rates normalized (`+5/second` -> `5/second`)
- normalize `ct_state` inputs before render
- `over_limit` validates even without a `rate_limit` set
- empty address-lists can no longer render malformed `elements = {  }` line
- improved duplicate name/comment validations per IP-family
- improved src-port-only rule rendering
- additional renderer go tests to validate proto (`udp/tcp`) and `dport/sport`

## [0.5.0] - 2026-May-9
- global error handling improvements
- RLIMIT attribute validation & syntax improvements
- `.toml` validation tweaks
- `nfty counters` output cleanup and improved colouring
- fixed new/empty table `nfty diff` crash
- improved default/user added NFTables rule comment structure
- other minor cleanup & fixes

## [0.4.4] - 2026-May-6
- improved port .toml parsing, allowing all str, int, port range, slice
- port-list functionality, akin to address-lists

## [0.4.3] - 2026-May-3
- ssh lockout detection and alerting, dynamic ruleset safety framework
- ipv6-specific safety checks
- .toml postrouting/output chain validation improvements
- improved validation looping logic, better IP-family aware address-list validations
- formalized stderr issue alert framework, command execution header framework

## [0.4.2] - 2026-May-1
- `safety.go` init
- firewall logic, safety, and security validations
- structured alert system for firewall safety issues
- static ruleset check for lockout prevention alerts

## [0.4.0] - 2026-Apr-28
- `default_rules` adjustments for v6 NDP and DHCPv4/6
- stricter RLIMIT validations
- strengthened .toml string validations

## [0.3.5] - 2026-Apr-26
- major refactor of all packages
- diff colourization
- nft config generation sort and formatting overhauls for more stable diffing
- diff stability fixes
- chain priority bugfix
- fixed failure to write json to disk if --skip-confirm passed
- `nfty check <.toml>` format and validation logic overhauls
- did away with `apply --dry-run`

## [0.3.0] - 2026-Apr-25
- status, apply, confirm, etc. output ui/format overhaul
- ansi terminal colour package
- additional metadata collection
- last-apply state persistence and status output
- config diffing

## [0.2.2] - 2026-Apr-19
- dst_ips & dst_lists functionality
- src_port functionality
- configfile validation improvements
- rule disable functionality

## [0.2.1] - 2026-Apr-15
- nftables counter write functionality
- counters cli argument/opton
- nftables counters parsing and display output
- nfty.toml validation improvements

## [0.2.0] - 2026-Apr-14
- systemd daemon timer for rollback logic
- reading pending.json file for restore as needed
- fleshing out `apply` logic, partway complete
    - ruleset snapshotting
    - systemd timer creation
- final rollback logic
- `-dry-run` cleanup
- flush ruleset on rollback fix
- `nfty status` output overhaul

## [0.1.1] - 2026-Apr-14
- commit.go package creation
- rollback/snapshot capture bones
- running-config & write/persistence bones
- pending config logic+tracking for `nfty confirm` groundwork

## [0.1.0] - 2026-Apr-13
- topmost-level NFT config builder, generates full NFTables ruleset from `nfty` config
- Generate/full config builder wired into `nfty check` for live machine testing of nfty → nftables configs
- input flag sorter to allow more dynamic flag user inpts
- nft `flags intervals` (cidr/subnetting) auto-merge functionality

## [0.0.9] - 2026-Apr-13
- NFTables address-list/set conversion function
- NFT config output table builder
- ratelimit rule splitter generator (1 nfty = 2 nftables)
- rulebuilder that combines all lower-level rule tools to write fully-functional NFT-syntax rule
- topmost-level NFT config builder, generates full NFTables ruleset from nfty config
- traces on logic, minor ip family naming mismatches, minor bug & verbiage cleanup

## [0.0.8] - 2026-Apr-13
- basic structure for nfty → NFTables config generation
- `default-rules` generation logic implemented (eg `established,related`, `drop: invalid`, etc)
- dport formatting function, such as for accepting port-ranges, port lists, etc.
- srcip formatting function, such as for accepint address-list names OR arrays of individual IPs
- ipv6 functionality for all of the above
- additional nfty → NFTables config generation
- chain, socket, and src-ip handling
- interface matching generation

## [0.0.7] - 2026-Apr-12
- the name is bond, james bond
- internal and minimal toml templates heavy overhauls
    - `default_rules` and other bool vars for cutting boilerplate config
    - toggle for logging blocked ssh attempts
- chain policy validations & sanitization
- allow array of protocols
- multiple config validation improvements

## [0.0.6] - 2026-Apr-12
- added chain policy .toml variables
- config apply scaffolding
    - framework for sub-option flags
    - dry run
    - skip rollback
    - commit confirm timeout
- basic `check` option logic

## [0.0.5] - 2026-Apr-12
- basic CLI flag parsing
- init main.go

## [0.0.4] - 2026-Apr-12
- loading tomlfile functionality
- validating built nft config syntax functionality
- port-value and port-range handling structs
- rule structure tweaking

## [0.0.3] - 2026-Apr-12
- init base structs for parsing toml configs
- defined basic firewall rule structure
- template tweaks

## [0.0.2] - 2026-Apr-12
- Create example/template TOML files
    - internal.toml - for internal/private network standard hosts
    - minimal.toml - for very basic or hardened setups
    - public-vps.toml - for public-facing servers, such as a VPS or cloud machine

## [0.0.1] - 2026-Apr-12
- Init of nfty
- Basic nftables json interactions and validations
- Prep for commit-confirmed/timer rollback

### Added
- Init versioning of `nfty`