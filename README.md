# cfmon

A small C daemon for Linux that monitors the netfilter connection
tracking table for **TCP and UDP** connections (IPv4 and IPv6)
involving CloudFront and appends the observed IP addresses to
`/etc/luci-uploads/dynipset1.txt`.

## How it works

- Every 60 seconds the daemon scans `/proc/net/nf_conntrack`.
- Only **TCP (protocol 6)** and **UDP (protocol 17)** entries are
  considered; ICMP, GRE and other tracked protocols are skipped.
  Both address families are supported: IPv4 tuples (`src=`/`dst=`)
  and IPv6 tuples (`src6=`/`dst6=`).
- Every unique IP from those entries is **reverse-resolved** (PTR).
  An IP matches when its PTR record ends in `.cloudfront.net`, e.g.
  `server-13-249-160-15.fra60.r.cloudfront.net`. This catches any
  CloudFront edge hostname, not just the apex domain.
- Reverse-lookup results are **cached** for the daemon's lifetime, so
  each IP is looked up at most once.
- Any newly matched IP is appended to `/etc/luci-uploads/dynipset1.txt`,
  one IP per line, deduplicated. The file can be fed directly into
  `ipset restore` or firewall include scripts.
- Whenever the output file was updated during a cycle, the daemon runs
  a configurable **firewall reload command** (default:
  `/etc/init.d/firewall restart` on OpenWrt) so the nftables ruleset
  picks up the new IPs. At most one reload per cycle, and none if the
  file didn't change.
- The daemon stays in the foreground; systemd or procd supervise it.

## Requirements

- Linux with netfilter connection tracking exposed at
  `/proc/net/nf_conntrack` (standard on OpenWrt firewalls).
- A C compiler (e.g. `gcc` or `musl-gcc` on OpenWrt).
- A working DNS resolver that serves PTR records. CloudFront PTRs are
  public, but internal-only DNS without reverse zones will never
  match — verify with `dig -x <ip>` on the target box.
- The daemon runs as root (it must: reading the full conntrack table
  and reloading the firewall both require it).
- No external library dependencies.

## Build

```sh
make
```

This produces the `cfmon` binary.

## Install

```sh
sudo make install
```

Installs:

- `/usr/bin/cfmon` — the daemon
- `/etc/init.d/cfmon` — OpenWrt procd init script
- `/etc/systemd/system/cfmon.service` — systemd unit

## Enable

### systemd (Debian, Ubuntu, Fedora, Arch, ...)

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cfmon
sudo systemctl status cfmon
```

Logs go to the journal:

```sh
journalctl -u cfmon -f
```

### OpenWrt

```sh
/etc/init.d/cfmon enable      # start on boot
/etc/init.d/cfmon start
logread -e cfmon              # check syslog output
```

The procd instance is configured with `respawn`, so the daemon is
restarted automatically if it crashes.

## Logging

All logging goes to syslog (`journalctl -u cfmon` / `logread -e cfmon`):

- Startup banner with pid and configuration; shutdown line with totals.
- Each newly appended IP, including its PTR record.
- Reverse-lookup failures are rate limited: the first failure, then
  every 30th consecutive one, with a recovery line when lookups work
  again.
- Per-cycle counts at `LOG_DEBUG` level.
- Firewall reloads: a line before running the reload command, and an
  error line if it fails or exits non-zero.

## Configuration

The following values are compiled in at the top of `cfmon.c`:

| Define | Default | Meaning |
|---|---|---|
| `CF_DOMAIN` | `cloudfront.net` | Domain a PTR record must end in to match |
| `CONNTRACK_FILE` | `/proc/net/nf_conntrack` | Conntrack table location |
| `OUT_FILE` | `/etc/luci-uploads/dynipset1.txt` | Output file |
| `CHECK_INTERVAL` | `60` | Seconds between checks |
| `MAX_IPS` | `512` | Maximum conntrack IPs per cycle / tracked IPs |
| `MAX_CACHE` | `4096` | Cached reverse-lookup entries |
| `FAIL_LOG_EVERY` | `30` | Log every Nth consecutive lookup failure |
| `RELOAD_CMD` | `/etc/init.d/firewall restart` | Shell command run after the output file changes; set to `""` to disable |

### Choosing the reload command

`RELOAD_CMD` is passed to `/bin/sh -c`, so any shell command works.
Common choices:

| Setup | `RELOAD_CMD` |
|---|---|
| OpenWrt (fw4/nftables) | `/etc/init.d/firewall restart` |
| Plain nftables | `nft -f /etc/nftables.conf` |
| Custom nftables include of dynipset1.txt | `nft -f /etc/nftables/cloudfront.nft` |

Example build with a different command:

```sh
make CFLAGS="-O2 -Wall -Wextra -DRELOAD_CMD='nft -f /etc/nftables.conf'"
```

## Notes

- Reverse DNS can lag: a brand-new CloudFront edge IP without a PTR
  record yet won't match until the record exists.
- The reverse-lookup cache is never invalidated, so an IP that changes
  ownership stays classified as it was first seen (unlikely for
  CloudFront ranges).
- The output file is append-only and deduplicated in memory; restarting
  the daemon resets the in-memory lists, so an IP already in the file
  may be appended once more after a restart.
- To cover *all* CloudFront ranges rather than observed connections,
  Amazon publishes the full list at
  <https://ip-ranges.amazonaws.com/ip-ranges.json> (filter
  `service == "CLOUDFRONT"`).

## Uninstall

```sh
# systemd
sudo systemctl disable --now cfmon
sudo rm /etc/systemd/system/cfmon.service /usr/bin/cfmon
sudo systemctl daemon-reload

# OpenWrt
/etc/init.d/cfmon stop; /etc/init.d/cfmon disable
rm /etc/init.d/cfmon /usr/bin/cfmon
```
