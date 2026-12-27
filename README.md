# cfmon

A small C daemon for Linux that monitors the netfilter connection
tracking table for **TCP and UDP** connections (IPv4 and IPv6)
involving a configurable list of domains and appends the observed IP
addresses to two per-family files: `/etc/luci-uploads/dynipset1_ipv4.txt`
and `/etc/luci-uploads/dynipset1_ipv6.txt`.

## Use case

CDNs can be very difficult to block. This module monitors the connection
tracking table for connection to configured CDNs. If a new connection is
observed, a configured IPSET file is updated and the connection tracking
table is flushed immediately blocking the connection. Why is this handy?
E.g. the Video section in the Chess.com app cannot be blocked without
blocking the entire app. If you don't want to block the app, but do want
to block the video, this module will block the video.

## How it works

- Every 60 seconds the daemon re-reads the **domain input file**
  `/etc/luci-uploads/dynipset1_input.txt` (one domain per line, `#`
  comments and blank lines allowed), then scans `/proc/net/nf_conntrack`.
- Only **TCP (protocol 6)** and **UDP (protocol 17)** entries are
  considered; ICMP, GRE and other tracked protocols are skipped (the
  protocol is read from the positional column in the conntrack line).
  Both address families are supported: IPv4 and IPv6 entries both use
  the `src=`/`dst=` keys — the family is determined from the address
  content (a colon means IPv6).
- Every unique IP from those entries is **reverse-resolved** (PTR).
  An IP matches when its PTR record ends in **any domain from the
  input file** — either the domain itself or any subdomain of it,
  e.g. `cloudfront.net` matches
  `server-13-249-160-15.fra60.r.cloudfront.net`. Edits to the input
  file take effect on the next cycle without a restart; cached PTR
  records are re-evaluated against the new list.
- Reverse-lookup results are **cached** for the daemon's lifetime, so
  each IP is looked up at most once.
- Any newly matched IP is appended to its family's output file —
  `/etc/luci-uploads/dynipset1_ipv4.txt` or
  `/etc/luci-uploads/dynipset1_ipv6.txt` — one IP per line,
  deduplicated. Each file contains a single address family, so it can
  be fed directly into `ipset restore` or firewall include scripts
  without any family sniffing.
- Whenever an output file was updated during a cycle, the daemon
  **flushes and re-populates its nftables sets** (`fw4/cf_v4` and
  `fw4/cf_v6`) with all IPs from the corresponding file — no
  firewall restart, so there is no connection blip. At most one
  update per cycle, and none if neither file changed. The update runs
  as a single atomic `nft -f` transaction, so the sets are never
  observed empty.
- The daemon stays in the foreground; systemd or procd supervise it.

## Domain input file

`/etc/luci-uploads/dynipset1_input.txt` holds one domain per line.
Blank lines and `#` comments are ignored; up to 128 domains
(`MAX_DOMAINS`). Example:

```
# domains whose PTR records should be tracked
cloudfront.net
example-cdn.com
```

A PTR record matches when it equals a listed domain or is a subdomain
of it (`foo.cloudfront.net` matches `cloudfront.net`, but
`notcloudfront.net` does not). The file is re-read every cycle, so
adding or removing domains needs no restart. If the file is missing
or empty, the daemon logs a warning and skips the cycle.

## Requirements

- Linux with netfilter connection tracking exposed at
  `/proc/net/nf_conntrack` (standard on OpenWrt firewalls).
- A C compiler (e.g. `gcc` or `musl-gcc` on OpenWrt).
- A working DNS resolver that serves PTR records. CloudFront PTRs are
  public, but internal-only DNS without reverse zones will never
  match — verify with `dig -x <ip>` on the target box.
- The domain input file `/etc/luci-uploads/dynipset1_input.txt` must
  exist and contain at least one domain.
- The daemon runs as root (it must: reading the full conntrack table
  and updating nftables sets both require it).
- The nftables sets `fw4/cf_v4` (type `ipv4_addr`) and
  `fw4/cf_v6` (type `ipv6_addr`) must exist before the daemon
  updates them — see [nftables setup](#nftables-setup).
- No external library dependencies.

## Build

```sh
make
```

This produces the `cfmon` binary.

## Command-line options

```
usage: cfmon [-f] [-v]
  -f  stay in the foreground (the default; systemd and procd
      supervise the process, so there is no daemon mode)
  -v  verbose: raise the per-cycle detail lines from LOG_DEBUG
      to LOG_INFO and log the domain list whenever it changes
  -h  print usage and exit
```

All output goes to syslog regardless of options. To test without
installing, run the freshly built binary directly as root and watch
syslog in another terminal:

```sh
sudo ./cfmon -fv &
sudo journalctl -u cfmon -f     # systemd distros
# or: logread -f                # OpenWrt
```

Ctrl-C (or `kill`) shuts it down cleanly.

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
- nft set updates: a line with the IPv4/IPv6 element counts before
  running, and an error line if `nft` fails or exits non-zero.

## nftables setup

The daemon expects two sets in OpenWrt's `inet fw4` table. Define
them once via an fw4 include, e.g. `/etc/nftables.d/cfmon.nft`:

```nft
table inet fw4 {
    set cf_v4 {
        type ipv4_addr
        flags interval, timeout
        timeout 24h
    }
    set cf_v6 {
        type ipv6_addr
        flags interval, timeout
        timeout 24h
    }
}
```

Then reference the sets from an fw4 chain, e.g. in the same include
or via `/etc/firewall.user`:

```nft
table inet fw4 {
    chain cfmon_forward {
        type filter hook forward priority filter+10; policy accept;
        ip saddr @cf_v4 drop
        ip6 saddr @cf_v6 drop
    }
}
```

Apply with `service firewall restart` once after adding the include.
The daemon then only flushes and re-adds *elements* of `cf_v4`/`cf_v6`
at runtime — it never touches the rest of the fw4 table, and your
rules survive across daemon restarts.

If you only run IPv4, the IPv6 set can stay empty; the daemon skips
adding elements to it when no IPv6 IPs are present.

## Configuration

The following values are compiled in at the top of `cfmon.c`:

| Define | Default | Meaning |
|---|---|---|
| `INPUT_FILE` | `/etc/luci-uploads/dynipset1_input.txt` | Domain list, one per line |
| `CONNTRACK_FILE` | `/proc/net/nf_conntrack` | Conntrack table location |
| `OUT_FILE_V4` | `/etc/luci-uploads/dynipset1_ipv4.txt` | IPv4 output file |
| `OUT_FILE_V6` | `/etc/luci-uploads/dynipset1_ipv6.txt` | IPv6 output file |
| `CHECK_INTERVAL` | `60` | Seconds between checks |
| `MAX_IPS` | `512` | Maximum conntrack IPs per cycle / tracked IPs |
| `MAX_CACHE` | `4096` | Cached reverse-lookup entries |
| `MAX_DOMAINS` | `128` | Maximum domains in the input file |
| `FAIL_LOG_EVERY` | `30` | Log every Nth consecutive lookup failure |
| `NFT_TABLE` | `inet fw4` | nftables table holding the sets |
| `NFT_SET_V4` | `cf_v4` | IPv4 set name |
| `NFT_SET_V6` | `cf_v6` | IPv6 set name |

## Notes

- Reverse DNS can lag: a brand-new CloudFront edge IP without a PTR
  record yet won't match until the record exists.
- The reverse-lookup cache stores PTR records, never invalidated, so
  an IP that changes ownership keeps its old PTR until the daemon is
  restarted (unlikely for CDN ranges).
- Removing a domain from the input file stops *new* matches, but IPs
  already written to the output files stay there — the daemon never
  removes entries. Prune the output files (and the nft sets follow on
  the next update) if you need to forget an IP.
- The output files are append-only and deduplicated in memory;
  restarting the daemon resets the in-memory lists, so an IP already
  in a file may be appended once more after a restart.
- The IPv6 file is only created when the first IPv6 IP is matched;
  an IPv4-only deployment will never see `dynipset1_ipv6.txt`.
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
