# cfmon

A small C daemon for Linux that monitors the netfilter connection
tracking table for **TCP and UDP** connections (IPv4 and IPv6)
involving CloudFront and appends the observed IP addresses to two
per-family files: `/etc/luci-uploads/dynipset1_ipv4.txt` and
`/etc/luci-uploads/dynipset1_ipv6.txt`.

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
- Any newly matched IP is appended to its family's output file —
  `/etc/luci-uploads/dynipset1_ipv4.txt` or
  `/etc/luci-uploads/dynipset1_ipv6.txt` — one IP per line,
  deduplicated. Each file contains a single address family, so it can
  be fed directly into `ipset restore` or firewall include scripts
  without any family sniffing.
- Whenever an output file was updated during a cycle, the daemon
  **flushes and re-populates its nftables sets** (`cfmon/cf_v4` and
  `cfmon/cf_v6`) with all IPs from the corresponding file — no
  firewall restart, so there is no connection blip. At most one
  update per cycle, and none if neither file changed. The update runs
  as a single atomic `nft -f` transaction, so the sets are never
  observed empty.
- The daemon stays in the foreground; systemd or procd supervise it.

## Requirements

- Linux with netfilter connection tracking exposed at
  `/proc/net/nf_conntrack` (standard on OpenWrt firewalls).
- A C compiler (e.g. `gcc` or `musl-gcc` on OpenWrt).
- A working DNS resolver that serves PTR records. CloudFront PTRs are
  public, but internal-only DNS without reverse zones will never
  match — verify with `dig -x <ip>` on the target box.
- The daemon runs as root (it must: reading the full conntrack table
  and updating nftables sets both require it).
- The nftables sets `cfmon/cf_v4` (type `ipv4_addr`) and
  `cfmon/cf_v6` (type `ipv6_addr`) must exist before the daemon
  updates them — see [nftables setup](#nftables-setup).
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
- nft set updates: a line with the IPv4/IPv6 element counts before
  running, and an error line if `nft` fails or exits non-zero.

## nftables setup

The daemon expects two sets in an `inet cfmon` table. Create them
once (they survive across daemon restarts; the daemon only flushes
and re-adds elements):

```nft
table inet cfmon {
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

Then reference the sets from your rules, e.g.:

```nft
chain forward {
    type filter hook forward priority filter; policy accept;
    ip saddr @cfmon_cf_v4 drop
    ip6 saddr @cfmon_cf_v6 drop
}
```

On OpenWrt (fw4), add the table via `/etc/nftables.d/` includes or
manage the table entirely outside fw4 — the daemon only touches the
`cfmon` table, never your main firewall table.

If you only run IPv4, the IPv6 set can stay empty; the daemon skips
adding elements to it when no IPv6 IPs are present.

## Configuration

The following values are compiled in at the top of `cfmon.c`:

| Define | Default | Meaning |
|---|---|---|
| `CF_DOMAIN` | `cloudfront.net` | Domain a PTR record must end in to match |
| `CONNTRACK_FILE` | `/proc/net/nf_conntrack` | Conntrack table location |
| `OUT_FILE_V4` | `/etc/luci-uploads/dynipset1_ipv4.txt` | IPv4 output file |
| `OUT_FILE_V6` | `/etc/luci-uploads/dynipset1_ipv6.txt` | IPv6 output file |
| `CHECK_INTERVAL` | `60` | Seconds between checks |
| `MAX_IPS` | `512` | Maximum conntrack IPs per cycle / tracked IPs |
| `MAX_CACHE` | `4096` | Cached reverse-lookup entries |
| `FAIL_LOG_EVERY` | `30` | Log every Nth consecutive lookup failure |
| `NFT_TABLE` | `cfmon` | nftables table holding the sets |
| `NFT_SET_V4` | `cf_v4` | IPv4 set name |
| `NFT_SET_V6` | `cf_v6` | IPv6 set name |

## Notes

- Reverse DNS can lag: a brand-new CloudFront edge IP without a PTR
  record yet won't match until the record exists.
- The reverse-lookup cache is never invalidated, so an IP that changes
  ownership stays classified as it was first seen (unlikely for
  CloudFront ranges).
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
