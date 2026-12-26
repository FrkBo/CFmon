# cfmon

A small C daemon for Linux that monitors the netfilter connection
tracking table for connections involving **cloudfront.net** and appends
the observed IP addresses to `/etc/luci-uploads/dynipset1.txt`.

## How it works

- Every 60 seconds the daemon resolves `cloudfront.net` (A and AAAA
  records) to get the current CloudFront edge IPs.
- It then scans `/proc/net/nf_conntrack` for connection entries whose
  `src=` or `dst=` matches one of those IPs (both directions).
- Any newly seen IP is appended to `/etc/luci-uploads/dynipset1.txt`,
  one IP per line, deduplicated. The file can be fed directly into
  `ipset restore` or firewall include scripts.
- The daemon stays in the foreground; systemd or procd supervise it.

## Requirements

- Linux with netfilter connection tracking exposed at
  `/proc/net/nf_conntrack` (standard on OpenWrt firewalls).
- A C compiler (e.g. `gcc` or `musl-gcc` on OpenWrt).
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

## Configuration

The following values are compiled in at the top of `cfmon.c`:

| Define | Default | Meaning |
|---|---|---|
| `HOSTNAME` | `cloudfront.net` | Hostname to resolve |
| `CONNTRACK_FILE` | `/proc/net/nf_conntrack` | Conntrack table location |
| `OUT_FILE` | `/etc/luci-uploads/dynipset1.txt` | Output file |
| `CHECK_INTERVAL` | `60` | Seconds between checks |
| `MAX_IPS` | `512` | Maximum tracked IPs |

## Notes

- Conntrack stores IP addresses, not hostnames, so only the IPs that
  `cloudfront.net` currently resolves to are matched. To cover *all*
  CloudFront ranges, fetch Amazon's published list from
  <https://ip-ranges.amazonaws.com/ip-ranges.json> (filter
  `service == "CLOUDFRONT"`) instead.
- The output file is append-only and deduplicated in memory; restarting
  the daemon resets the in-memory list, so an IP already in the file
  may be appended once more after a restart.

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
