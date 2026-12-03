# DNS protection

RawVeil never touches DNS unless you ask. Defaults are `dns_provider = none`
and `dns_enforce = off`.

## Keys

| key | values | default |
|---|---|---|
| `dns_provider` | `none` / `builtin` / `external` | `none` |
| `dns_enforce` | `off` / `while_bypass` / `always` | `off` |
| `dns_external_addr` | `host:port` (for `external`) | empty |
| `dns_exclude_local` | bool: keep `127/8`, RFC1918, link-local intact | `true` |

## While bypassing (recommended)

DNS protection lives exactly as long as the daemon:

```sh
sudo ./tools/rvrun.sh --config etc/best/tls-midsld-rev1-s3-fake0.conf \
     --interface enp7s0 --dns-doh
```

What happens: `rvdns.sh apply` (own nft table `inet rawveil_dns`), a watchdog
that removes the table when the proxy stops answering, then the daemon in the
foreground. On Ctrl+C / crash / SIGTERM the table and the watchdog are removed.

Manual equivalent:

```sh
sudo ./build/rawveil on --config ... --dns-doh
sudo ./tools/rvdns.sh apply
sudo ./tools/rvdns.sh watchdog &
...
sudo ./tools/rvdns.sh remove
```

## Always (independent of the daemon)

Run the DNS proxy as its own unit (`rawveil dns`, planned) and keep the
redirect installed by `rvdns.sh apply` + `watchdog` from systemd.

## Custom resolver

Use `dns_provider = none` (do nothing) or `external` with
`dns_external_addr = 127.0.0.1:5335` to redirect to your own resolver.

## Verify

```sh
dig +short soundcloud.com              # real IP
dig @8.8.8.8 +short soundcloud.com     # same IP -> redirect works
sudo ./tools/rvdns.sh status
```
