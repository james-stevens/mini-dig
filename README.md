# mini-dig

`mini-dig` is a small DNS lookup client. It sends a query to a resolver and prints the response.

The built binary is named `dig`.

## Build

You need `gcc` and `make`.

```sh
make
```

This produces `./dig`. Remove object files and the binary with `make clean`.

## Usage

```text
dig <opts> <name>...
```

If you omit a server, `dig` uses the first `nameserver` in `/etc/resolv.conf` and sets the RD (recursion desired) flag.

The default query is class `IN`, type `A`. Query type names such as `A`, `AAAA`, `MX`, `NS`, `SOA`, and `TXT` can be given as arguments. A trailing dot on the name is stripped.

### Options

| Flag | Meaning |
| --- | --- |
| `-s <server>` | Query this server. Does not set RD by itself. |
| `@server` | Query this server and set RD, unless nagios mode is on. |
| `-r` | Set the RD flag. |
| `-p <port>` | Destination port. Default is 53. |
| `-f <ip>` / `-b <ip>` | Source address to bind. |
| `-t <type>` | Query type name or number. |
| `-c <class>` | Query class number (`IN=1`, `CHAOS=3`). |
| `-C` | CHAOS class and TXT type. |
| `chaos` | CHAOS class. |
| `-T` / `+tcp` | Use TCP. |
| `-S` / `+dnssec` | Request DNSSEC. Also enables EDNS with a 4096-byte buffer. |
| `-z <size>` / `+bufsize=<size>` | Enable EDNS with this UDP buffer size. |
| `-E` | Disable EDNS. |
| `+rec` / `+norec` | Set or clear RD. |
| `+short` / `+noshort` | Short answer-only output, or restore verbose output. |
| `-B` | Turn off the BIND-style header and section labels. |
| `-l <level>` | Log level. Decimal, or hex if the value starts with `x`. |
| `-N` | Nagios plugin output. |
| `-A` | Nagios mode; succeed if any reply is received. |
| `-k` | Nagios mode; require the answer type to match the query. |

RD, EDNS, DNSSEC, and TCP stay off until you request them, except that RD is set when the server comes from `/etc/resolv.conf` or from `@server` outside nagios mode.

In nagios mode the exit status is `0` for OK, `1` for warning, and `2` for critical.

## Examples

Look up `example.com` using `/etc/resolv.conf`:

```sh
./dig example.com
```

Query a public resolver and set RD:

```sh
./dig @8.8.8.8 example.com A
./dig -s 1.1.1.1 -r example.com AAAA
```

Short output, TCP, and DNSSEC:

```sh
./dig +short @8.8.8.8 example.com MX
./dig +tcp @8.8.8.8 example.com SOA
./dig -S @8.8.8.8 example.com A
```

Nagios-style check:

```sh
./dig -N @8.8.8.8 example.com A
```

## Licence

MIT. See [LICENSE](LICENSE).
