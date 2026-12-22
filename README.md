# DNS forwarder

[![CI][ci-badge]][ci]

`dns-forwarder` is a small DNS server for a development machine or a home
network. It forwards queries to a DNS server that you choose, answers from a
hosts file for your own names, and caches replies until they expire. It's
written in Go and uses only the standard library.

## Before you begin

Install [Go](https://go.dev/doc/install) 1.27.5 or later. The examples also use
`dig`, which macOS includes and most Linux distributions package with BIND.

## Get started

1.  Install the command:

    ```sh
    go install github.com/thirathawat/dns-forwarder@latest
    ```

    Go installs it in `$(go env GOPATH)/bin` unless you set `GOBIN`. Make sure
    that the directory is in your `PATH`.

1.  Start the server with the DNS server that you want to use. This example uses
    Cloudflare's public resolver:

    ```sh
    dns-forwarder -upstream 1.1.1.1:53
    ```

    The server listens on `127.0.0.1:1053` and writes its log to standard error.

1.  In another terminal, send a query:

    ```sh
    dig @127.0.0.1 -p 1053 example.com
    ```

    The reply has the status `NOERROR` and at least one `A` record.

To stop the server, press Control+C. It finishes pending queries before it exits.

## Answer for your own names

To give names to devices on your network, use a file in the format of
`/etc/hosts`:

1.  Create a file named `home.hosts`. On each line, enter an IP address followed
    by one or more names:

    ```none
    # home.hosts
    192.168.1.10  nas.home nas
    fd00::10      nas.home
    ```

1.  Pass the file to the server:

    ```sh
    dns-forwarder -upstream 1.1.1.1:53 -hosts home.hosts
    ```

The server answers these names itself with a time to live (TTL) of 60 seconds. If
a name in the file has no address of the requested type, the reply has no records.
The server sends queries for all other names to the upstream server.

The server reads the file once, at startup. To apply a change, restart the server.
If a line is invalid, the server reports the line number and doesn't start.
Addresses with a zone, such as `fe80::1%lo0`, are invalid, so you might need to
remove them from a copy of your system's `/etc/hosts`.

## Serve other devices

By default, only programs on the same machine can reach the server. Before you
change that, read [Limitations](#limitations).

To serve other devices on your network, set `-listen` to the machine's address on
that network and port 53, which most devices expect:

```sh
dns-forwarder -upstream 1.1.1.1:53 -listen 192.168.1.2:53
```

Replace `192.168.1.2` with your machine's address. Some operating systems require
elevated privileges to use port 53.

## Options

The command accepts the following options:

| Option | Default | Description |
| --- | --- | --- |
| `-upstream` | None (required) | IP address and port of the DNS server that receives queries |
| `-listen` | `127.0.0.1:1053` | Address and port for client queries over UDP and TCP |
| `-hosts` | None | Path to a hosts file |

For IPv6, put the address in brackets and quote it for the shell, such as
`'[2606:4700:4700::1111]:53'`.

## How the server responds

The server forwards a query over the transport that the client used, and returns
the upstream reply unchanged except for its message ID and, for cached replies,
its TTLs. The following table shows what the client receives:

| Situation | Reply | Cached |
| --- | --- | --- |
| The upstream server finds records | Upstream reply | Until the lowest TTL expires |
| The name or record type doesn't exist | Upstream reply | If it includes an SOA record, as [RFC 2308][rfc2308] recommends |
| The upstream server reports another error | Upstream reply | No |
| The reply is too large for UDP | Truncated reply, so that the client retries over TCP | No |
| The upstream server doesn't answer within 2 seconds | `SERVFAIL` | No |
| The server can't read the question | `FORMERR` | No |
| The message is shorter than a DNS header | No reply | No |
| The query is a zone transfer over TCP or isn't a standard query | `NOTIMP` | No |

The cache holds up to 10,000 replies in memory. When it's full, it removes the
reply that has gone unused the longest.

Queries share a cached reply only if they're identical except for the message ID.
If your version of `dig` adds a random cookie to each query, it never gets a
cached reply unless you turn cookies off with `+nocookie`.

## Limitations

*   The server doesn't limit how many clients or queries it handles at a time, and
    it has no access control. Don't expose it to the internet.
*   The server doesn't validate DNSSEC signatures. It passes DNSSEC records and flags
    through to the client.
*   Queries to the upstream server aren't encrypted.
*   On macOS, the server can't send UDP replies that are larger than 9,216 bytes.
*   Don't set `-upstream` to the server's own address. Each query loops back to
    the server until it times out.

## Develop

To work on the code, install [golangci-lint][golangci-lint] and clone the
repository. CI uses the version in [`ci.yml`](.github/workflows/ci.yml).

```sh
git clone https://github.com/thirathawat/dns-forwarder.git
cd dns-forwarder
```

Before you open a pull request, run the same checks as CI:

```sh
make test
make lint
make vuln
```

The code has the following packages:

| Package | Responsibility |
| --- | --- |
| `main` | Reads options, connects the parts, and handles shutdown |
| `internal/dnsmsg` | Reads and builds DNS messages, as [RFC 1035][rfc1035] defines them |
| `internal/resolver` | Finds replies in the hosts file, the cache, or the upstream server |
| `internal/server` | Handles UDP and TCP clients |

To report a bug or suggest a change, [open an issue][issues].

[ci]: https://github.com/thirathawat/dns-forwarder/actions/workflows/ci.yml
[ci-badge]: https://github.com/thirathawat/dns-forwarder/actions/workflows/ci.yml/badge.svg?branch=main
[golangci-lint]: https://golangci-lint.run/docs/welcome/install/
[issues]: https://github.com/thirathawat/dns-forwarder/issues
[rfc1035]: https://www.rfc-editor.org/rfc/rfc1035.html
[rfc2308]: https://www.rfc-editor.org/rfc/rfc2308.html#section-5
