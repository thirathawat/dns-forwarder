# Contribute to DNS forwarder

Bug reports, suggestions, and pull requests are welcome. Before you start a large
change, [open an issue][issues] to discuss it.

## Set up the project

1.  Install [Go](https://go.dev/doc/install), at the version in [`go.mod`](go.mod)
    or later, and [golangci-lint][golangci-lint], at the version in
    [`ci.yml`](.github/workflows/ci.yml).
1.  Clone the repository:

    ```sh
    git clone https://github.com/thirathawat/dns-forwarder.git
    cd dns-forwarder
    ```

## Code layout

The code has the following packages:

| Package | Responsibility |
| --- | --- |
| `main` | Reads options, connects the parts, and handles shutdown |
| `internal/dnsmsg` | Reads and builds DNS messages, as [RFC 1035][rfc1035] defines them |
| `internal/resolver` | Finds replies in the hosts file, the cache, or the upstream server |
| `internal/server` | Handles UDP and TCP clients |

## Make a change

1.  Add a test that fails without your change.
1.  Make the change. Use only the standard library.
1.  If the behavior or an option changes, update the [README](README.md).
1.  Run the same checks as CI:

    ```sh
    make test
    make lint
    make vuln
    ```

1.  Open a pull request that explains what changes and why.

[golangci-lint]: https://golangci-lint.run/docs/welcome/install/
[issues]: https://github.com/thirathawat/dns-forwarder/issues
[rfc1035]: https://www.rfc-editor.org/rfc/rfc1035.html
