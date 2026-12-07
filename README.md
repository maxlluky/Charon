# Charon

A per-process network monitor for Linux, built on eBPF. See which program
talks to whom, read what it sends before encryption, capture it to pcapng,
take its protocol apart, and block it.

![How Charon works](docs/how-it-works.svg)

## Features

- **Who talks to whom:** live traffic per process, with host names, places and operators.
- **Plaintext:** decrypted HTTP/1 and HTTP/2 from programs that use OpenSSL, GnuTLS or NSS.
- **Leaks:** flags requests that carry your host name, machine ID, user name and the like.
- **MITRE ATT&CK:** 18 network techniques, such as reverse shells, beaconing and exfiltration to webhooks.
- **Captures:** per-process pcapng. Programs started from Charon are captured decryptable, browsers included.
- **Protocol workbench:** finds message framing and fields, writes Wireshark dissectors, and tests what a server trusts.
- **Interception:** routes one program through mitmproxy to drop, rewrite or inject messages.
- **Blocking:** drops all traffic of a program.

## Screenshots

Every program with its peers, places and operators:

![Processes](docs/screenshots/processes.png)

Decrypted requests, with the identifiers they carry:

![Requests](docs/screenshots/requests.png)

Suspicious behaviour, mapped to MITRE ATT&CK:

![ATT&CK](docs/screenshots/attack.png)

The protocol workbench takes an unknown binary protocol apart:

![Workbench](docs/screenshots/workbench.png)

The data in these pictures is made up.

## Build and install

Arch Linux:

```sh
sudo pacman -S rust rust-src bpf-linker dotnet-sdk
cargo build --release
dotnet publish desktop/Charon.Desktop -c Release
sudo ./install.sh            # installs and starts charon.service
sudo ./install.sh geoip      # optional: places and operators (DB-IP, CC BY 4.0)
```

Optional extras: `mitmproxy` for interception, `wireshark-qt` for captures.
Remove everything with `sudo ./install.sh uninstall`.

## Use

Start `charon-gui`, or `charon` for the terminal interface. The window needs
membership in the `wheel` group, which may use the service's socket.

## Limits

- Plaintext only from system TLS libraries. Chromium, Electron, Go and rustls
  bring their own; start them from Charon to capture them decryptable.
- Blocking holds only while the service runs, and per program path.
- Locations are database estimates, often the operator rather than the server.

## Repository

| Path | Contents |
|---|---|
| `crates/` | Rust: eBPF programs, the service, the protocol, the terminal interface |
| `desktop/` | C#: client library, Avalonia window, tests |
| `dist/` | systemd unit, desktop entry, mitmproxy addon |
| `docs/` | figure and screenshots |

How the parts fit together: [ARCHITECTURE.md](ARCHITECTURE.md).

Use Charon on your own machines and servers only.

## License

Apache 2.0, see [LICENSE](LICENSE). The kernel side (`crates/charon-ebpf`,
`crates/charon-common`) is MIT or GPL-2.0, as the kernel requires a
GPL-compatible license for eBPF programs.
