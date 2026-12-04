# Architecture

Charon has three layers: eBPF programs in the kernel, a service that runs as
root, and front ends that talk to the service. Logic lives in the service and
in the C# client library; the front ends only draw and take input.

```
programs ──► kernel (eBPF) ──► charon daemon ──► Unix socket ──► charon-gui / charon
                                     │
                        pcapng captures, block rules
```

## Kernel: `crates/charon-ebpf`

All programs attach to the root cgroup, so they see every process.

| Program | Hook | Job |
|---|---|---|
| `connect4/6`, `sendmsg4/6` | cgroup sock_addr | Record the owner of each socket; refuse blocked programs |
| `egress`, `ingress` | cgroup skb | Count bytes per socket; drop packets of blocked programs |
| `dns_ingress` | cgroup skb | Hand DNS answers to user space for host names |
| `sock_release` | cgroup sock | Mark closed sockets |
| `sched_process_exec` | tracepoint | Re-check block rules after `exec` |
| `tls_write`, `tls_read_*` | uprobes | Plaintext at `SSL_write`/`SSL_read` and the GnuTLS equivalents |
| `nspr_write`, `nspr_read_*` | uprobes | Plaintext at NSS's `PR_Write`/`PR_Read` |
| `capture_egress/ingress` | cgroup skb | Copy packets of captured processes; attached only while a capture runs |

Maps: `CONNS` (socket → owner and counters), `BLOCKED` and `CAPTURE` (pids),
and the ring buffers `EVENTS` (DNS, TLS, process events) and `PACKETS`.
`crates/charon-common` holds the types both sides share.

## Service: `crates/charon-core`

`Monitor` loads the programs, reads the maps once a second and keeps the
state: processes, connections, plaintext. Around it:

| Module | Job |
|---|---|
| `http` | Reassembles HTTP/1 and HTTP/2 (with HPACK) from TLS plaintext |
| `leaks` | Finds host name, machine ID, serial numbers, user name and more in requests |
| `attack` | Maps behaviour to MITRE ATT&CK techniques; one alert per program and finding |
| `geo` | Places and operators from DB-IP databases |
| `capture`, `pcapng`, `keylog` | Per-process pcapng files; TLS keys from a key log are put in front of the packets |
| `blocker` | Block rules, stored in `/etc/charon/blocked` |
| `service` | Serves the state to front ends |

`crates/charon` is the binary: the terminal interface by default,
`charon daemon` for the systemd service, `charon serve` for one front end on
stdin/stdout.

## Protocol: `crates/charon-proto`

JSON, one document per line, over `/run/charon/charon.sock` (root and the
`wheel` group). The service sends a `snapshot` once a second plus `tls`,
`http` and `alert` events as they happen. Front ends send commands such as
`toggle_block`, `toggle_capture` and `delete_capture`. A front end that
connects late first gets the history.

Whoever can use the socket sees decrypted traffic of all users, so the
service checks every path a command names: it deletes only its own finished
captures, and it reads a TLS key log only as key log lines, without
following symlinks.

## Window: `desktop/`

| Project | Job |
|---|---|
| `Charon.Client` | No UI: protocol, connection, state, formatting, program launcher, mitmproxy control, ATT&CK Navigator export, protocol workbench (`Streams/`) |
| `Charon.Desktop` | Avalonia with MVVM: one view model per page, views in XAML only |
| `Charon.Client.Tests` | xUnit tests of the client library |

The window polls the connection every 150 ms on the UI thread; a background
thread only reads the socket. Lists are updated in place, so selection and
scrolling survive the updates.

## Decryptable captures

The window starts a program held in a shell, asks the service to capture
the shell's pid, and lets the program run once the capture is confirmed, so
no handshake is missed. The program gets `SSLKEYLOGFILE`: browsers, GnuTLS
and NSS write their keys there by themselves. Plain OpenSSL programs get
`libcharon_keylog.so` preloaded (`crates/charon-keylog`), which installs
OpenSSL's key log callback. When the capture ends, the service writes the
keys into the pcapng as a decryption secrets block, so Wireshark decrypts
the capture by itself.

## Interception and the protocol workbench

mitmproxy (11.1 or later) redirects a single program by itself, using eBPF.
The window starts it in a terminal for the password and loads
`dist/workbench.py`. The addon records every raw TCP, UDP and WebSocket
message, applies drop and rewrite rules from
`~/.config/charon/workbench.json`, and sends messages the window puts in
`~/.cache/charon/inject`.

The workbench in the window reads these recordings or plain captures. It
detects the length field that frames messages (fixed width or VarInt), cuts
the stream into messages, and marks bytes as constant, counting or varying.
From there it writes Wireshark dissectors in Lua and runs the trust probe,
which sends variations of a field and sorts the server's answers into
accepted, reacted, disconnected and silent.

## Building and testing

- `cargo build --release` builds the eBPF object with `bpf-linker` and embeds it.
- `cargo test` and `cargo clippy --all-targets` cover the Rust side.
- `dotnet test desktop/Charon.Client.Tests` covers the client library.
- Loading eBPF needs root, so the service is tested on a real system.
