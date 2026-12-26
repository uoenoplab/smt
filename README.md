# SMT-NG: Secure Message Transport on Homa

> [!CAUTION]
> We can rebase and force-push this branch. Be prepared to get reset.

![The client and the server set up keys in user space; then the client sends a message, SMT seals it as TLS records in Homa, and the server authenticates and decrypts it](smt-apps/figures/smt-wire.svg)

- SMT encrypts Homa messages as TLS records inside the transport.
- The sender seals each message as one or more TLS 1.2 or TLS 1.3 records,
  with AES-GCM-128 or AES-GCM-256. The receiver authenticates each record in
  the kernel.
- Applications keep the message API and the parallelism of Homa.
- Paper:
  [Designing Transport-Level Encryption for Datacenter Networks](https://github.com/uoenoplab/smt/blob/main/smt-oakland26.pdf)
  (IEEE S&P 2026). It describes the design and an evaluation of the first
  version.

This branch:

- Upstream Homa ([PlatformLab/HomaModule](https://github.com/PlatformLab/HomaModule)
  `main`, 05b66328 of 2026-12-24), with SMT in the same module, `homa.ko`.
- This Homa carries its packets in UDP datagrams (port 5001). It does not
  interoperate with the versions of Homa and SMT that use IP protocol 146.
  SMT for the last version of Homa on protocol 146 is on the
  [`test/smt-ng-last-native-before-udp`](https://github.com/uoenoplab/smt/tree/test/smt-ng-last-native-before-udp)
  branch.
- Software crypto only: the `gcm(aes)` of the kernel.
- SMT-NG with NIC TLS offload is on the
  [`smt-ng-tls-offload`](https://github.com/uoenoplab/smt/tree/smt-ng-tls-offload)
  branch.
- The README of Homa is [README-homa.md](README-homa.md).

## Quick start

```
make                    # homa.ko with SMT
sudo modprobe -a udp_tunnel ip6_udp_tunnel
sudo insmod homa.ko
sudo sysctl net.homa.debug_only_smt_fixed_key=1   # allow the built-in key, for debugging only
make -C smt-apps/unloaded
# server
smt-apps/unloaded/simple_server --proto smt -p 2000 -l 1500
# client: 1000 echoes, every byte checked
smt-apps/unloaded/simple_client --proto smt -a <server> -p 2000 -l 1500 -n 1000 -c
```

- Tested on Linux 6.17.
- `make NO_CONFIG_SMT=1` builds plain Homa. So does `make __STRIP__=1`.
- SMT supports IPv4 only.
- The two ends must have the same MTU on their route to each other. Each end
  derives the layout of the records from it. If the MTUs differ, the receiver
  drops the packets and the RPCs time out.
- These programs have no handshake. They give their SMT sockets the
  built-in key, which all peers share and which protects nothing.
  [SMT APIs](smt-design.md#smt-apis) tells how an application gets its keys.

## Kernel interface and features

| interface | what it does |
|---|---|
| `setsockopt(fd, SOL_TLS, TLS_TX or TLS_RX, ...)` | installs or replaces the key of one direction for one peer ([SMT APIs](smt-design.md#smt-apis)) |
| `setsockopt(fd, SOL_TLS, SMT_KEY_DEL, ...)` | deletes the keys of one peer |
| `setsockopt(fd, SOL_TLS, SMT_DEBUG_FIXED_KEY, ...)` | debugging and benchmarks only: gives the socket the built-in key for all peers, with TLS 1.2 or 1.3 and AES-GCM-128 or -256 |
| sysctl `net.homa.smt_key_idle_secs` | deletes the keys of a peer after this many seconds without an RPC. 0 (default): never |
| sysctl `net.homa.debug_only_smt_fixed_key` | 1 allows `SMT_DEBUG_FIXED_KEY` on this host. 0 (default): it fails with EPERM |

- Records: TLS 1.2 or TLS 1.3, with AES-GCM-128 or AES-GCM-256. The key
  structs wrap those of kTLS.
- A record fills whole segments. New data leaves in whole records. A
  retransmission can start and end at any segment. The receiver authenticates
  each record independently ([On the wire](smt-design.md#on-the-wire)).
- The nonce of a record comes from its RPC id and its position in the
  message. The RPCs share no record counter, so they stay independent, as
  in Homa.
- Keys apply to one peer (IPv4 address and Homa port). A socket with keys
  refuses RPCs with a peer that has no keys. Only the built-in key of
  `SMT_DEBUG_FIXED_KEY` serves all peers, for debugging and benchmarks.
- An application can replace and delete keys. The RPCs that use a key
  when it is replaced or deleted finish with it.
- Replay guard: a server drops a request for an RPC that it authenticated
  before ([Security design](smt-design.md#security-design)).
- Crypto: software AES-GCM through the crypto API of the kernel
  (`gcm(aes)`).
- [Build switches](#build-switches) turn the performance features on or off.

## Layout

| path | contents |
|---|---|
| `homa_*` | upstream Homa, with the changes in [What SMT changes in Homa's files](#what-smt-changes-in-homas-files) |
| `smt_outgoing.c`, `smt_incoming.c` | the record layer: lay out and seal the records of a message, authenticate and decrypt them, replay guard |
| `smt_utils.c`, `smt_sw.c` | the keys of each peer, and the AES-GCM requests to the crypto API of the kernel |
| `smt_plumbing.c`, `smt_*.h` | the calls from Homa into SMT, and the shared definitions |
| `smt_uapi.h`, `smt_uapi.c` | the setsockopt interface. `smt_uapi.c` sets the fixed test keys for the apps |
| `smt-apps/` | the [user-space apps](#user-space-apps) |
| `test/smt/` | the unit tests of SMT: Homa built with `CONFIG_SMT`, the mocks of Homa's unit tests, and no AES-GCM. `make -C test/smt test` |
| `smt-apps/figures/` | the [animation of SMT on the wire](smt-design.md#on-the-wire) (`smt-wire.svg`, which `smt-wire.py` draws, and the interactive `smt-wire.html`) |
| `smt-design.md` | the key interface, the wire format and the security design of SMT |
| `README-homa.md` | the README of Homa |

## User-space apps

Run `make` in each directory of [smt-apps](smt-apps). The Go and Rust
programs need their toolchains. `make cert` in `handshake-c` makes `ca.pem`
and a certificate for each end. The handshake programs read these files
from the directory that they run in.

| program | language | protocols | SMT keys |
|---|---|---|---|
| `unloaded/simple_server`, `simple_client` | C | smt, homa, tcp, tcp_ktls | the built-in key only, no handshake |
| `unloaded-golang/simple_server`, `simple_client` | Go | smt, homa, tcp, tcp_ktls (with `GODEBUG=asyncpreemptoff=1`: a kTLS fault in Linux 6.17 breaks the connection when a signal interrupts a blocked send) | the built-in key, or `--handshake` with optional `--mtls` |
| `unloaded-rust/simple_server`, `simple_client` | Rust | smt, homa, tcp, tcp_ktls | the built-in key, or `--handshake` with optional `--mtls` |
| `handshake-c/smt_handshake` | C | smt | a handshake with an optional client certificate, then one echo |
| `loaded/loaded_server`, `loaded_client` | C | smt, homa, tcp, tcp_ktls | the built-in key |

- The three `unloaded` versions take the same options and print the same
  RESULT JSON. The CONFIG block of the Go and Rust versions also gives the
  kind of keys.
- They send one RPC at a time. `-l` gives the size of the messages, or
  `request,response`. `-n` gives the number of round trips. `-c` checks
  every echoed byte.
- Without `--handshake`, the programs give an SMT socket the built-in key
  (`SMT_DEBUG_FIXED_KEY`), and a kTLS socket fixed test keys. Both are TLS
  1.2 and AES-GCM-128. `SMT_TLS=13` and `SMT_KEY_BITS=256` in the
  environment change them.
- The built-in key needs `net.homa.debug_only_smt_fixed_key=1` on each
  host, or the SMT programs stop with an error.
- The programs pin themselves to core 1. With `HOMA_ECHO_PIN_CORE_DISABLE=1`
  they stay where `taskset` puts them. A client and a server on one host
  need this, because on one core the busy-polling client competes with the
  server.
- `--handshake` (Go and Rust, `--proto smt`): the keys come from a TLS 1.3
  handshake over Homa to port 4433 of the server, as in `handshake-c`. The
  records are TLS 1.3, with AES-GCM-128. With `--mtls` the client presents
  `client.pem`, and the server requires a client certificate. All handshake
  servers and clients here interoperate.

## Build switches

| switch | default | what it does | measured effect |
|---|---|---|---|
| `CONFIG_SMT_TX_PIPELINE` | on | sends granted data while the rest of the message is copied and sealed | not measured on this branch |
| `CONFIG_SMT_RX_ALIGN` | on | lays out received ciphertext so that AES-GCM steps from packet to packet on 16-byte boundaries | not measured on this branch |
| `ENABLE_TIME_TRACE=0` | on | leaves out the timetrace records of Homa (about 380 ns for each RPC) | not measured on this branch |
| `CONFIG_SMT_RX_ZC` | on | decrypts records of 4 KB or more directly into the buffers of the user | mean RTT of one RPC at a time, 16 KB: 84.2 µs off, 79.8 µs on. 64 KB: 188.7 µs off, 181.3 µs on. Throughput, 8 KB × 50: 321.4 kops off, 326.6 kops on. 64 B × 50: 794.8 and 796.2 kops. 64 KB × 50: 30.1 and 30.2 kops |
| `CONFIG_SMT_NO_REPLAY_GUARD` | off | measurement only: no replay guard | not measured on this branch |
| `CONFIG_SMT_NOCRYPTO` | off | tests only: frames the records but does not encrypt them | |

The Makefile turns on the first four with `SMT_FEATURES`.
`make SMT_FEATURES=` builds without them.
`make SMT_CFLAGS=-DCONFIG_SMT_NOCRYPTO` adds a switch.
`make debug` adds the log messages of SMT.

SMT decrypts records straight into the buffers of the user in two cases:
records from a sender on the same host (always, because their pages belong
to the sender), and with `CONFIG_SMT_RX_ZC` records of 4 KB or more. Each
64 KB bpage of the buffer region is pinned when it first receives such a
record, and stays pinned until the socket closes. So up to the whole region
stays pinned. This memory does not count against `RLIMIT_MEMLOCK`. Only the
process that received first can receive into the region this way. In
another process, for example a child after `fork`, the records of the
second case fall back to the copy, and those of the first case fail with
`EXDEV`. Do not remap the region after you register it.

## Evaluation

The tests ran on two CloudLab xl170 hosts with Linux 6.17.8. Each host has a
Xeon E5-2640 v4 (10 cores) and a 25 Gb/s ConnectX-4 Lx NIC. Each echo below
checks every byte.

| test | result |
|---|---|
| echo of 34 sizes from 1 B to 1 MB, with `max_gso_size` 10000 and 65000. The sizes include the segment, record and trailer boundaries. TLS 1.2 and 1.3 × AES-GCM-128 and -256, with `CONFIG_SMT_RX_ZC` off and on. Plain Homa | 18 sweeps, 0 failures |
| echo of 11 sizes with 1 % of the Homa packets dropped: TLS 1.2 and 1.3, `CONFIG_SMT_RX_ZC` off and on | 8 sweeps, 0 failures |
| echo with MTU 1400, 1280 and 576 on both hosts | 0 failures |
| echo over loopback with MTU 1500, 9000 and 65536, and with 2 % of the packets dropped | 0 failures |
| `unloaded` in C, Go and Rust, every server and client pair: Homa, SMT (TLS 1.2 and 1.3), TCP, kTLS. 64 B, 1 MB, 3000 B requests with 100000 B responses, and the reverse | 180 / 180 |
| handshake servers and clients (`handshake-c`, `--handshake` in Go and Rust), every pair, without and with mutual TLS. Then clients without a certificate against servers that require one | 17 / 17 pairs pass. The servers refuse the 6 clients without a certificate |
| unit tests of Homa (`test`) and of SMT (`test/smt`) | 960 / 960 and 31 / 31 |
| builds: default, `SMT_FEATURES=`, `NO_CONFIG_SMT=1`, `__STRIP__=1 NO_CONFIG_SMT=1` | no compiler warnings in the files of Homa and SMT |

No test caused a kernel warning. We did not test two ends with different
MTUs.

The tables below compare this branch with SMT on protocol 146, and each
with Homa without encryption. SMT uses TLS 1.2 and AES-GCM-128. Each value
is the mean of 3 rounds. `CONFIG_SMT_RX_ZC` was off for these tables, so
they do not show the default build. [Build switches](#build-switches) gives
the values with it on.

One RPC at a time, mean RTT in µs:

| message | SMT, this branch | Homa over UDP | SMT, protocol 146 | Homa, protocol 146 |
|---|---|---|---|---|
| 64 B | 20.1 | 17.7 | 20.2 | 17.6 |
| 1 KB | 22.2 | 18.8 | 22.7 | 18.8 |
| 4 KB | 39.4 | 30.1 | 35.1 | 27.3 |
| 8 KB | 59.9 | 41.0 | 54.8 | 38.5 |
| 16 KB | 85.2 | 49.5 | 74.9 | 47.6 |
| 64 KB | 193.2 | 103.1 | 170.9 | 96.5 |

Throughput in thousands of RPCs per second. The client and the server have
12 threads each. For 64 KB, `unsched_bytes` is 60000, so the receiver
schedules the messages. For the other sizes it is 100000.

| message × RPCs in flight | SMT, this branch | Homa over UDP | SMT, protocol 146 | Homa, protocol 146 |
|---|---|---|---|---|
| 64 B × 50 | 799.4 | 874.3 | 828.3 | 902.8 |
| 64 B × 150 | 813.9 | 893.6 | 845.9 | 922.1 |
| 1 KB × 50 | 798.3 | 875.5 | 824.6 | 902.8 |
| 1 KB × 150 | 817.0 | 894.8 | 850.6 | 918.5 |
| 8 KB × 50 | 320.5 | 352.8 | 343.3 | 350.7 |
| 8 KB × 150 | 351.4 | 353.9 | 350.0 | 351.5 |
| 64 KB × 50 | 30.2 | 31.1 | 41.9 | 35.3 |
| 64 KB × 150 | 29.6 | 30.7 | 40.8 | 35.0 |

- For messages up to 1 KB, one RPC at a time takes about as long as on
  protocol 146.
- From 4 KB, the RTT is higher than on protocol 146, and the throughput
  of 64 KB messages is lower. Homa without encryption shows the same direction
  between protocol 146 and UDP, with a smaller difference.

## What SMT changes in Homa's files

| file | change |
|---|---|
| `homa_sock.c`, `homa_sock.h` | the SMT state of each socket, set up with the socket and released in `homa_sock_destruct` with its buffer pool |
| `homa_rpc.c`, `homa_rpc.h` | each RPC finds the keys of its peer and holds them until it is reaped |
| `homa_outgoing.c` | lays out and seals messages as records |
| `homa_incoming.c` | queues packets in the order of their data. At the end of a batch, an RPC goes to the user only when its next record is whole. Decrypts each record on its way to the user (`homa_copy_to_user`) |
| `homa_offload.c` | GRO bypass for single-packet SMT messages |
| `homa_plumbing.c` | the `SOL_TLS` setsockopt, the sysctls `smt_sw_pool_init`, `smt_key_idle_secs` and `debug_only_smt_fixed_key`, load and unload |
| `homa_timer.c` | deletes the keys that no RPC used for `smt_key_idle_secs`, about once a second |
| `homa_metrics.c`, `homa_metrics.h` | `smt_replay_drops`, `smt_replay_too_old`, `smt_decrypt_errors` |
| `timetrace.c`, `timetrace.h` | `ENABLE_TIME_TRACE` can come from the build. `tt_parse_homa_pkt` compiles only for kernels with their own timetrace |

## Design

[smt-design.md](smt-design.md) describes the key interface (SMT APIs), the wire format and the security design.

The upstream sendmsg ABI requires `msg_controllen = sizeof(struct homa_sendmsg_args)`. To receive a new RPC ID, set `id_out` to its output address. On success, sendmsg returns the length of the message. See `man/sendmsg.2`.
