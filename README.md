# PcapIQ

<!-- mcp-name: io.github.Mohamedaslam227/pcapiq -->

[![CI](https://github.com/Mohamedaslam227/PCAP-MCP-Server/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohamedaslam227/PCAP-MCP-Server/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pcapiq)](https://pypi.org/project/pcapiq/)
[![Python](https://img.shields.io/pypi/pyversions/pcapiq)](https://pypi.org/project/pcapiq/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/mohamedaslam227/pcap-mcp-server)](https://m8ven.ai/mcp/mohamedaslam227/pcap-mcp-server)
[![PcapIQ - Wi-Fi PCAP Analyzer on Serverdex](https://serverdex.io/server/io-github-mohamedaslam227-pcapiq/badge.svg)](https://serverdex.io/server/io-github-mohamedaslam227-pcapiq/score)

An [MCP](https://modelcontextprotocol.io) server that lets AI assistants
(VS Code Copilot, Claude, Cursor, and others) analyze Wi-Fi (802.11) and
network packet captures with **TShark**. It runs on your machine: captures
are read from local disk and never uploaded.

Ask "what is wrong with the Wi-Fi?" and get the problems ranked, with the cause.
Every finding comes with a **Wireshark display filter and example frame
numbers**, so you can check each claim yourself.

```text
You:  Load C:\captures\office.pcapng. What is wrong with the Wi-Fi?

AI:   The most serious problem for users: aa:aa:aa:00:00:03 cannot join CorpNet.
      The AP does not accept message 2 of the 4-way handshake, which usually
      means a wrong passphrase.

      Also, aa:aa:aa:00:00:02 retransmits 29% of its data frames (threshold 10%)
      and is received at -78 dBm. Evidence: 30 frames matching
      wlan.ta == aa:aa:aa:00:00:02 && wlan.fc.type == 2 && wlan.fc.retry == 1
      (e.g. frames 49, 54, 58).
```

**Contents:** [Features](#features) · [Requirements](#requirements) ·
[Install](#install) · [Use it](#use-it) · [Tools](#tools) ·
[Benchmarks](#benchmarks) · [Configuration](#configuration) ·
[Disk usage](#disk-usage) · [Privacy and security](#privacy-and-security) ·
[Contributing](#contributing)

## Features

**Diagnosis**

- **One call for "what is wrong?"** Runs every check, groups findings with the
  same cause, puts the worst first, and says what the capture cannot show.
- **Failed connections.** Follows a client through authentication, association,
  802.1X, the key handshake, and DHCP, and names the step that failed: wrong
  password, full AP, rejected login, silent DHCP server.
- **Slow Wi-Fi.** Measures how full each channel is, and how much goes to beacons,
  retransmissions, and slow clients. Includes Wi-Fi 6 (estimated).
- **Roaming.** Finds moves between APs on the captured channels, how long it took, whether 802.11r was
  used, and clients that bounce between two APs.
- **Security.** Detects floods of forged disconnects, open copies of a protected
  network, unencrypted data on a protected network, WEP, open networks, and missing
  802.11w protection.
- **Configuration.** Finds two devices with one IP address (when the traffic is
  readable), and 802.11r offered without a key type that allows it.
- **Link quality.** Signal, retry rate, and disconnect reasons for each client.

**Built to be checked**

- Each finding's display filter matches exactly the frames it claims. The tests
  compare this with real TShark.
- A short or incomplete capture is not blamed on the network: a few retries, or a
  login the capture did not finish recording, raise no alarm.
- Each finding says how certain it is, and the limits that triggered it can be
  changed in a [thresholds file](#configuration).

**Practical**

- Capture files stay on your machine, and the server makes no network requests.
  Results do go to the AI model your client uses: see
  [Privacy and security](#privacy-and-security).
- A capture is indexed once. Later answers usually take well under a second.
- Answers are small: kilobytes, not megabytes of packets.
- Decrypts WPA captures when you provide the key.
- Works with Windows, macOS, and Linux, and with any MCP client.

**Not included:** live capture, TLS and VoIP analysis, and intrusion detection on
wired networks. The
[comparison with other servers](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/benchmarks/README.md#other-mcp-servers-for-packet-captures)
lists good choices for those.

## Requirements

- **Wireshark with TShark** 3.6 or later (4.x recommended), from
  [wireshark.org](https://www.wireshark.org/download.html). On Linux:
  `sudo apt install tshark`. On macOS: `brew install wireshark`.
- **[uv](https://docs.astral.sh/uv/getting-started/installation/)**, which
  provides the `uvx` command. uv downloads Python and the server for you.

Check your setup:

```shell
uvx pcapiq doctor
```

## Install

Every client runs the same command: `uvx pcapiq`.

**VS Code**: [Install in VS Code](https://insiders.vscode.dev/redirect/mcp/install?name=pcapiq&config=%7B%22command%22%3A%22uvx%22%2C%22args%22%3A%5B%22pcapiq%22%5D%7D),
or add this to `.vscode/mcp.json` (or your user `mcp.json`):

```json
{
  "servers": {
    "pcapiq": { "type": "stdio", "command": "uvx", "args": ["pcapiq"] }
  }
}
```

**Claude Code**:

```shell
claude mcp add pcapiq -- uvx pcapiq
```

**Claude Desktop** (`claude_desktop_config.json`) and **Cursor**
(`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "pcapiq": { "command": "uvx", "args": ["pcapiq"] }
  }
}
```

If the client can't find `uvx`, use its full path (find it with `where uvx`
on Windows or `which uvx` on macOS and Linux).

## Use it

Give the assistant an absolute path to a `.pcap` or `.pcapng` file:

```text
Load C:\captures\office.pcapng and tell me what is wrong with the Wi-Fi.
```

The assistant calls `load_capture` first. The capture ID defaults to the file
name. The first analysis builds an index of the capture with one TShark pass
(often 10 to 30 seconds for a few hundred thousand packets). Later questions
about networks, clients, frame or time ranges, streams, and related packets are
answered from that index, usually in well under a second. Display filters you
write yourself still read the whole capture.

## Tools

Tools are grouped into toolsets so clients aren't overloaded; VS Code allows
128 tools per request across all servers. `core` and `wifi` are on by
default.

**`wifi`** (on by default)

| Question | Tool | What it reports |
|---|---|---|
| What is wrong? | `diagnose_capture` | Every check below in one call, worst problem first, and what the capture cannot show |
| Why can't this client connect? | `diagnose_client_connection` | Each attempt step by step, with timing and the likely cause of a failure |
| Why is the Wi-Fi slow? | `analyze_channel_airtime` | How full each channel is, who uses it, and what wastes it |
| Why do calls drop while moving? | `analyze_roaming` | Every move between APs, how long it took, and why it was slow or failed |
| Is the network secure? | `get_wifi_networks` | SSIDs, channels, security, 802.11w and 802.11r support, AP-reported load, and attacks |
| Which clients have a bad link? | `get_wifi_clients` | Association, retry rate, signal, handshakes, and disconnect reasons |

**`core`** (always on)

| Tool | What it does |
|---|---|
| `load_capture`, `list_loaded_captures`, `reload_capture`, `unload_capture` | Open and close capture files |
| `set_decryption_keys` | Decrypt WPA traffic with a passphrase or key |
| `get_capture_overview`, `get_capture_metadata`, `get_capture_time_range` | Size, duration, protocols, interfaces, and packets over time |
| `validate_capture` | Find damaged or cut-off packets |
| `filter_packets`, `dissect_packet` | Use any Wireshark display filter, or read one packet in full |

**`packets`** (off by default)

| Tool | What it does |
|---|---|
| `get_packets_by_time_range`, `get_packets_between_frames`, `get_packet_timeline` | Packets by time or frame number |
| `get_client_packets`, `get_ap_packets`, `get_flow_packets` | Packets of one client, AP, or TCP/UDP flow |
| `get_related_packets`, `get_transaction_packets` | The rest of a conversation, or one DNS, DHCP, TCP, or EAPOL exchange |
| `export_filtered_capture` | Save matching packets to a new capture file |

Enable more with `PCAPIQ_TOOLSETS=core,wifi,packets` (or `all`), or the
`--toolsets` option. `uvx pcapiq --list-toolsets` prints the current
list.

Every tool returns `{"ok": true, "data": {...}, "error": null}`. A failed call
returns `ok: false` with a stable error `code` (for example
`CAPTURE_NOT_FOUND`, `TSHARK_TIMEOUT`, or `DEPENDENCY_NOT_FOUND`) and is
flagged as an error to the client.

### Findings

```json
{
  "id": "MAC-HIGH-RETRY",
  "severity": "warning",
  "subject": "aa:aa:aa:00:00:02",
  "title": "Client aa:aa:aa:00:00:02 retransmits 29% of its data frames (threshold 10%)",
  "confidence": "high",
  "metrics": { "retry_rate": 0.2941, "retry_rate_at_least": 0.2145, "data_frames": 102 },
  "evidence": {
    "display_filter": "wlan.ta == aa:aa:aa:00:00:02 && wlan.fc.type == 2 && wlan.fc.retry == 1",
    "frame_count": 30,
    "example_frames": [49, 54, 58, 89, 95]
  }
}
```

`display_filter` matches exactly `frame_count` frames in Wireshark; the test
suite checks this with real TShark. The thresholds each result used are
returned in `thresholds_used`.

## Benchmarks

On captures with known problems PcapIQ 0.3.0 found all 30, with no false alarms,
and every finding's display filter matched exactly the frames it claimed. On a
75,000-frame capture, answers took 0.01 to 1.8 s once the index was built (about
10 s, once per capture). "What is wrong?" is answered in 5.8 kB instead of 3.6 MB
of TShark output.

[Method, limits, and a comparison with other servers](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/benchmarks/README.md),
with a script to repeat it.

## Configuration

| Environment variable | Default | Purpose |
|---|---|---|
| `PCAPIQ_TOOLSETS` | `core,wifi` | Toolsets to enable: `core`, `wifi`, `packets`, or `all` |
| `TSHARK_PATH` | auto-detected | Full path to `tshark` |
| `PCAPIQ_THRESHOLDS` | built-in | TOML file that overrides diagnostic thresholds |
| `PCAPIQ_TIMEOUT` | `300` | Seconds before a TShark run is stopped |
| `PCAPIQ_CACHE_DIR` | user cache folder | Where capture indexes are stored |
| `PCAPIQ_CACHE_TTL_HOURS` | `24` | Hours an index is kept after it is built, then it is deleted |
| `PCAPIQ_CACHE_MAX_MB` | `2048` | Cache size limit; the oldest indexes are removed first |
| `PCAPIQ_LOG_LEVEL` | `INFO` | Log level (logs go to stderr) |

Pass variables through your client's `env` setting, for example:

```json
"pcapiq": {
  "command": "uvx",
  "args": ["pcapiq"],
  "env": { "PCAPIQ_TOOLSETS": "all", "PCAPIQ_THRESHOLDS": "C:\\wifi\\thresholds.toml" }
}
```

Thresholds file (any subset; unknown names are rejected at startup):

```toml
[thresholds]
low_signal_dbm = -70        # average signal below this is flagged
very_low_signal_dbm = -80   # ...and is critical below this
high_retry_rate = 0.10      # data-frame retry fraction flagged, once enough frames prove it
very_high_retry_rate = 0.25 # ...and critical above this
min_frames_for_rates = 20   # minimum frames before judging signal or retries
slow_connection_ms = 2000   # time to join a network that is flagged
high_channel_utilization = 0.50      # fraction of a channel's time in use
very_high_channel_utilization = 0.75 # ...and critical above this
high_beacon_airtime = 0.10  # channel time used by beacons and probe responses
high_retry_airtime = 0.20   # data airtime spent on retransmissions
slow_client_airtime = 0.20  # share of data airtime before a client is "slow"
slow_client_ratio = 3       # ...and how many times less efficient than the others
slow_roam_ms = 150          # time to move to another AP that is flagged
ping_pong_seconds = 30      # returning to the previous AP within this is ping-pong
deauth_flood_per_second = 10 # disconnect frames for one AP within a second
```

## Disk usage

The first question about a capture builds a SQLite index of it
(one file per capture, named after it, such as
`wifi_office-341cb88f96bf996e.sqlite`), so later questions take milliseconds
instead of decoding the whole capture again. Expect roughly 350 bytes of index
per packet, so a capture of many small frames can have an index larger than
itself. Your capture files are never changed.

The index holds packet metadata and Wireshark's one-line summary of each
packet, not payloads. For unencrypted traffic, summaries can include DNS names
and HTTP request paths.

Index files never pile up:

- Each index is deleted **24 hours after it is built**
  (`PCAPIQ_CACHE_TTL_HOURS`). Expired indexes are removed when the server
  starts, every hour while it runs, and whenever one is used.
- `unload_capture` deletes that capture's index immediately.
- The whole cache never exceeds `PCAPIQ_CACHE_MAX_MB`.
- `uvx pcapiq clean` deletes every index now, and
  `uvx pcapiq doctor` shows how many there are and their total size.

Cache location: `%LOCALAPPDATA%\pcapiq\cache` on Windows,
`~/Library/Caches/pcapiq` on macOS, `~/.cache/pcapiq` on Linux.

## Privacy and security

- Tool results, including MAC addresses, SSIDs, and IP addresses, go to the
  AI model your client uses. Load only captures you may share with that
  provider.
- Decryption keys set with `set_decryption_keys` are written to a private
  temporary Wireshark configuration directory while TShark runs. They never
  appear on the command line, in logs, or in tool results. Indexes built from
  decrypted captures are kept in a temporary folder that is deleted when the
  server exits.
- The only tool that writes files is `export_filtered_capture` (in the
  `packets` toolset), and it never overwrites the source capture.

## Contributing

Bug reports, wrong answers, and code are welcome.
[CONTRIBUTING.md](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/CONTRIBUTING.md) explains how to report a problem without
sharing private captures, how the code is organized, and how to add an analysis.

```shell
git clone https://github.com/Mohamedaslam227/PCAP-MCP-Server
cd PCAP-MCP-Server
uv venv && uv pip install -e ".[dev]"
uv run pytest            # unit, TShark integration, and MCP protocol tests
```

- Report security problems privately: [SECURITY.md](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/SECURITY.md)
- What changed in each version: [CHANGELOG.md](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/CHANGELOG.md)
- Manual test steps: [docs/MCP_TESTING.md](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/docs/MCP_TESTING.md)
- Releasing and directory listings: [docs/PUBLISHING.md](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/docs/PUBLISHING.md)

## License

[MIT](https://github.com/Mohamedaslam227/PCAP-MCP-Server/blob/main/LICENSE)

PcapIQ runs TShark, which is part of [Wireshark](https://www.wireshark.org) and is
installed separately under its own license. PcapIQ is not affiliated with the
Wireshark Foundation.
