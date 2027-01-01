# PcapIQ

<!-- mcp-name: io.github.Mohamedaslam227/pcapiq -->

[![M8ven Score](https://m8ven.ai/badge/mcp/mohamedaslam227/pcap-mcp-server)](https://m8ven.ai/mcp/mohamedaslam227/pcap-mcp-server)
[![PcapIQ - Wi-Fi PCAP Analyzer on Serverdex](https://serverdex.io/server/io-github-mohamedaslam227-pcapiq/badge.svg)](https://serverdex.io/server/io-github-mohamedaslam227-pcapiq/score)

An [MCP](https://modelcontextprotocol.io) server that lets AI assistants
(VS Code Copilot, Claude, Cursor, and others) analyze Wi-Fi (802.11) and
network packet captures with **TShark**. It runs on your machine: captures
are read from local disk and never uploaded.

Every finding comes with a **Wireshark display filter and example frame
numbers**, so you can check each claim in Wireshark.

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

| Toolset | Tools |
|---|---|
| `core` (always on) | `load_capture`, `list_loaded_captures`, `unload_capture`, `reload_capture`, `set_decryption_keys`, `get_capture_overview`, `get_capture_metadata`, `get_capture_time_range`, `validate_capture`, `filter_packets`, `dissect_packet` |
| `wifi` | `diagnose_capture`, `diagnose_client_connection`, `get_wifi_networks`, `get_wifi_clients`, `analyze_channel_airtime`, `analyze_roaming` |
| `packets` | `get_packets_by_time_range`, `get_packets_between_frames`, `get_related_packets`, `get_packet_timeline`, `get_flow_packets`, `get_client_packets`, `get_ap_packets`, `get_transaction_packets`, `export_filtered_capture` |

What the Wi-Fi tools answer:

| Question | Tool | What it reports |
|---|---|---|
| What is wrong? | `diagnose_capture` | Every check below in one call, worst problem first, and what the capture cannot show |
| Why can't this client connect? | `diagnose_client_connection` | Each attempt step by step (authentication, association, 802.1X, key handshake, DHCP), with timing and the likely cause of a failure |
| Why is the Wi-Fi slow? | `analyze_channel_airtime` | How full each channel is, who uses it, and how much goes to beacons, retransmissions, and slow clients |
| Why do calls drop while moving? | `analyze_roaming` | Every move between APs, how long it took, and why it was slow or failed |
| Is the network secure? | `get_wifi_networks` | SSIDs, channels, security, 802.11w and 802.11r support, AP-reported load; flags floods of forged disconnects, a rogue AP without encryption, WEP, and open networks |
| Which clients have a bad link? | `get_wifi_clients` | Association, retry rate, signal, handshakes, and disconnect reasons |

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
  "severity": "critical",
  "subject": "aa:aa:aa:00:00:02",
  "title": "Client aa:aa:aa:00:00:02 retransmits 29% of its data frames (threshold 10%)",
  "confidence": "high",
  "metrics": { "retry_rate": 0.2941, "data_frames": 102 },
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
high_retry_rate = 0.10      # data-frame retry fraction flagged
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

## Development

```shell
git clone https://github.com/Mohamedaslam227/PCAP-MCP-Server
cd PCAP-MCP-Server
uv venv && uv pip install -e ".[dev]"
uv run pytest            # unit, TShark integration, and MCP protocol tests
uv run ruff check src tests scripts benchmarks
uv run python benchmarks/run.py --only accuracy
```

The repository's `.vscode/mcp.json` runs the working copy with every
toolset. Integration tests use the synthetic captures described in
[tests/fixtures/wifi/README.md](tests/fixtures/wifi/README.md); regenerate them
with `python scripts/make_wifi_fixtures.py`. Manual testing steps are in
[docs/MCP_TESTING.md](docs/MCP_TESTING.md).

### Releasing

1. Update the version in `pyproject.toml` and in both places in
   `server.json`, then add a `CHANGELOG.md` section.
2. Run `python scripts/check_release.py` and `python benchmarks/run.py`.
3. Tag and push: `git tag v0.3.0 && git push origin v0.3.0`.

The release workflow builds the package and publishes it to PyPI (trusted
publishing). It then publishes `server.json` to the MCP Registry (GitHub OIDC)
and creates a GitHub release.

## License

[MIT](LICENSE)
