# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/). Until 1.0, tool names and
parameters may still change, and every change is recorded here.

## [Unreleased]

Fewer false alarms: short captures, and captures that begin, stop, or miss a
frame during a login, no longer make a healthy network look broken.

### Added
- `SEC-UNENCRYPTED-DATA`: readable data on a network that advertises encryption.
- `NET-DUPLICATE-IP`: two devices that use one IP address, seen in ARP. Needs an
  open network or decryption keys.
- `CFG-FT-WITHOUT-KEY-TYPE`: 802.11r offered without a key type that allows it.
- `diagnose_capture` says how many clients were connected before the capture
  began, how many connection attempts have no visible ending, when a retry rate
  rests on too few frames, and when encryption hides IP addresses.
- `get_wifi_clients` reports `retry_rate_at_least`, the lowest retry rate the
  captured frames allow with 95% confidence.
- `file_problem` in the overview, metadata, time range, and validation results says
  when a file is cut short or damaged, and how much of it was read.
- `benchmarks/cuts.py` cuts healthy captures in 4,006 ways and counts false alarms.

### Changed
- Retries are flagged, or called critical, only when `retry_rate_at_least` is above
  the threshold. Before, 3 retries in 20 frames raised a warning. In small
  captures some findings that were critical are now warnings.
- `load_capture` reads a file again when it has changed (`reloaded`), and refuses an
  ID that already stands for another file. Before, it silently kept the first file.
- The capture index stores ARP senders and damaged frames. Existing indexes are rebuilt once.

### Fixed
- A capture that stopped during a healthy login was reported as a wrong passphrase,
  an untrusted certificate, or a silent server. It is now `incomplete`.
- One missed handshake frame was reported as an unfinished handshake, although the
  client was connected.
- Logins are judged correctly when only the client or only the AP was heard, when
  two adapters heard the same frames or had slightly different clocks, when frames
  are out of order, and when the clock was set back.
- A file that ends in the middle of a packet, as after an interrupted recording,
  failed in every tool. Everything before the break is now used.
- Frames that the radio marked as damaged invented networks and clients with
  garbled addresses. They now count as airtime only.
- In captures with shortened packets, protected networks were reported as open or
  WEP. Their security is now `Unknown (beacons cut short)`.
- Captures with packets that have no readable time are analyzed instead of refused.
- Two PcapIQ processes can open the same new capture at the same time on Windows.
- Very large packet or stream numbers, and filters with a NUL character, returned
  an internal error instead of an explanation.

## [0.3.1] - 2027-01-01

### Fixed
- With TShark 4.4, networks using the original WPA were reported as WEP, with a
  critical finding. Existing indexes are rebuilt once.

## [0.3.0] - 2027-01-01

Explains why Wi-Fi is bad, not only what is in the capture: failed connections,
busy channels, slow roams, and attacks, or all of them in one call.

### Added
- `diagnose_capture`: runs every Wi-Fi check in one call, groups findings with the
  same cause, ranks them, and names the tool that explains each one. It also
  says what the capture cannot show.
- `diagnose_client_connection`: follows one client through every connection
  attempt (authentication, association, 802.1X, key handshake, DHCP, first
  data), times each step, and explains which step failed or was slow. New
  threshold: `slow_connection_ms`.
- `analyze_channel_airtime`: how full each channel is, which devices and
  networks use the airtime, and how much goes to beacons, retransmissions, and
  slow clients, with configurable thresholds. Airtime of Wi-Fi 6 and newer
  frames, which TShark does not compute, is estimated and labelled as such.
- `analyze_roaming`: every client move between APs of a network, with the
  method (802.11r, full login, key handshake), handover time, and data gap.
  Flags failed roams, slow roams, and clients bouncing between APs. New
  thresholds: `slow_roam_ms`, `ping_pong_seconds`.
- `get_wifi_networks` flags deauthentication floods (and whether the signal shows
  they are forged), one SSID offered with different security, and networks
  without management frame protection. New threshold: `deauth_flood_per_second`.
- `get_wifi_networks` reports management frame protection (802.11w),
  802.11r fast roaming support, and the station count and channel utilization
  the AP advertises (BSS Load element).
- `benchmarks/`: a script that measures accuracy, speed, and answer size through
  MCP, with the results and a comparison with other servers.
- Contributing guide, security policy, code of conduct, and issue forms.
- The capture index stores each packet's Info summary, airtime, EAP, and
  roaming fields. Existing indexes are rebuilt once.

### Changed
- `get_wifi_clients` is much faster on captures with many clients: it reads
  the index a fixed number of times instead of several times per client.
  Results are unchanged.
- Frame range, time range, client, AP, TCP/UDP flow, DNS/DHCP/TCP/EAPOL
  transaction, related-packet, and unfiltered timeline lookups are answered
  from the capture index once it exists, in milliseconds instead of a full
  TShark pass.
- `validate_capture` runs one TShark pass instead of five.
- `dissect_packet` no longer decodes the whole capture up to a management,
  control, or encrypted data frame once the index exists. Frames that depend on
  earlier traffic, and captures with decryption keys, are decoded as before.

### Fixed
- Client disconnect findings no longer end in an empty reason when the
  disconnect frame is encrypted.
- Time ranges no longer drop a packet captured at exactly the start or end
  time.

## [0.2.0] - 2026-12-20

First release published to PyPI and the MCP Registry.

### Added
- `get_wifi_networks`: networks per BSSID with SSID (hidden SSIDs included),
  channel, band, security mode, beacon interval, and signal.
- `get_wifi_clients`: clients with associated BSSID, retry rate, signal,
  4-way handshake messages, and disconnect reason codes.
- Findings with evidence: each finding includes a Wireshark display filter that
  matches exactly the frames it counts, plus example frame numbers.
- Configurable thresholds (`PCAPIQ_THRESHOLDS`), returned as
  `thresholds_used`.
- Toolsets (`PCAPIQ_TOOLSETS`, `--toolsets`, `--list-toolsets`). `core` and
  `wifi` are on by default.
- `pcapiq doctor` checks TShark, Capinfos, fields, thresholds, and the
  cache directory.
- Tool titles and annotations (read-only, destructive, idempotent).
- TShark timeout (`PCAPIQ_TIMEOUT`) and minimum TShark version 3.6.
- TShark discovery on macOS and Linux default install paths.
- Capture indexes are deleted 24 hours after they are built
  (`PCAPIQ_CACHE_TTL_HOURS`), when their capture is unloaded, or with
  `pcapiq clean`. Index files are named after their capture, and
  `doctor` reports cache usage.

### Changed
- TShark reads captures from stdin and writes exports to stdout, so it
  never opens user paths. This works with confined installs such as Ubuntu
  26.04, whose AppArmor profile blocks TShark from reading files outside
  `/tmp`.
- Requires `mcp>=2.2,<3`. Versions before 2.2.0 have known vulnerabilities
  (GHSA-qx49-fqc8-xw99, high, and four medium advisories).
- One TShark pass per capture builds a SQLite index, which later calls reuse.
  On a 70 MB capture, a capture summary takes 3.7 s on the first call and
  milliseconds after that; it previously took 67 s on every call.
- Failed tool calls are flagged `isError` and keep the `{ok, data, error}`
  envelope.
- Decryption keys are passed to TShark in a private temporary config file
  instead of on the command line.
- `load_capture(file_path, capture_id="")`: `file_path` comes first, and the
  ID defaults to the file name.
- `dissect_packet` returns real Wireshark field names (for example
  `wlan.fc.retry`) and accepts a `layers` filter.
- Packet summaries are the Wireshark Info column.

### Removed
- PyShark dependency.
- `get_summary` and `get_capture_statistics`, merged into
  `get_capture_overview`.
- `get_capture_interfaces` (`get_capture_metadata` includes interfaces).
- `get_packet_by_number` (use `dissect_packet`).
- `server.py`, `requirements.txt`, and the Dockerfile. Run
  `pcapiq` or `python -m pcapiq` instead.

## [0.1.0]

Initial local-only version: 23 tools for capture lifecycle, packets, analysis,
and export.
