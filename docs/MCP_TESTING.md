# Testing the MCP server

## Automated (run these first)

```shell
uv run pytest
```

| Suite | What it proves |
|---|---|
| `tests/unit` | Parsers, settings, thresholds, toolsets, the error envelope, and the decryption key file, with no TShark needed |
| `tests/integration/test_wifi_fixture.py` | Real TShark on `tests/fixtures/wifi/wifi_office.pcap`: networks, clients, findings, and that **every finding's display filter matches exactly its `frame_count`**; also checks that keys never reach TShark's command line |
| `tests/integration/test_connections.py`, `test_airtime.py`, `test_roaming.py`, `test_network_security.py`, `test_triage.py` | One synthetic capture per topic in which every problem is known: each is found, nothing else is, and the evidence matches TShark |
| `tests/integration/test_healthy.py` | A healthy capture raises no alarm, wherever it starts or stops and whichever login frame it misses |
| `tests/integration/test_mcp_protocol.py` | Starts `python -m pcapiq` over stdio as a client would: tool lists per toolset, titles and annotations, a successful call, and an `isError` failure |

Integration tests are skipped when TShark isn't installed. Run
`uvx pcapiq doctor` (or `uv run pcapiq doctor` in a checkout) if
they're skipped unexpectedly.

## Manual: MCP Inspector

```shell
npx @modelcontextprotocol/inspector uv run --directory . pcapiq --toolsets all
```

## Manual: in a chat client

Use the absolute path of `tests/fixtures/wifi/wifi_office.pcap`. The expected
answers are listed in [tests/fixtures/wifi/README.md](../tests/fixtures/wifi/README.md).

1. **Load and overview:** "Load `<path>\wifi_office.pcap` and give me an
   overview." Expect capture ID `wifi_office`, 362 packets, about 2.43 s, and
   protocols including `eapol`.
2. **Networks:** "List the Wi-Fi networks and their security." Expect four
   BSSIDs: CorpNet (WPA2-PSK, channel 36), GuestOpen (open), a hidden SSID,
   and LegacyWEP (WEP). Findings: WEP (critical), unencrypted data on CorpNet
   (critical), open network, hidden SSID, 802.11r without a key type on CorpNet,
   no 802.11w on the hidden network, and two weak-AP-signal findings.
3. **Clients:** "Which clients have problems?" Expect `aa:aa:aa:00:00:02`
   (low signal, about 29% retries, deauthenticated with reason 4) and
   `aa:aa:aa:00:00:03` (handshake stopped after M2, then reason 15, which
   points to a wrong passphrase). `aa:aa:aa:00:00:01` should have no findings.
4. **Verify evidence:** paste a finding's `display_filter` into Wireshark;
   the number of displayed frames must equal `frame_count`.
5. **Drill down:** "Dissect frame 12, only the eapol layer." Field names are
   Wireshark's own (for example `wlan_rsna_eapol.keydes.msgnr = 2`).
6. **Thresholds:** restart with `PCAPIQ_THRESHOLDS` pointing to a file
   containing `[thresholds]` and `low_signal_dbm = -85`. The low-signal
   finding disappears, and `thresholds_used` shows -85.

Then load the other captures in that folder and ask "What is wrong?". The
first tool call after loading should be `diagnose_capture`:

- `wifi_connections.pcap`: five different connection failures, one slow login.
- `wifi_airtime.pcap`: channel 6 is over half full; one slow client causes most of it.
- `wifi_roaming.pcap`: one failed roam, one slow roam, one client bouncing between APs.
- `wifi_security.pcap`: a deauthentication attack and a rogue AP.
- `wifi_addresses.pcap`: two clients with the address 10.0.0.5, on an open network.
- `wifi_healthy.pcap`: no problems found, and notes about what the capture misses.

## Error cases

| Ask for | Expected `error.code` |
|---|---|
| A tool with `capture_id` that was never loaded | `CAPTURE_NOT_FOUND` |
| `load_capture` on a `.txt` file | `UNSUPPORTED_CAPTURE_FORMAT` |
| `load_capture` on a missing path | `FILE_ACCESS_ERROR` |
| `filter_packets` with `limit: 0` | `VALIDATION_ERROR` |
| `filter_packets` with `wlan.fc.retry ==` (invalid filter) | `TSHARK_EXECUTION_ERROR` |
| `get_wifi_clients` with `bssid: "nope"` | `VALIDATION_ERROR` |
| Any tool with `TSHARK_PATH` set to a missing file and no TShark on `PATH` | `DEPENDENCY_NOT_FOUND` |
| A large capture with `PCAPIQ_TIMEOUT=1` | `TSHARK_TIMEOUT` |

Every failure is flagged as an error to the client and keeps the
`{"ok": false, "data": null, "error": {...}}` envelope.

## Decryption

Load an encrypted capture that includes the 4-way handshake, then call
`set_decryption_keys` with
`[{"key_type": "wpa-pwd", "value": "<passphrase>:<SSID>"}]`. Call
`get_capture_overview` again: protocols such as `ip`, `dhcp`, and `dns` should
now appear. Wireshark's public sample `wpa-Induction.pcap` (passphrase
`Induction`, SSID `Coherer`) works for this.

## Performance benchmark

Load any large capture of your own (tens of megabytes). The first
`get_capture_overview` builds the index (about 14 s for a 70 MB, 52,000-frame
802.11 capture on a laptop), and repeat calls are near-instant.
