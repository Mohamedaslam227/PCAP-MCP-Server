# Contributing to PcapIQ

Bug reports, wrong answers, captures that confuse the tools, and code are all
welcome. You do not need to be a Wi-Fi expert: "this finding makes no sense to
me" is a useful report.

## Report something

- **A wrong or missing finding**: use the
  [wrong answer form](https://github.com/Mohamedaslam227/PCAP-MCP-Server/issues/new?template=wrong_answer.yml).
  These reports help the most.
- **A crash or setup problem**: use the
  [bug form](https://github.com/Mohamedaslam227/PCAP-MCP-Server/issues/new?template=bug_report.yml)
  and include the output of `uvx pcapiq doctor`.
- **A security problem**: follow [SECURITY.md](SECURITY.md). Do not open an issue.

**Do not attach captures from networks you do not own.** Captures hold MAC
addresses, network names, and sometimes readable traffic, and issues are public.
Often the finding, its display filter, and the fields of a few frames are enough.

## Set up

You need Python 3.11 or later, [uv](https://docs.astral.sh/uv/), and Wireshark
with TShark 3.6 or later.

```shell
git clone https://github.com/Mohamedaslam227/PCAP-MCP-Server
cd PCAP-MCP-Server
uv venv && uv pip install -e ".[dev]"
uv run pcapiq doctor
uv run pytest
```

Tests that need TShark are skipped when it is not installed. To try your copy in a
client, run `uv run --directory <path to the repository> pcapiq`.

## How the code is organized

| Folder in `src/pcapiq` | What belongs there |
|---|---|
| `adapters/` | Everything that runs TShark, reads files, or stores the index |
| `application/services/` | The analysis. No TShark commands and no MCP code |
| `api/tools/` | The MCP tools: thin functions with the descriptions assistants read |
| `schemas/` | Findings, errors, and the interfaces between layers |
| `config/` | Settings and thresholds |

To add an analysis: write a service, create it in `bootstrap.py`, add a function in
`api/tools/`, and list it in `api/tools/registry.py`. A new packet field goes in
`adapters/index/fields.py`, together with a higher `INDEX_VERSION` in `store.py`.

## Rules for findings

1. **Evidence must be exact.** The display filter must match exactly
   `frame_count` frames in Wireshark. Every finding needs a test that checks this
   with real TShark.
2. **Say how sure you are.** Use `heuristic` confidence for anything inferred.
3. **No surprises in limits.** Numbers that decide whether something is flagged
   belong in `config/thresholds.py`, so users can change them.
4. **Say what the capture cannot show.** A missing finding must not read as
   "everything is fine" when the data was not there.

Test captures are generated, not recorded: add a scenario to
`scripts/make_wifi_fixtures.py`, describe the expected result in
`tests/fixtures/wifi/README.md`, and include a harmless case next to each problem,
so false alarms are caught too.

## Before you open a pull request

```shell
uv run ruff check src tests scripts benchmarks
uv run ruff format src tests scripts benchmarks
uv run pytest
uv run python benchmarks/run.py --only accuracy
```

- Keep one topic per pull request.
- Add a line under `## [Unreleased]` in `CHANGELOG.md` if users will notice the change.
- New tools need a good reason: every tool definition takes space in the
  assistant's context. Extending an existing tool is often better.

By contributing you agree that your work is released under the
[MIT License](LICENSE), and to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
