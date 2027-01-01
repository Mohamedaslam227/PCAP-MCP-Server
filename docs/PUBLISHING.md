# Releasing and directory listings

For maintainers.

## Release a version

1. Update the version in `pyproject.toml` and in both places in `server.json`, and
   give the `CHANGELOG.md` section its version and date.
2. Run `python scripts/check_release.py` and `python benchmarks/run.py`.
3. Merge to `main` once CI passes on Linux, Windows, and macOS.
4. Tag and push: `git tag v0.3.0 && git push origin v0.3.0`.

The release workflow builds the package and publishes it to PyPI (trusted
publishing). It then publishes `server.json` to the MCP Registry (GitHub OIDC)
and creates a GitHub release.

## Where PcapIQ is listed

Checked on 2027-01-01. Entries on a directory may lag behind a release.

| Place | Listed | How it gets there |
|---|---|---|
| [PyPI](https://pypi.org/project/pcapiq/) | Yes | The release workflow |
| [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=pcapiq) | Yes | The release workflow |
| [Glama](https://glama.ai/mcp/servers/Mohamedaslam227/PCAP-MCP-Server) | Yes | Added by Glama. Claiming it needs a `glama.json` and a sign-in |
| [M8ven](https://m8ven.ai/mcp/mohamedaslam227/pcap-mcp-server), [Serverdex](https://serverdex.io/server/io-github-mohamedaslam227-pcapiq/score) | Yes | Linked by the badges in the README |
| [Skills Hub](https://skills-hub.ai/mcp-servers/io-github-mohamedaslam227-pcapiq) | Yes | Copied from the MCP Registry |
| [PulseMCP](https://www.pulsemcp.com/submit) | Not found | Submit an AI catalog URL |
| [mcp.so](https://mcp.so/submit) | Not found | Submit form |
| [mcpservers.org](https://mcpservers.org/submit) | Not found | Submit form |
| [awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers/blob/main/CONTRIBUTING.md) | No | Pull request with one line. The list requires the README to link to the Glama listing |
| Container image | No | Would need a Dockerfile with TShark and a publishing workflow |

Smithery and LobeHub could not be checked without a browser.

## Text for listings

**Name:** PcapIQ

**Short:** Wi-Fi (802.11) packet capture diagnosis with TShark: failed
connections, busy channels, slow roams, and attacks, each with a Wireshark filter
to check it.

**Tags:** wifi, 802.11, wlan, pcap, wireshark, tshark, network analysis,
troubleshooting
