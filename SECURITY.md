# Security policy

## Supported versions

Security fixes are made in the latest release. Please update before reporting:
`uvx pcapiq@latest --version` shows the newest version.

## Report a vulnerability

Please report privately, not in a public issue: open the repository's
[Security tab](https://github.com/Mohamedaslam227/PCAP-MCP-Server/security) and
choose **Report a vulnerability**.

Describe what an attacker can do, how to reproduce it, and the output of
`uvx pcapiq doctor`. Do not send captures from networks you do not own. This is a
volunteer project, so there is no guaranteed response time, and no bounty.

## What counts

PcapIQ runs on your machine with your permissions, reads capture files that may
come from strangers, and passes results to an AI assistant. Reports about these
are especially useful:

- running commands or reading and writing files outside what a tool is meant to do
- decryption keys appearing in logs, command lines, results, or leftover files
- a capture that makes PcapIQ hang, crash, or fill the disk despite its limits

Text inside a capture, such as a network name, is written by whoever sent it and
reaches the assistant as part of a result. Treat it as untrusted data. A case
where PcapIQ presents such text as its own conclusion is worth reporting.

Problems in Wireshark's own packet decoding belong to
[Wireshark](https://www.wireshark.org/security/). Keep Wireshark up to date: it
parses the capture.
