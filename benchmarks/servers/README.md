# Comparing MCP servers for packet captures

PcapIQ 0.3.0 and 17 other public servers, run on the same captures on 2027-01-01.
We wrote PcapIQ, so check our work: everything here can be repeated, and
corrections are welcome as issues.

![Problems each server named](../results/servers/diagnosed.png)

**In short**

- PcapIQ was the only server that explained Wi-Fi faults: 30 of 30 in captures
  made for it, and 10 of 12 facts in Wireshark's own Wi-Fi captures.
- It explained none of 27 DNS, TCP, TLS, HTTP, and DHCP faults, and none of three
  faults on a real home network. pcapwhy explained all 30 of those.
- On Wi-Fi, PcapIQ's first answer was the slowest of the 16 that finished: 5.5 s
  for 75,296 packets. Asked again, it took 0.06 s.
- The comparison found a bug in PcapIQ 0.3.0. With TShark 4.4 it reports networks
  that use the original WPA as WEP. That is one of the two Wi-Fi facts it missed. Fixed in 0.3.1.

## What was tested

| Group | Captures | Checks | Who it favors |
|---|---|---|---|
| Wi-Fi faults | 5 synthetic | 30 | PcapIQ, which they were made for |
| DNS, TCP, TLS, HTTP, DHCP faults | 13 synthetic, from [pcapwhy](https://github.com/mikamika06/pcapwhy) | 27 | pcapwhy, which they were made for |
| Wireshark's own Wi-Fi captures | 10 | 12 | Nobody |
| A home network | 30 s of one laptop's traffic | 3 faults caused on purpose | Nobody |

Every server got the same treatment:

- **No hints.** We called each tool that needs only the capture, with its default
  settings. Tools that need a filter, an address, or a stream number were left
  out, because choosing one already takes an idea of the problem.
- **Neutral names.** Servers saw `case01.pcap`, not `tcp_zero_window.pcap`. Network
  names that give the answer away were blanked before scoring.
- **One rule for a point.** An analysis tool must name the cause close to the
  affected device or name. Both being visible in a list of packets is counted
  separately, as `listed`. The patterns are in [problems.py](problems.py).
- **Isolation.** Each server ran in its own container with TShark 4.4.19, 3
  processors, 2 GB of memory, no network, and read-only captures.

## Results

Problems named by a server's own analysis. Tool descriptions are what an
assistant loads before the first question.

| Server | Wi-Fi, of 30 | DNS to DHCP, of 27 | Wireshark's Wi-Fi, of 12 | Home, of 3 | Tools | Descriptions | Live capture |
|---|---|---|---|---|---|---|---|
| [PcapIQ 0.3.0](https://github.com/Mohamedaslam227/PCAP-MCP-Server) | **30** | 0 | **10** | 0 | 17 | 21.0 kB | No |
| [pcapwhy 0.1.1](https://github.com/mikamika06/pcapwhy) | 0 | **27** | 0 | **3** | 8 | 8.4 kB | No |
| [tshark-mcp 0.4.0](https://github.com/Kx96xx/tshark-mcp) | 0 | **20** | 0 | **3** | 34 | 114.6 kB | No |
| [wireshark-mcp (magbum)](https://github.com/magbum/wireshark-mcp) | 0 | **15** | 0 | **3** | 48 | 56.7 kB | Yes |
| [pcap-analyzer 1.0.2 (AWS samples)](https://github.com/aws-samples/sample-pcap-analyzer-mcp) | 0 | **10** | 0 | **1** | 46 | 14.6 kB | Yes |
| [mcpcap 0.10.0](https://github.com/mcpcap/mcpcap) | 0 | **9** | 0 | **1** | 9 | 7.7 kB | No |
| [pcapport 0.1.0](https://github.com/CloudCorpRecords/pcapport) | 0 | **9** | 0 | **1** | 9 | 3.7 kB | No |
| [Wireshark-MCP 4.1.0](https://github.com/bx33661/Wireshark-MCP) | 0 | **8** | 0 | 0 | 54 | 23.4 kB | Yes |
| [wireshark-mcp (A-G-U-P-T-A)](https://github.com/A-G-U-P-T-A/wireshark-mcp) | 0 | **6** | 0 | 0 | 23 | 15.0 kB | Yes |
| [pcap-mcp (jiadewoer)](https://github.com/jiadewoer/pcap-mcp) | 0 | **5** | 0 | **1** | 12 | 6.0 kB | No |
| [SharkMCP (Python)](https://github.com/weirdmachine64/SharkMCP) | 0 | **5** | 0 | 0 | 30 | 22.0 kB | No |
| [WiresharkMCP (JoasASantos)](https://github.com/JoasASantos/WiresharkMCP) | 0 | **5** | 0 | 0 | 11 | 5.6 kB | Yes |
| [mcp-wireshark 0.5.1](https://github.com/khuynh22/mcp-wireshark) | 0 | **4** | 0 | 0 | 14 | 9.7 kB | Yes |
| [Wireshark_mcp (jayimu)](https://github.com/jayimu/Wireshark_mcp) | 0 | **3** | 0 | 0 | 10 | 5.9 kB | Yes |
| [WireMCP](https://github.com/0xKoda/WireMCP) | 0 | 0 | 0 | 0 | 7 | 3.4 kB | Yes |
| [SharkMCP (TypeScript)](https://github.com/tuliperis/SharkMCP) | 0 | 0 | 0 | 0 | 4 | 5.0 kB | Yes |
| [Wireshark-MCP (mixelpixx)](https://github.com/mixelpixx/Wireshark-MCP) | 0 | 0 | 0 | 0 | 13 | 8.4 kB | Yes |
| [sharkpipe 0.6.1](https://github.com/therain2020/sharkpipe) | 0 | 0 | 0 | 0 | 4 | 2.5 kB | No |

Counts of what was only `listed` or `mentioned` are in
[scores.json](../results/servers/scores.json).

### Speed

![Seconds to the first answer](../results/servers/first_answer.png)

Seconds to the first answer on three captures: 75,296 synthetic Wi-Fi packets, 75,075
synthetic IP packets, and a private recording of 52,000 real Wi-Fi frames. We
gave up after 60 s, or 45 s for the real one.

| Server | Wi-Fi: overview | asked again | Wi-Fi: problem check | IP: overview | IP: problem check | Real Wi-Fi: overview |
|---|---|---|---|---|---|---|
| pcapwhy 0.1.1 | 0.02 s | < 0.01 s | 0.01 s | 0.16 s | 0.12 s | 0.04 s |
| pcapport 0.1.0 | 0.11 s | 0.08 s | 0.09 s | 0.37 s | 0.43 s | can't read pcapng |
| pcap-analyzer 1.0.2 (AWS samples) | 0.72 s | 0.71 s | 0.75 s | 0.80 s | 0.74 s | 1.01 s |
| Wireshark-MCP 4.1.0 | 0.91 s | < 0.01 s | 4.78 s | 0.72 s | 3.76 s | 1.00 s |
| pcap-mcp (jiadewoer) | 0.92 s | 0.92 s | 1.07 s | 0.93 s | 1.28 s | 0.97 s |
| WiresharkMCP (JoasASantos) | 0.93 s | 0.92 s | 0.71 s | 0.93 s | 0.79 s | 1.28 s |
| wireshark-mcp (magbum) | 0.98 s | < 0.01 s | 1.01 s | 1.16 s | 1.21 s | 0.88 s |
| mcp-wireshark 0.5.1 | 1.00 s | 1.00 s | 0.90 s | 0.89 s | 0.74 s | 1.58 s |
| wireshark-mcp (A-G-U-P-T-A) | 1.01 s | 1.09 s | 0.77 s | 0.75 s | 0.85 s | 0.98 s |
| Wireshark_mcp (jayimu) | 1.03 s | 1.29 s | 0.37 s | 1.14 s | 0.95 s | 6.27 s |
| tshark-mcp 0.4.0 | 1.12 s | < 0.01 s | 7.80 s | 0.87 s | 34.33 s | 1.23 s |
| sharkpipe 0.6.1 | 1.13 s | 6.21 s | 1.63 s | not measured | not measured | 3.93 s |
| SharkMCP (Python) | 1.70 s | 0.88 s | 1.72 s | 1.22 s | 1.26 s | 1.65 s |
| Wireshark-MCP (mixelpixx) | 2.12 s | 1.70 s | – | 2.72 s | – | 1.69 s |
| SharkMCP (TypeScript) | 2.67 s | 1.48 s | – | 1.49 s | – | 3.51 s |
| PcapIQ 0.3.0 | 5.54 s | 0.06 s | 5.31 s | 3.49 s | 3.05 s | 7.87 s |
| WireMCP | too much output | – | – | too much output | – | too much output |
| mcpcap 0.10.0 | no answer | – | 36.39 s | 10.27 s | 14.82 s | no answer |

A dash means that the server has no such tool, or gave no first answer to repeat.

- PcapIQ's overview was the slowest of those that finished on both Wi-Fi captures.
  On the IP capture only mcpcap was slower.
- Its problem check was not the slowest: tshark-mcp and mcpcap took longer on both
  synthetic captures. A problem check is not the same work everywhere. pcapwhy
  answers in 0.01 s on Wi-Fi because it does not look inside the frames.
- sharkpipe stopped when our script opened the large IP capture several times in one
  run. That says more about the script than about sharkpipe, so it has no times there.

"First" includes opening the capture and building an index. A fresh server was
started for each question.

### Live capture

Ten of the servers offer live capture, and all ten worked on a private test
network. PcapIQ cannot capture.

## Worth knowing before you choose

- **A clean report may mean "not checked".** On a Wi-Fi capture full of faults,
  pcapwhy answered "no problems found". tshark-mcp said that it has no checks for
  Wi-Fi.
- **A packet limit can hide matches.** In four servers (WiresharkMCP by JoasASantos,
  AWS pcap-analyzer, and the ones by mixelpixx and jayimu) the limit counts packets
  read, not packets matched. Asked for 20 deauthentication frames, they returned
  none, although the capture has them from packet 353 on.
- **Two servers did not start from a fresh install.** AWS pcap-analyzer 1.0.2 and
  SharkMCP (Python) accept any newer MCP library but fail with version 2. We gave
  them version 1.

## Not included

- `sarthaksiddha/Wireshark-mcp` did not start. It imports names that FastMCP 4.2
  does not have.
- `shubham-s-pandey/WiresharkMCP` needs the Wireshark window, and `wlanpi-mcp` needs a
  WLAN Pi.
- GitHub has more than 50 such projects. We took the most starred, the published
  ones, and a few with unusual designs.

## What this does not show

- **No AI model was involved.** A server that returns packets, or that has its own
  query language (sharkpipe), can do much better with a good model in front.
- The scoring looks for words. We read the deciding text for the neutral captures
  and corrected rules that were unfair to others, but some verdicts may be wrong.
- Three faults on one home network are a small sample. pcapport cannot read pcapng, so
  it got that recording converted to the older pcap format.
- Times come from one laptop and one run with few repeats.

## Repeat it

Needs Docker, TShark, and Python 3.11 or newer, on Linux or WSL.

```shell
docker build --target pcapiq -t pcap-bench/pcapiq benchmarks/servers   # one per server
python benchmarks/servers/sweep.py WORK       # ask every server everything
python benchmarks/servers/score.py WORK       # score the saved answers
python benchmarks/servers/speed.py WORK 'large_ip.pcap=tcp.flags.reset == 1'
python benchmarks/servers/live.py WORK
```

`WORK/captures` holds the captures and `WORK/cases.json` says which is which. The home
recording is private. [record_live.py](record_live.py) makes one like it from your
own network.
