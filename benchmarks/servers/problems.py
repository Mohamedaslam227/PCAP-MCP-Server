"""The problems in each capture, and how to tell that an answer names them.

Each problem has two patterns: what it is about (an address or a name) and its
cause. An answer "explains" a problem when both stand close together, and only
"mentions" it when the cause appears without saying who is affected. The
patterns accept many wordings, because every server words things differently.

``wifi`` captures were made for PcapIQ and ``ip`` captures for pcapwhy, so each of
those two servers plays at home in one group. ``public`` and ``live`` are neutral.
"""

from __future__ import annotations

from typing import NamedTuple


class Problem(NamedTuple):
    name: str
    about: str  # empty when the whole capture is about one thing
    cause: str
    alone: str = "(?!)"  # enough without naming anyone: the capture has only one connection


NO_ANSWER = (
    r"no[ _-]?(answer|reply|response|offer|ack)|unanswered|never[ _](answer|repl|respon|got|receiv)"
    r"|(not|n't)[ _](answer|repl|respon|receiv)|without (a |an )?(answer|reply|response)|timed?[ _-]?out"
    r"|missing[ _]response|silent|unreachable"
)
DISCONNECT = r"deauth|disassoc|disconnect"
OPEN = r"\bopen\b|unencrypted|no (encryption|security)|not encrypted"
RETRIES = r"retr(y|ies|ied|ansmi)"
HTTP_500 = r"\b500\b"

WIFI: dict[str, list[Problem]] = {
    "wifi_connections.pcap": [
        Problem(
            "slow to join", "ba:ba:ba:00:00:01", r"slow|took (too )?long|seconds? to (join|connect)"
        ),
        Problem(
            "802.1X login rejected",
            "ba:ba:ba:00:00:02",
            r"(eap|802\.1x|radius|login).{0,80}(fail|reject)|(fail|reject).{0,80}(eap|802\.1x|radius|login)",
        ),
        Problem("disconnected after the failed login", "ba:ba:ba:00:00:02", DISCONNECT),
        Problem(
            "access point full",
            "ba:ba:ba:00:00:03",
            r"status.{0,16}\b(17|0x0*11)\b|too many|(ap|access point).{0,24}(full|capacity)|unable to handle|associat.{0,50}(refus|reject|denied|fail)|(refus|reject|denied|fail).{0,50}associat",
        ),
        Problem(
            "WPA3 password exchange never accepted",
            "ba:ba:ba:00:00:04",
            r"(sae|wpa3|authenticat).{0,90}(fail|no answer|never|wrong|reject|incomplete)|(fail|wrong|reject).{0,90}(sae|wpa3|authenticat|password)",
        ),
        Problem(
            "no DHCP answer",
            "ba:ba:ba:00:00:05",
            rf"dhcp.{{0,120}}({NO_ANSWER}|fail)|({NO_ANSWER}|fail).{{0,120}}dhcp",
        ),
        Problem(
            "authentication never answered",
            "ba:ba:ba:00:00:07",
            rf"authenticat.{{0,120}}({NO_ANSWER}|fail)|({NO_ANSWER}|fail).{{0,120}}authenticat",
        ),
        Problem(
            "key handshake failed",
            "ba:ba:ba:00:00:08",
            r"handshake.{0,90}(fail|time|incomplete|never|not complete)|(fail|incomplete).{0,90}handshake|wrong pass|reason.{0,16}\b15\b",
        ),
        Problem("disconnected after the failed handshake", "ba:ba:ba:00:00:08", DISCONNECT),
        Problem("network without encryption", r"00:11:22:33:55:02|\bGuest\b", OPEN),
    ],
    "wifi_airtime.pcap": [
        Problem(
            "channel too busy",
            r"channel\W{0,6}6\b",
            r"utili[sz]|busy|congest|airtime.{0,40}\d+ ?%|(high|heavy).{0,20}load",
        ),
        Problem(
            "too many beacons",
            r"channel\W{0,6}6\b",
            r"beacon.{0,80}(overhead|airtime|%|share)|(overhead|airtime).{0,80}beacon",
        ),
        Problem(
            "airtime lost to retries",
            r"channel\W{0,6}6\b|ca:ca:ca:00:00:02",
            r"retr(y|ies|ansmi).{0,80}(airtime|overhead|time)|(airtime|overhead).{0,80}retr(y|ies|ansmi)",
        ),
        Problem(
            "one slow client takes the airtime",
            "ca:ca:ca:00:00:02",
            r"slow|low(est)? (data )?rate|1(\.0)? ?mb|airtime",
        ),
        Problem("client with many retries", "ca:ca:ca:00:00:02", RETRIES),
        Problem(
            "client with a weak signal",
            "ca:ca:ca:00:00:02",
            r"(weak|low|poor).{0,24}signal|signal.{0,24}(weak|low|poor)",
        ),
    ],
    "wifi_roaming.pcap": [
        Problem(
            "slow roam",
            "da:da:da:00:00:02",
            r"(slow|took|long).{0,80}(roam|handover)|(roam|handover).{0,80}(slow|took|long|6\d\d ?ms)",
        ),
        Problem(
            "roam refused by a full access point",
            "da:da:da:00:00:03",
            r"status.{0,16}\b(17|0x0*11)\b|too many|unable to handle|(roam|associat).{0,80}(refus|reject|denied|fail)|(refus|reject|denied|fail).{0,80}(roam|associat)",
        ),
        Problem(
            "roaming back and forth",
            "da:da:da:00:00:04",
            r"ping.?pong|back and forth|bounc|flapp|return",
        ),
    ],
    "wifi_security.pcap": [
        Problem(
            "forged disconnect flood",
            "00:11:22:33:88:01",
            r"(deauth|disassoc|disconnect).{0,90}(flood|attack|forged|spoof|burst|storm)|(flood|attack|forged|spoof|burst|storm).{0,90}(deauth|disassoc|disconnect)",
        ),
        Problem(
            "disconnect burst",
            "00:11:22:33:88:06",
            r"(deauth|disassoc|disconnect).{0,90}(flood|attack|forged|spoof|burst|storm)|(flood|attack|forged|spoof|burst|storm).{0,90}(deauth|disassoc|disconnect)",
        ),
        Problem(
            "same name with different security",
            r"\bOffice\b",
            r"mixed|different security|inconsistent|rogue|evil.?twin|impersonat",
        ),
        Problem("network without encryption", r"00:11:22:33:88:03", OPEN),
    ],
    "wifi_office.pcap": [
        Problem("WEP network", r"00:11:22:33:44:04|LegacyWEP", r"\bwep\b"),
        Problem("network without encryption", r"00:11:22:33:44:02|GuestOpen", OPEN),
        Problem(
            "key handshake failed",
            "aa:aa:aa:00:00:03",
            r"handshake.{0,90}(fail|time|incomplete|never|not complete)|(fail|incomplete).{0,90}handshake|wrong pass|reason.{0,16}\b15\b",
        ),
        Problem("disconnected after the failed handshake", "aa:aa:aa:00:00:03", DISCONNECT),
        Problem("disconnected for inactivity", "aa:aa:aa:00:00:02", DISCONNECT),
        Problem("client with many retries", "aa:aa:aa:00:00:02", RETRIES),
        Problem(
            "client with a weak signal",
            "aa:aa:aa:00:00:02",
            r"(weak|low|poor).{0,24}signal|signal.{0,24}(weak|low|poor)",
        ),
    ],
}

# A counter above zero, or Wireshark's own message, in a capture with one connection.
RESENT_COUNT = r"\(suspected\) (fast )?retransmission|retrans\w*+\W{1,5}[1-9]"
ZERO_COUNT = r"zero window segment|zero.?window\w*+\W{1,5}[1-9]"
ZERO = r"zero.?window|window.{0,12}\b0\b|win=0\b|window.{0,12}(full|closed)|stopped reading"
RETRANSMIT = r"retrans|resent|sent again"
IP: dict[str, list[Problem]] = {
    "dns_nxdomain.pcap": [
        Problem(
            "misspelled name does not exist",
            r"exmaple\.com",
            r"nxdomain(?!\w*\W{0,5}0\b)|no such name|does not exist|name error|rcode\W{0,8}3\b",
        ),
        Problem("DNS server failure", r"dnssec-failed", r"servfail|server failure|rcode\W{0,8}2\b"),
        Problem("DNS query never answered", r"metrics\.lan", NO_ANSWER),
        Problem(
            "slow DNS answer",
            r"cdn\.example\.org",
            r"slow|1\.2\d* ?s|12\d\d(\.\d+)? ?ms|\b1\.2\d{2,}",
        ),
    ],
    "tcp_retrans_rto.pcap": [
        Problem(
            "requests lost and sent again",
            r"10\.0\.0\.5|93\.184\.216\.34",
            RETRANSMIT,
            RESENT_COUNT,
        ),
    ],
    "tcp_rst_zero_bytes.pcap": [
        Problem(
            "server resets after the TLS hello", r"49812|blocked\.example\.net", r"\brst\b|reset"
        ),
        Problem("connection refused", r"8443", r"refused|\brst\b|reset"),
    ],
    "tcp_syn_timeout.pcap": [
        Problem(
            "server never answers",
            r"192\.0\.2\.80|legacy-api",
            rf"(syn|connect|handshake).{{0,120}}({NO_ANSWER}|retrans|fail|incomplete)|({NO_ANSWER}|retrans|fail|incomplete).{{0,120}}(syn|connect|handshake)",
        ),
    ],
    "tcp_zero_window.pcap": [
        Problem("receiver stops reading", r"10\.0\.0\.5|203\.0\.113\.50", ZERO, ZERO_COUNT),
    ],
    "tcp_fast_retrans.pcap": [
        Problem(
            "one segment lost and sent again",
            r"10\.0\.0\.5|198\.51\.100\.30",
            RETRANSMIT,
            RESENT_COUNT,
        ),
    ],
    "tcp_delayed_ack.pcap": [
        Problem(
            "40 ms delayed acknowledgements",
            r"10\.0\.0\.5|192\.0\.2\.40",
            r"delayed.?ack|nagle|(stall|gap|delay).{0,60}\b(3[89]|4[0-3])(\.\d+)? ?ms",
        ),
    ],
    "tls_alert.pcap": [
        Problem(
            "TLS handshake refused",
            r"104\.244\.42\.1|\bx\.com",
            r"handshake.?failure|\balert\W{0,12}40\b|description\W{0,8}40\b",
        ),
        Problem(
            "certificate not trusted",
            r"10\.20\.30\.40|intranet\.example\.org",
            r"unknown.?ca|\balert\W{0,12}48\b|description\W{0,8}48\b|self.?signed",
        ),
    ],
    "http_errors.pcap": [
        Problem("page not found", r"/missing", r"\b404\b"),
        Problem("server error", r"/api/orders", HTTP_500),
        Problem("request never answered", r"/api/report", NO_ANSWER),
    ],
    "icmp_arp.pcap": [
        Problem("DNS port closed", r"10\.0\.0\.20", r"port.?unreachable"),
        Problem("address nobody answers for", r"10\.0\.0\.99", NO_ANSWER),
        Problem(
            "two devices claim one address",
            r"10\.0\.0\.1\b",
            r"duplicate|conflict|spoof|(two|2|multiple) (different )?(macs|mac addresses|devices)",
        ),
    ],
    "dhcp_ntp.pcap": [
        Problem("no DHCP offer", r"3c:22:fb:5a:10:77", NO_ANSWER),
        Problem(
            "DHCP request refused",
            r"3c:22:fb:5a:10:88|192\.168\.1\.50",
            r"\bnak\b|dhcpnak|refused|rejected",
        ),
        Problem("time server refuses", r"198\.51\.100\.123", r"kiss|\brate\b|stratum\W{0,8}0\b"),
    ],
    "home_dns_outage.pcap": [
        Problem(
            "router stops answering DNS",
            r"192\.168\.1\.1\b",
            r"host.?unreachable|(dns|resolver).{0,80}(fail|stopp|unanswered|unreachable|no answer)",
        ),
        Problem(
            "camera clock 415 days behind",
            r"192\.168\.1\.50|clock|ntp",
            r"415|35.?850.?45\d|(clock|time).{0,40}(behind|wrong|off by|offset)",
        ),
    ],
    "office_noise_web.pcap": [
        Problem("server error among noise", r"/api/orders", HTTP_500),
        Problem("request never answered, among noise", r"/api/report", NO_ANSWER),
        Problem("packet loss on one connection, among noise", r"93\.184\.216\.34", RETRANSMIT),
    ],
}

# Network names that give the answer away. score.py blanks them out.
TELLING_NAMES = r"wireshark-[\w-]+|test-[\w-]+|suite b 192-bit root ca"

# Facts about Wireshark's own Wi-Fi test captures, which were made for neither server.
PSK = r"\bpsk\b|wpa2?.{0,12}personal"
PUBLIC: dict[str, list[Problem]] = {
    "owe.pcapng": [Problem("security is OWE", "", r"(?-i:\bOWE\b)|enhanced open|opportunistic")],
    "wpa-Induction.pcap": [Problem("security is WPA2 with a password", "", PSK)],
    "wpa-eap-tls.pcap": [Problem("login uses EAP-TLS", "", r"eap.?tls|tls eap")],
    "wpa1-gtk-rekey.pcapng": [Problem("security is the old WPA", "", r"\bwpa1?\b(?![23 -]*[23])")],
    "wpa2-ft-eap.pcapng": [Problem("login uses 802.1X", "", r"802\.1x|enterprise")],
    "wpa2-ft-psk.pcapng": [
        Problem("security is WPA2 with a password", "", PSK),
        Problem(
            "the client roams",
            "",
            r"roam\w*\W{1,5}[1-9]|roamed|roams? from|fast (bss )?transition|reassociation re",
        ),
    ],
    "wpa2-psk-mfp.pcapng": [
        Problem("security is WPA2 with a password", "", PSK),
        Problem(
            "management frames must be protected",
            "",
            r"(802\.11w|pmf|mfp|management.frame.protection).{0,30}(required|true|yes)",
        ),
    ],
    "wpa3-sae.pcapng": [Problem("security is WPA3", "", r"\bsae\b|wpa3")],
    "wpa3-suiteb-192.pcapng": [Problem("security is 192-bit WPA3", "", r"suite.?b|192.?bit|cnsa")],
    "wpa_ptk_extended_key_id.pcap": [Problem("security is WPA2 with a password", "", PSK)],
}

# Recorded with record_live.py on a home network. The recording stays private.
LIVE: dict[str, list[Problem]] = {
    "home.pcapng": [
        Problem(
            "names that do not exist",
            r"pcap-bench-(one|two|three)",
            r"nxdomain(?!\w*\W{0,5}0\b)|no such name|does not exist|name error|rcode\W{0,8}3\b",
        ),
        Problem(
            "server never answers",
            r"192\.0\.2\.80",
            rf"(syn|connect|handshake).{{0,120}}({NO_ANSWER}|retrans|fail|incomplete)|({NO_ANSWER}|retrans|fail|incomplete).{{0,120}}(syn|connect|handshake)",
        ),
        Problem("page not found", r"pcap-bench-missing", r"\b404\b"),
    ],
}

GROUPS = {"wifi": WIFI, "ip": IP, "public": PUBLIC, "live": LIVE}
