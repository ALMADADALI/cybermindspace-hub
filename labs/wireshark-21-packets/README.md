# 21-Packet Wireshark Lab

A small, safe capture file for learning five Wireshark filters. By [Cyber Mind Space](https://cybermindspace.com/).

Everything here is synthetic. The addresses are reserved for documentation and the login details are made up.

## Start
1. Install [Wireshark](https://www.wireshark.org/download.html).
2. Download `cms-practice-capture.pcap` and open it. You should see 21 packets.
3. Try each filter below and compare your result.

| Question | Filter | You should see |
|---|---|---|
| Did the name resolve? | `dns.flags.rcode == 3` | Packet 4 |
| Was it refused? | `tcp.flags.reset == 1` | Packet 14 |
| Did anyone answer? | `tcp.analysis.retransmission` | Packets 16 and 17 |
| Was a form sent in plain text? | `http.request.method == "POST"` | Packet 8 |
| Which site was requested? | `tls.handshake.extensions_server_name` | Packet 21 |

Tested with TShark 4.6.10.

## Challenge
1. How many seconds pass between the first and last attempt to reach `203.0.113.40`?
2. Which client port sent the login form?
3. Which packet completes the greeting with the HTTPS server?

<details>
<summary>Show answers</summary>

1. Three seconds. Packet 15 is at 1.8 s and packet 17 is at 4.8 s.
2. Port 51000, in packet 8.
3. Packet 20, the final ACK after packets 18 and 19.
</details>

## Build your own
Run `python build_capture.py` to recreate the file. It needs only Python 3, with no extra packages, network access or admin rights. Edit the script to create new puzzles.

Only capture traffic on networks you own or have permission to monitor.

Follow [Cyber Mind Space on Medium](https://medium.com/@cybermindspace) for the full walkthrough and more labs.
