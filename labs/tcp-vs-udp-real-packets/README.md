# Lab: TCP vs UDP in real packets

Companion lab for the Cyber Mind Space article "TCP vs UDP: We Sent One Message Both Ways and Counted the Packets".

Everything runs on 127.0.0.1, your own computer. No admin rights are needed for the script, nothing leaves your machine, and no other system is contacted.

## Files
- `talk.py`: sends a 14-byte message over UDP and over TCP, then tries a closed UDP port and a closed TCP port. Prints what the program saw and saves `results.txt`.
- `linux-loopback.pcap`: our own capture of one run on Linux (Kali in WSL 2, Python 3.13.12, captured with tcpdump on 16 Dec 2026). 18 packets. Open it in Wireshark if you cannot capture yourself.

## Steps
1. Install Python 3.8 or later and [Wireshark](https://www.wireshark.org/download.html). On Windows, let the installer add Npcap, which provides loopback capture.
2. In Wireshark, start a capture on the loopback interface: "Adapter for loopback traffic capture" on Windows, `lo` on Linux, `lo0` on macOS.
3. Apply this display filter:
   `udp.port == 50516 || udp.port == 50518 || tcp.port == 50517 || tcp.port == 50519 || icmp`
4. Run `python talk.py` (or `python3 talk.py`) in a terminal.
5. Stop the capture and compare the packets with the five lines the script printed.

If any port from 50516 to 50519 is already in use on your machine, test 2 or 5 will say so. Change the four numbers at the top of the script and in the filter.

## What we saw

Linux run (packets from `linux-loopback.pcap`):

| Test | Program result | Packets |
|---|---|---|
| 1 UDP, open port | reply after 0 ms | 1-2: message, reply |
| 2 TCP, open port | reply after 3 ms | 3-12: handshake (3), message, ACK, reply, ACK, close (3) |
| 3 UDP, closed port, connected socket | ConnectionRefusedError after 0 ms | 13-14: message, ICMP port unreachable |
| 4 UDP, closed port, unconnected socket | TimeoutError after 2002 ms | 15-16: message, ICMP port unreachable |
| 5 TCP, closed port | ConnectionRefusedError after 0 ms | 17-18: SYN, RST |

Windows 11 run, Python 3.15.0 (program output only; we did not capture these packets):

| Test | Program result |
|---|---|
| 1 | reply after 0 ms |
| 2 | reply after 59 ms |
| 3 | ConnectionResetError (errno 10054) after 22 ms |
| 4 | ConnectionResetError (errno 10054) after 0 ms |
| 5 | ConnectionRefusedError (errno 10061) after 2025 ms |

Your timings will differ. The packet counts for tests 1, 2, 3 and 4 should match on any system. On some systems tcpdump labels loopback checksums "incorrect": the kernel skips filling them in for traffic that never leaves the machine, so this is expected here.

## Challenge answers
1. **How many of TCP's 10 packets carried your data?** Two: packet 6 (14 bytes) and packet 8 (6 bytes). The other eight set up, acknowledged and closed the connection.
2. **In test 4 the ICMP "port unreachable" packet arrived. Why did the Linux program still wait two seconds?** The socket was never connected, so Linux did not pass the ICMP error to it. The program waited until its own timeout. Windows reported the error to both kinds of socket in our run.
3. **A UDP scan gets no reply from a port. What can you conclude?** Very little. The port may be open and silent, or a firewall may have dropped the message or the ICMP reply. This is why tools such as Nmap report "open|filtered" for UDP.

Only test systems you own or are authorised to test.

From [Cyber Mind Space](https://cybermindspace.com/). Follow us on [Medium](https://medium.com/@cybermindspace).
