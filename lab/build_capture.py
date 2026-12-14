"""Build cms-practice-capture.pcap: a small, fully synthetic capture for learning.

No network access or admin rights needed. Addresses come from ranges reserved
for documentation (RFC 5737) and names use example.com or .invalid.
Usage: python build_capture.py
"""
import socket
import struct

CLIENT, DNS, WEB, TLS, DOWN = (
    "192.0.2.10", "192.0.2.53", "198.51.100.20", "198.51.100.30", "203.0.113.40")
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
packets, clock = [], 1_797_200_000.0


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def send(src, dst, proto, segment, offset, gap):
    """Fill in checksums, wrap in IPv4 and Ethernet, and store the frame."""
    global clock
    clock += gap
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    pseudo = s + d + struct.pack("!BBH", 0, proto, len(segment))
    segment = (segment[:offset] + struct.pack("!H", checksum(pseudo + segment))
               + segment[offset + 2:])
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(segment),
                       len(packets) + 1, 0x4000, 64, proto, 0) + s + d
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    a, b = b"\x02\0\0\0\0\x01", b"\x02\0\0\0\0\x02"
    macs = b + a if src == CLIENT else a + b
    packets.append((clock, macs + b"\x08\0" + head + segment))


def tcp(src, sport, dst, dport, seq, ack, flags, data=b"", gap=0.02):
    send(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50,
                                  flags, 64240, 0, 0) + data, 16, gap)


def udp(src, sport, dst, dport, data, gap=0.02):
    send(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0)
         + data, 6, gap)


def lookup(txid, port, name, address):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    question = labels + b"\0" + struct.pack("!HH", 1, 1)
    udp(CLIENT, port, DNS, 53,
        struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + question, 0.5)
    if address:
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(address)
        udp(DNS, 53, CLIENT, port,
            struct.pack("!6H", txid, 0x8180, 1, 1, 0, 0) + question + answer)
    else:  # response code 3 = NXDOMAIN
        udp(DNS, 53, CLIENT, port,
            struct.pack("!6H", txid, 0x8183, 1, 0, 0, 0) + question)


def handshake(port, server, sport, c, s):
    tcp(CLIENT, port, server, sport, c, 0, SYN, gap=0.1)
    tcp(server, sport, CLIENT, port, s, c + 1, SYN | ACK)
    tcp(CLIENT, port, server, sport, c + 1, s + 1, ACK)


def client_hello(name):
    host = name.encode()
    sni = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    ext = struct.pack("!HH", 0, len(sni)) + sni
    body = (b"\x03\x03" + bytes(range(32)) + b"\0" + struct.pack("!HH", 2, 0xC02F)
            + b"\x01\0" + struct.pack("!H", len(ext)) + ext)
    hello = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello


# 1. One name that resolves, one that does not
lookup(0x1001, 50001, "shop.example.com", WEB)
lookup(0x1002, 50002, "updates.example.invalid", None)

# 2. A login form sent over plain HTTP (fictional credentials)
handshake(51000, WEB, 80, 1000, 9000)
form = b"user=student&password=training-only"
request = (b"POST /login HTTP/1.1\r\nHost: shop.example.com\r\n"
           b"Content-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: " + str(len(form)).encode() + b"\r\n\r\n" + form)
reply = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nWelcome"
c, s = 1001 + len(request), 9001 + len(reply)
tcp(CLIENT, 51000, WEB, 80, 1001, 9001, PSH | ACK, request)
tcp(WEB, 80, CLIENT, 51000, 9001, c, PSH | ACK, reply)
tcp(CLIENT, 51000, WEB, 80, c, s, FIN | ACK)
tcp(WEB, 80, CLIENT, 51000, s, c + 1, FIN | ACK)
tcp(CLIENT, 51000, WEB, 80, c + 1, s + 1, ACK)

# 3. A port that refuses the connection
tcp(CLIENT, 51001, WEB, 8080, 2000, 0, SYN, gap=0.5)
tcp(WEB, 8080, CLIENT, 51001, 0, 2001, RST | ACK)

# 4. A host that never answers: the same SYN is sent again after 1 s and 2 s
for gap in (0.5, 1.0, 2.0):
    tcp(CLIENT, 51002, DOWN, 443, 3000, 0, SYN, gap=gap)

# 5. The start of a TLS connection, with the server name readable
handshake(51003, TLS, 443, 4000, 7000)
tcp(CLIENT, 51003, TLS, 443, 4001, 7001, PSH | ACK, client_hello("portal.example.com"))

with open("cms-practice-capture.pcap", "wb") as out:
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for when, frame in packets:
        out.write(struct.pack("<IIII", int(when), round(when % 1 * 1e6) % 1_000_000,
                              len(frame), len(frame)) + frame)
print(f"Wrote {len(packets)} packets to cms-practice-capture.pcap")
