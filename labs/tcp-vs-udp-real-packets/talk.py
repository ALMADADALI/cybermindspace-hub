"""TCP vs UDP on your own computer: send one short message both ways and watch.

Everything stays on 127.0.0.1, this computer. It needs no admin rights, no
internet access and nothing beyond Python 3.8 or later.

Before running, start a Wireshark capture on the loopback interface
("Adapter for loopback traffic capture" on Windows with Npcap, "lo" on Linux,
"lo0" on macOS) with this display filter:

    udp.port == 50516 || udp.port == 50518 || tcp.port == 50517 || tcp.port == 50519 || icmp

Usage: python talk.py
It prints what the program saw and writes the same lines to results.txt.
"""
import platform
import socket
import sys
import threading
import time

HOST = "127.0.0.1"
UDP_OPEN, TCP_OPEN, UDP_CLOSED, TCP_CLOSED = 50516, 50517, 50518, 50519
MESSAGE, REPLY = b"hello from cms", b"got it"
lines = []


def log(text):
    print(text)
    lines.append(text)


def udp_server(ready):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((HOST, UDP_OPEN))
        ready.set()
        s.settimeout(5)
        _, sender = s.recvfrom(1024)
        s.sendto(REPLY, sender)


def tcp_server(ready):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, TCP_OPEN))
        s.listen(1)
        ready.set()
        s.settimeout(5)
        conn, _ = s.accept()
        with conn:
            conn.recv(1024)
            conn.sendall(REPLY)


def run_server(target):
    ready = threading.Event()
    thread = threading.Thread(target=target, args=(ready,), daemon=True)
    thread.start()
    ready.wait(5)
    return thread


def udp_to_open_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(2)
        c.sendto(MESSAGE, (HOST, UDP_OPEN))
        return "reply " + repr(c.recvfrom(1024)[0])


def tcp_to_open_port():
    with socket.create_connection((HOST, TCP_OPEN), timeout=2) as c:
        c.sendall(MESSAGE)
        return "reply " + repr(c.recv(1024))


def udp_to_closed_port():
    # connect() on a UDP socket sends nothing. It only lets the operating
    # system pass an ICMP "port unreachable" back to this program.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(2)
        c.connect((HOST, UDP_CLOSED))
        c.send(MESSAGE)
        return "reply " + repr(c.recv(1024))


def udp_to_closed_port_unconnected():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(2)
        c.sendto(MESSAGE, (HOST, UDP_CLOSED))
        return "reply " + repr(c.recvfrom(1024)[0])


def tcp_to_closed_port():
    with socket.create_connection((HOST, TCP_CLOSED), timeout=5):
        return "connected: something IS listening on this port, so this test is not valid"


def timed(label, action):
    start = time.perf_counter()
    try:
        result = action()
    except OSError as err:  # includes timeouts and refused connections
        result = f"{type(err).__name__} (errno {err.errno})"
    log(f"{label}: {result} after {(time.perf_counter() - start) * 1000:.0f} ms")


log(f"Python {platform.python_version()} on {platform.system()} {platform.release()}")
log(f"Message: {MESSAGE!r} ({len(MESSAGE)} bytes). Reply: {REPLY!r} ({len(REPLY)} bytes)")
log(f"Started {time.strftime('%Y-%m-%d %H:%M:%S')}")

server = run_server(udp_server)
timed("1 UDP, port 50516 open  ", udp_to_open_port)
server.join(6)
time.sleep(1)

server = run_server(tcp_server)
timed("2 TCP, port 50517 open  ", tcp_to_open_port)
server.join(6)
time.sleep(1)

timed("3 UDP, port 50518 closed, connected socket  ", udp_to_closed_port)
time.sleep(1)
timed("4 UDP, port 50518 closed, unconnected socket", udp_to_closed_port_unconnected)
time.sleep(1)
timed("5 TCP, port 50519 closed", tcp_to_closed_port)

with open("results.txt", "w", encoding="utf-8") as out:
    out.write("\n".join(lines) + "\n")
print("Saved results.txt. Now count the packets in Wireshark for each test.",
      file=sys.stderr)
