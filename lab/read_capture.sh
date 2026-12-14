#!/bin/bash
# Reads the practice capture with tcpdump. Reading a file needs no root access.
P=cms-practice-capture.pcap
tcpdump --version 2>&1 | head -2
r(){ echo; echo "\$ tcpdump $*"; tcpdump "$@" 2>/dev/null; }
echo "Packets with bad checksums: $(tcpdump -nn -vv -r $P 2>/dev/null | grep -ciE 'incorrect|bad .*cksum')"
r -nn -ttttt -r $P
r -nn -r $P 'udp port 53'
r -nn -A -r $P 'tcp port 80 and tcp[13] & 8 != 0'
r -nn -r $P 'tcp[13] & 4 != 0'
r -nn -ttttt -r $P 'host 203.0.113.40'
r -nn -A -r $P 'tcp port 443 and tcp[13] & 8 != 0'
