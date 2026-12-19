"""Cyber Mind Space lab: investigate a suspicious Windows login (Python version).

Reads the synthetic security-events.csv in this folder. Standard library only.
Run:  python3 investigate.py
"""
import csv
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

SUSPECT = "203.0.113.45"
rows = list(csv.DictReader(open(Path(__file__).with_name("security-events.csv"), newline="")))

print("== Step 1: failed logons (4625) per source address")
for ip, n in Counter(r["SourceIp"] for r in rows if r["EventId"] == "4625").most_common():
    print(f"{n:>3}  {ip}")

print(f"\n== Step 2: names tried from {SUSPECT}, and why each failed")
tried = Counter((r["Account"], r["SubStatus"]) for r in rows
                if r["EventId"] == "4625" and r["SourceIp"] == SUSPECT)
for (account, sub), n in tried.most_common():
    print(f"{n:>3}  {account:<14} {sub}")

print(f"\n== Step 3: did {SUSPECT} ever log in successfully (4624)?")
hits = [r for r in rows if r["EventId"] == "4624" and r["SourceIp"] == SUSPECT]
for r in hits:
    print(r["TimeCreatedUtc"], r["Account"], "logon type", r["LogonType"])

if hits:
    print("\n== Step 4: everything that happened in that same second")
    for r in rows:
        if r["TimeCreatedUtc"] == hits[0]["TimeCreatedUtc"]:
            print(r["TimeCreatedUtc"], r["EventId"], r["Account"])

print("\n== Step 5: the same rows in India Standard Time (UTC+5:30)")
for r in rows:
    if r["SourceIp"] == SUSPECT:
        utc = datetime.strptime(r["TimeCreatedUtc"], "%Y-%m-%dT%H:%M:%SZ")
        print((utc + timedelta(hours=5, minutes=30)).strftime("%Y-%m-%d %H:%M:%S"), r["EventId"], r["Account"])
