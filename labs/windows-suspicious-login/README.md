# Lab: investigate a suspicious Windows login

Companion to the Cyber Mind Space Medium article "Investigate a Suspicious Windows Login With Event IDs 4625 and 4624".

**Status:** the scripts were written on 18 Dec 2026 and have not been run yet. Real output will be added as `results.txt` before this folder is published.

## What is here
- `security-events.csv`: 20 synthetic Windows Security log events that we wrote by hand. There is no real person, company or machine behind them. `203.0.113.45` is from a block reserved for documentation (RFC 5737). Addresses starting with `10.` are private.
- `investigate.ps1`: five investigation steps in PowerShell. It reads only the CSV, so no admin rights are needed.
- `investigate.py`: the same steps in Python 3, standard library only.

Columns: `TimeCreatedUtc` (UTC), `EventId`, `Account`, `LogonType`, `SourceIp`, `Status`, `SubStatus`. Row numbers in the article count data rows, starting at 1 under the header.

## Steps
1. Download this folder.
2. Windows: `powershell -ExecutionPolicy Bypass -File .\investigate.ps1`
3. Linux or Mac: `python3 investigate.py`
4. Open `security-events.csv` in a spreadsheet and match each step to the rows.

## The codes used
- 4625: an account failed to log on. 4624: an account logged on. 4672: special privileges assigned to new logon. 4740: a user account was locked out.
- Logon type 2: interactive (keyboard). 3: network. 7: unlock. 10: RemoteInteractive (Remote Desktop).
- Status `0xC000006D`: logon failed (general). Sub Status `0xC0000064`: user name does not exist. `0xC000006A`: user name exists, wrong password.
Source: Microsoft's pages for events 4625, 4624, 4672 and 4740.

## Challenge answers
1. **Eight** names: administrator, admin, test, backup, scanner, user, rahul.k, priya.admin.
2. **Row 17.** It is `rahul.k` at the keyboard (logon type 2, no network address), during office hours, and row 18 is a success 11 seconds later. That is a typo.
3. With a limit of 3 wrong passwords, you would expect a **4740 lockout for priya.admin after row 12**, the third wrong password for that account. The success in row 14 should then not happen while the account stays locked. (Lockout behaviour depends on the policy settings; this is the expected result under a simple 3-attempt policy.)

Defensive, authorised practice only. Look only at computers you own or have written permission to check.
