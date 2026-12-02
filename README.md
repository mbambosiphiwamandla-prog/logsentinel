# LogSentinel

A small log-based threat detector in Python. It reads a Linux `auth.log` and a web server access log, finds attack patterns, and maps each finding to a [MITRE ATT&CK](https://attack.mitre.org/) technique in a Markdown and JSON report.

I built this as a learning project while starting my cybersecurity career (ISC2 Certified in Cybersecurity). It is tested on synthetic data only. It is not a replacement for a real SIEM or tools like fail2ban.

## What it detects

| Rule | What it looks for | MITRE ATT&CK |
|---|---|---|
| SSH_BRUTE_FORCE | 5+ failed SSH logins from one IP within 5 minutes | T1110.001 |
| PASSWORD_SPRAY | One IP trying 4+ different usernames | T1110.003 |
| LOGIN_AFTER_FAILURES | A successful login after a brute-force burst (Critical) | T1078 |
| WEB_SCANNING | 15+ requests from one IP returning 404 | T1595.002 |
| WEB_ATTACK_PATTERN | SQL injection, path traversal, command injection in URLs | T1190 |

## Run it

No dependencies, Python 3.8+.

```
python logsentinel.py --demo
python logsentinel.py --auth /var/log/auth.log --web access.log --out report
python -m unittest discover -s tests -v
```

Output: `report.md` and `report.json`.

## Example output

```
| Severity | Rule | MITRE ATT&CK | Source IP | Detail |
| Critical | LOGIN_AFTER_FAILURES | T1078 Valid Accounts | 203.0.113.45 | Successful login as 'admin' after a brute-force burst |
| High | SSH_BRUTE_FORCE | T1110.001 Brute Force: Password Guessing | 198.51.100.23 | 8 failed logins within 5 min |
```

## Limits

- Regex-based rules, so obfuscated attacks can slip past.
- Fixed thresholds. Real traffic needs tuning.
- Auth log timestamps have no year, so the year is assumed to be 2026.

## Ideas for next steps

- Add GeoIP lookup for source IPs
- Add Windows event log support
- Export alerts to Slack or email
