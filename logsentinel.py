#!/usr/bin/env python3
"""LogSentinel: a small log-based threat detector with MITRE ATT&CK mapping.

Reads a Linux auth.log and a web server access log (combined format), runs
detection rules, and writes a findings report in Markdown and JSON.
Standard library only. Use --demo to run on built-in synthetic data.
"""
import argparse
import json
import random
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

MITRE = {
    "SSH_BRUTE_FORCE": ("T1110.001", "Brute Force: Password Guessing", "High"),
    "PASSWORD_SPRAY": ("T1110.003", "Brute Force: Password Spraying", "High"),
    "LOGIN_AFTER_FAILURES": ("T1078", "Valid Accounts", "Critical"),
    "WEB_SCANNING": ("T1595.002", "Active Scanning: Vulnerability Scanning", "Medium"),
    "WEB_ATTACK_PATTERN": ("T1190", "Exploit Public-Facing Application", "High"),
}

AUTH_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+)"
)
WEB_RE = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+)[^"]*" '
    r"(?P<status>\d{3}) \S+"
)
ATTACK_PATTERNS = {
    "SQL injection": re.compile(r"(union(\+|%20| )select|' ?or ?'1'='1|sleep\(\d+\))", re.I),
    "Path traversal": re.compile(r"(\.\./|%2e%2e%2f)", re.I),
    "Command injection": re.compile(r"(;|%3b)(cat|ls|wget|curl|id)(\+|%20| )", re.I),
}


def parse_auth(lines, year=2026):
    events = []
    for line in lines:
        m = AUTH_RE.match(line)
        if not m:
            continue
        ts = datetime.strptime(
            f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S"
        )
        events.append({"ts": ts, "ip": m["ip"], "user": m["user"],
                       "ok": m["result"] == "Accepted"})
    return events


def parse_web(lines):
    events = []
    for line in lines:
        m = WEB_RE.match(line)
        if not m:
            continue
        ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
        events.append({"ts": ts, "ip": m["ip"], "path": m["path"],
                       "status": int(m["status"])})
    return events


def finding(rule, ip, detail, evidence):
    tid, tname, sev = MITRE[rule]
    return {"rule": rule, "severity": sev, "mitre_id": tid, "mitre_name": tname,
            "source_ip": ip, "detail": detail, "evidence": evidence}


def detect_ssh(events, threshold=5, window=timedelta(minutes=5), spray_users=4):
    findings = []
    by_ip = defaultdict(list)
    for e in sorted(events, key=lambda x: x["ts"]):
        by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if not e["ok"]]
        burst_end = None
        for i, f in enumerate(fails):
            inside = [x for x in fails[i:] if x["ts"] - f["ts"] <= window]
            if len(inside) >= threshold:
                burst_end = inside[-1]["ts"]
                users = sorted({x["user"] for x in inside})
                findings.append(finding(
                    "SSH_BRUTE_FORCE", ip,
                    f"{len(inside)} failed logins within {int(window.total_seconds()//60)} min",
                    {"first_seen": str(f["ts"]), "users_tried": users}))
                if len(users) >= spray_users:
                    findings.append(finding(
                        "PASSWORD_SPRAY", ip,
                        f"{len(users)} different usernames tried from one IP",
                        {"users_tried": users}))
                break
        if burst_end:
            wins = [e for e in evs if e["ok"] and e["ts"] >= burst_end]
            if wins:
                findings.append(finding(
                    "LOGIN_AFTER_FAILURES", ip,
                    f"Successful login as '{wins[0]['user']}' after a brute-force burst",
                    {"login_time": str(wins[0]["ts"]), "user": wins[0]["user"]}))
    return findings


def detect_web(events, scan_404=15):
    findings = []
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)
    for ip, evs in by_ip.items():
        n404 = [e for e in evs if e["status"] == 404]
        if len(n404) >= scan_404:
            findings.append(finding(
                "WEB_SCANNING", ip,
                f"{len(n404)} requests returned 404 (likely directory/vuln scan)",
                {"sample_paths": [e["path"] for e in n404[:5]]}))
        hits = defaultdict(list)
        for e in evs:
            for name, rx in ATTACK_PATTERNS.items():
                if rx.search(e["path"]):
                    hits[name].append(e["path"])
        for name, paths in hits.items():
            findings.append(finding(
                "WEB_ATTACK_PATTERN", ip,
                f"{name} pattern in {len(paths)} request(s)",
                {"sample_paths": paths[:3]}))
    return findings


def to_markdown(findings):
    order = {"Critical": 0, "High": 1, "Medium": 2}
    rows = sorted(findings, key=lambda f: (order[f["severity"]], f["source_ip"]))
    out = ["# LogSentinel report", "", f"Total findings: {len(rows)}", "",
           "| Severity | Rule | MITRE ATT&CK | Source IP | Detail |",
           "|---|---|---|---|---|"]
    for f in rows:
        out.append(f"| {f['severity']} | {f['rule']} | {f['mitre_id']} {f['mitre_name']} "
                   f"| {f['source_ip']} | {f['detail']} |")
    return "\n".join(out) + "\n"


def demo_data(seed=7):
    rnd = random.Random(seed)
    base = datetime(2026, 3, 14, 2, 0, 0)
    auth, web = [], []

    def a(t, ok, user, ip):
        word = "Accepted" if ok else "Failed"
        auth.append(f"{t:%b} {t.day:>2} {t:%H:%M:%S} srv sshd[{rnd.randint(1000,9999)}]: "
                    f"{word} password for {user} from {ip} port 4{rnd.randint(1000,9999)} ssh2")

    t = base
    for u in ["root", "admin", "test", "oracle", "ubuntu", "root", "admin"]:
        t += timedelta(seconds=rnd.randint(3, 20)); a(t, False, u, "203.0.113.45")
    t += timedelta(seconds=30); a(t, True, "admin", "203.0.113.45")
    for i in range(8):
        t += timedelta(seconds=10); a(t, False, "root", "198.51.100.23")
    a(base + timedelta(hours=3), True, "alice", "192.0.2.10")
    a(base + timedelta(hours=4), False, "alice", "192.0.2.10")

    def w(t, ip, path, status):
        web.append(f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} 512')

    t = base
    for p in ["admin", "login", "backup", "wp-admin", "phpmyadmin", ".env", "config", "db",
              "old", "test", "dev", "api", "git", "setup", "console", "panel", "private"]:
        t += timedelta(seconds=1); w(t, "198.51.100.77", f"/{p}", 404)
    w(t, "203.0.113.9", "/item?id=1' or '1'='1", 200)
    w(t, "203.0.113.9", "/item?id=1+union+select+user,pass", 500)
    w(t, "203.0.113.9", "/download?file=../../etc/passwd", 403)
    w(t, "192.0.2.10", "/index.html", 200)
    return auth, web


def main(argv=None):
    p = argparse.ArgumentParser(description="Detect attacks in auth and web logs.")
    p.add_argument("--auth", help="path to auth.log")
    p.add_argument("--web", help="path to web access log")
    p.add_argument("--demo", action="store_true", help="use synthetic sample data")
    p.add_argument("--out", default="report", help="output file prefix")
    args = p.parse_args(argv)
    if args.demo:
        auth_lines, web_lines = demo_data()
    elif args.auth or args.web:
        auth_lines = open(args.auth).read().splitlines() if args.auth else []
        web_lines = open(args.web).read().splitlines() if args.web else []
    else:
        p.error("give --auth and/or --web, or use --demo")
    findings = detect_ssh(parse_auth(auth_lines)) + detect_web(parse_web(web_lines))
    md = to_markdown(findings)
    with open(args.out + ".md", "w") as f:
        f.write(md)
    with open(args.out + ".json", "w") as f:
        json.dump(findings, f, indent=2)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
