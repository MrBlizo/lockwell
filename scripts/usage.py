"""Daily usage of Lockwell, counted from GitHub's own download numbers.

Lockwell sends nothing about the people who use it. What can be counted is what
GitHub already counts: every installed copy with automatic updates on fetches
latest.json from the latest release when it starts and once a day while it
stays open. Each day this script records the totals and the change since the
day before:

    update_checks   ~ Lockwell apps started or running that day (an app opened
                      twice counts twice; one with updates turned off isn't seen)
    installers      new downloads of the installer
    extensions      new downloads of the extension zips
    android         new downloads of the Android app (APK)

    python scripts/usage.py <owner/repo> <stats-folder>

Reads GITHUB_TOKEN if set. Writes <stats-folder>/usage.csv and README.md, and
the last two weeks to $GITHUB_STEP_SUMMARY when it runs in GitHub Actions.
"""

import csv
import datetime as dt
import json
import os
import sys
import urllib.request
from pathlib import Path

FIELDS = ["date", "update_checks", "installers", "extensions", "android",
          "update_checks_total", "installers_total", "extensions_total", "android_total"]


def totals(releases):
    """Sum each kind of asset over every release (each release has its own counters)."""
    t = {"update_checks": 0, "installers": 0, "extensions": 0, "android": 0}
    for r in releases:
        for a in r.get("assets", []):
            n, c = a["name"], a.get("download_count", 0)
            if n == "latest.json":
                t["update_checks"] += c
            elif n.endswith(".msi"):
                t["installers"] += c
            elif n.startswith("Lockwell-extension"):
                t["extensions"] += c
            elif n.endswith(".apk"):
                t["android"] += c
    return t


def fetch(repo):
    out, page = [], 1
    while True:
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page=100&page={page}",
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": "lockwell-usage"})
        if os.environ.get("GITHUB_TOKEN"):
            req.add_header("Authorization", f"Bearer {os.environ['GITHUB_TOKEN']}")
        batch = json.load(urllib.request.urlopen(req, timeout=30))
        out += batch
        if len(batch) < 100:
            return out
        page += 1


def record(rows, today, t):
    """Add (or replace) today's row; daily numbers are the change since the previous row."""
    rows = [r for r in rows if r["date"] != today]
    prev = rows[-1] if rows else None
    row = {"date": today}
    for k, v in t.items():
        row[f"{k}_total"] = v
        # A release deleted on GitHub takes its counters with it: never below 0.
        # A column added later starts from 0 on the earlier rows.
        row[k] = max(0, v - int(prev.get(f"{k}_total") or 0)) if prev else 0
    rows.append(row)
    return rows


def table(rows, days=14):
    lines = ["| Day | Windows apps checking for updates | Windows installer downloads | Extension downloads | Android downloads |",
             "|---|---:|---:|---:|---:|"]
    for r in rows[-days:][::-1]:
        lines.append(f"| {r['date']} | {r['update_checks']} | {r['installers']} | {r['extensions']} | {r.get('android') or 0} |")
    return "\n".join(lines)


def main():
    repo, folder = sys.argv[1], Path(sys.argv[2])
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "usage.csv"
    rows = list(csv.DictReader(path.open())) if path.exists() else []
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    rows = record(rows, today, totals(fetch(repo)))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, restval=0)
        w.writeheader()
        w.writerows(rows)
    body = table(rows)
    (folder / "README.md").write_text(
        "# Lockwell usage\n\nCounted once a day from GitHub's download numbers; Lockwell itself sends nothing. "
        "\"Apps checking for updates\" is close to the number of people who used Lockwell that day "
        "(an app opened twice counts twice; apps with automatic updates turned off aren't seen). "
        "Android and Microsoft Store copies don't check GitHub, so only their downloads show here; "
        "Store installs and daily users are in Partner Center (Analytics). "
        "The first day has no earlier day to compare with, so it shows 0.\n\n" + body + "\n\nAll days: [usage.csv](usage.csv)\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write("## Lockwell usage\n\n" + body + "\n")
    print(body)


if __name__ == "__main__":
    main()
