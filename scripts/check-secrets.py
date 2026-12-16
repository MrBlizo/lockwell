"""Fail if the repository holds something that must never be public.

Checks every tracked file for private keys, access tokens and signing files.
Public material (the updater's public key, the extension's public key) does
not match these patterns.

Usage: python scripts/check-secrets.py [repo folder]
"""
import re
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "minisign secret key": r"untrusted comment: [a-z ]*secret key",
    "GitHub token": r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})",
    "AWS key": r"\bAKIA[0-9A-Z]{16}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "Slack token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
    "Azure client secret": r"(?i)client_?secret\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
    "URL with a password": r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:[^/\s@'\"]{3,}@",
}
SIGNING_FILES = re.compile(r"(?i)\.(jks|keystore|p12|pfx|pem|key|snk|lockwell|lwbackup)$|(^|/)\.env$")
SKIP = re.compile(r"(?i)\.(png|ico|icns|jpg|jpeg|webp|gif|woff2?|ttf|jar|lock)$|package-lock\.json$")


def main() -> int:
    repo = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    listed = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True).stdout
    problems = []
    for name in filter(None, listed.decode().split("\0")):
        if SIGNING_FILES.search(name):
            problems.append(f"{name}: signing or vault file is tracked by git")
            continue
        if SKIP.search(name) or name == "scripts/check-secrets.py":
            continue
        try:
            text = (repo / name).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for no, line in enumerate(text.splitlines(), 1):
            for what, pattern in PATTERNS.items():
                if re.search(pattern, line):
                    problems.append(f"{name}:{no}: looks like a {what}")
    for p in problems:
        print(p)
    if problems:
        print(f"\n{len(problems)} problem(s). Remove the secret, rotate it, and keep it in "
              "GitHub Actions secrets instead.")
        return 1
    print("No secrets found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
