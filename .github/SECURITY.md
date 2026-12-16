# Security policy

## Reporting a vulnerability

Please don't open a public issue for a security problem. Report it privately
on GitHub instead: open the repository's **Security** tab and choose
**Report a vulnerability**. Only the maintainer can read the report.

Include what you found, the Lockwell version (desktop, extension or Android),
and the steps to reproduce it. You'll get an answer within 7 days. Fixes for
confirmed problems ship as a new release, and the report is credited in the
release notes unless you'd rather stay anonymous.

## Supported versions

Only the latest release gets security fixes. Desktop and Android update
themselves from GitHub, and the Microsoft Store version updates through the
Store.

## How Lockwell is protected

The full design (cryptography, vault format, browser bridge, Android and the
known limitations) is in [docs/SECURITY.md](../docs/SECURITY.md). Publishing
the code doesn't weaken it: everything you store is encrypted with a key
derived from your master password, and nothing in this repository can open a
vault without that password.
