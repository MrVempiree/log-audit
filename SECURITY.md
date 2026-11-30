# Security Policy

## Reporting a Vulnerability

If you find a security vulnerability in log-audit, please report it
responsibly. **Do not open a public GitHub issue for it.**

Email **mrvempiree@gmail.com** with:

- a description of the vulnerability and its impact,
- steps to reproduce (log samples are welcome — use synthetic data only,
  never real credentials or real user data),
- the version/commit you tested against.

You should receive an acknowledgement within 7 days. Once the issue is
fixed, it will be disclosed in the release notes, with credit if you want it.

## Scope

In scope: the `log_audit` package, the `log-audit` CLI entry point, the
parsers and detectors, and the CI workflow in this repository.

Out of scope: vulnerabilities in the sample log fixtures (they are synthetic
by design), and issues that require running the tool against logs you do not
own or do not have permission to audit.

## A note on use

log-audit is an audit tool. Only run it on logs you own or are authorised to
analyse. Do not use it to probe systems or accounts that are not yours.
