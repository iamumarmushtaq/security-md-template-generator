# security-md-template-generator

[![CI](https://github.com/iamumarmushtaq/security-md-template-generator/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/security-md-template-generator/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/security-md-template-generator/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/security-md-template-generator) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Write a tailored SECURITY.md from a few flags, or lint an existing one.**

Generates a complete security policy in one command: supported versions table, a private reporting channel (a security email or GitHub private vulnerability reporting), response times you choose, a coordinated disclosure section, how reporters are credited, and an optional safe-harbor paragraph. `--check` reads any SECURITY.md and tells you which of those required parts are missing, and spots GitHub's unedited template text.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 security_md_template_generator.py --project acme-cli --contact security@example.org --supported 2.x --unsupported 1.x --safe-harbor
```

More ways to use it:

```bash
python3 security_md_template_generator.py --project myapp --repo me/myapp --out SECURITY.md                 # GitHub private reporting
python3 security_md_template_generator.py --contact security@example.org --supported 2.x --unsupported 1.x  # email channel
python3 security_md_template_generator.py --bounty hall-of-fame --safe-harbor --ack-days 2 --fix-days 60    # tune the promises
python3 security_md_template_generator.py --check SECURITY.md                                               # lint an existing file
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/security-md-template-generator` and run `security-md-template-generator`.

## Sample output

```console
$ python3 security_md_template_generator.py --project acme-cli --contact security@example.org --supported 2.x --unsupported 1.x --safe-harbor
# Security Policy

Thank you for helping keep acme-cli and its users safe.

## Supported Versions

Security fixes are released for these versions:

| Version | Supported          |
| ------- | ------------------ |
| 2.x     | :white_check_mark: |
| 1.x     | :x:                |

## Reporting a Vulnerability

**Please do not report security problems through public issues, pull requests or discussions.**

Email **security@example.org** with the details.

Please include as much of this as you can:

- the affected version or commit
- a description of the problem and its impact
- steps to reproduce it, ideally against a local test setup
- any logs, screenshots or a minimal proof of concept
- whether you would like to be credited, and under what name

## Response Timeline

- We acknowledge your report within **3 days**.
- We confirm whether it is a vulnerability and agree on severity, keeping you updated as we go.
- We aim to release a fix or mitigation within **90 days** of the report.

## Disclosure Policy

We follow coordinated disclosure. Please keep the details private until a fix is released or 90 days have passed, whichever comes first, unless we agree on another date together. When the fix ships we publish a security advisory, request a CVE where it applies, and credit you unless you prefer to stay anonymous.

## Recognition

This project does not run a paid bug bounty. We are glad to credit reporters in the advisory and release notes.

## Safe Harbor

We will not take legal action against, or ask law enforcement to investigate, anyone who researches and reports a vulnerability in good faith under this policy. Good faith means you only test against your own installation or accounts, avoid privacy violations, data destruction and service disruption, do not access more data than needed to show the problem, and give us reasonable time to fix it before any public disclosure.
```

```console
$ python3 security_md_template_generator.py --check examples/weak-SECURITY.md
Checking examples/weak-SECURITY.md
  ok       Supported versions
  MISSING  Reporting channel - say where to send reports: a security email or GitHub private vulnerability reporting
  MISSING  Response timeline - promise a first response and a fix target, e.g. 'within 3 days' and 'within 90 days'
  MISSING  Disclosure policy - explain coordinated disclosure: when and how the issue becomes public
  PROBLEM  GitHub's template placeholder text is still in the file
  hint     ask reporters not to open public issues
  hint     a safe-harbor line tells good-faith researchers they will not face legal action

4 problem(s)
```

## What `--check` looks for

- **Reporting channel**: an email address, a GitHub advisory link or private vulnerability reporting, or a bug bounty platform
- **Supported versions**: a section or table that says which releases get fixes
- **Response timeline**: at least one concrete promise such as `3 days` or `90 days`
- **Disclosure policy**: how and when an issue becomes public
- Problems: GitHub's placeholder text left in, or a malformed email address
- Hints only (do not fail): ask reporters to avoid public issues, add a safe-harbor line

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Policy written, or `--check` found every required section |
| `1` | `--check` found missing sections or problems |
| `2` | Invalid email, repo, URL or day count, unreadable file, or `--out` exists without `--force` |

## Scope

Works entirely offline and only writes the file you name with `--out`, never overwriting one unless you pass `--force`. Review the generated policy and make sure you can keep the response times it promises before you publish it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
