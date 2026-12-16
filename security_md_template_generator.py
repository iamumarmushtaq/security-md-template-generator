"""security-md-template-generator: write a tailored SECURITY.md from a few flags, or lint an existing one."""
from __future__ import annotations

import argparse
import os
import re
import sys

__version__ = "0.1.0"

EMAIL = re.compile(
    r"^(?!\.)(?!.*\.\.)[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}(?<!\.)"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
EMAIL_IN_TEXT = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# (key, label, pattern that shows the section is covered, advice when missing)
REQUIRED = [
    ("reporting", "Reporting channel",
     re.compile(r"security/advisories|private vulnerability report|hackerone\.com|bugcrowd\.com|huntr\.(?:dev|com)"
                r"|intigriti\.com|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.I),
     "say where to send reports: a security email or GitHub private vulnerability reporting"),
    ("versions", "Supported versions",
     re.compile(r"supported\s+versions?|versions?\s+(?:that\s+are\s+)?supported|:white_check_mark:|✅", re.I),
     "add a 'Supported Versions' table so reporters know which releases get fixes"),
    ("timeline", "Response timeline",
     re.compile(r"\b\d+\s*(?:business\s+|working\s+|calendar\s+)?(?:hours?|days?|weeks?)\b", re.I),
     "promise a first response and a fix target, e.g. 'within 3 days' and 'within 90 days'"),
    ("disclosure", "Disclosure policy",
     re.compile(r"disclos|embargo|security advisor(?:y|ies)\b.*publish|publish.*advisor", re.I),
     "explain coordinated disclosure: when and how the issue becomes public"),
]
RECOMMENDED = [
    ("no-public-issues", re.compile(r"(?:do not|don't|never|please don't)[^.\n]{0,60}public", re.I),
     "ask reporters not to open public issues"),
    ("safe-harbor", re.compile(r"safe\s*harbou?r|good[- ]faith", re.I),
     "a safe-harbor line tells good-faith researchers they will not face legal action"),
]
PLACEHOLDERS = re.compile(
    r"Use this section to tell people|Tell them where to go, how often to expect updates", re.I)


def valid_email(value: str) -> bool:
    return len(value) <= 254 and bool(EMAIL.match(value))


def _versions(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def generate(project: str, contact: str | None = None, repo: str | None = None,
             supported: list[str] | None = None, unsupported: list[str] | None = None,
             ack_days: int = 3, fix_days: int = 90, pgp_url: str | None = None,
             bounty: str = "none", safe_harbor: bool = False) -> str:
    supported = supported or ["latest release"]
    unsupported = unsupported or []
    out = ["# Security Policy", "",
           f"Thank you for helping keep {project} and its users safe.", "",
           "## Supported Versions", "",
           "Security fixes are released for these versions:", ""]
    vw = max(len(v) for v in supported + unsupported + ["Version"])
    out += [f"| {'Version':<{vw}} | Supported          |", f"| {'-' * vw} | ------------------ |"]
    out += [f"| {v:<{vw}} | :white_check_mark: |" for v in supported]
    out += [f"| {v:<{vw}} | :x:                |" for v in unsupported]
    out += ["", "## Reporting a Vulnerability", "",
            "**Please do not report security problems through public issues, pull requests or discussions.**", ""]
    if contact:
        out.append(f"Email **{contact}** with the details.")
        if pgp_url:
            out.append(f"If the report is sensitive, encrypt it with our PGP key: <{pgp_url}>.")
    else:
        link = (f"https://github.com/{repo}/security/advisories/new" if repo
                else "the **Security** tab of this repository")
        out.append("Use GitHub's private vulnerability reporting: open "
                   + (f"<{link}>" if repo else link)
                   + " and choose **Report a vulnerability**. Only the maintainers can see the report.")
        if pgp_url:
            out.append(f"Our PGP key is available at <{pgp_url}> if you need to send anything encrypted.")
    out += ["", "Please include as much of this as you can:", "",
            "- the affected version or commit",
            "- a description of the problem and its impact",
            "- steps to reproduce it, ideally against a local test setup",
            "- any logs, screenshots or a minimal proof of concept",
            "- whether you would like to be credited, and under what name", "",
            "## Response Timeline", "",
            f"- We acknowledge your report within **{ack_days} days**.",
            "- We confirm whether it is a vulnerability and agree on severity, keeping you updated as we go.",
            f"- We aim to release a fix or mitigation within **{fix_days} days** of the report.", "",
            "## Disclosure Policy", "",
            "We follow coordinated disclosure. Please keep the details private until a fix is released or "
            f"{fix_days} days have passed, whichever comes first, unless we agree on another date together. "
            "When the fix ships we publish a security advisory, request a CVE where it applies, and credit "
            "you unless you prefer to stay anonymous.", ""]
    out += ["## Recognition", ""]
    if bounty == "none":
        out.append("This project does not run a paid bug bounty. We are glad to credit reporters in the "
                   "advisory and release notes.")
    elif bounty == "hall-of-fame":
        out.append("We do not pay bounties, but every valid report is credited in the advisory and listed in a "
                   "Hall of Fame section of this file.")
        out += ["", "### Hall of Fame", "", "- _Your name could be here._"]
    else:
        out.append(bounty.strip())
    out.append("")
    if safe_harbor:
        out += ["## Safe Harbor", "",
                "We will not take legal action against, or ask law enforcement to investigate, anyone who "
                "researches and reports a vulnerability in good faith under this policy. Good faith means you "
                "only test against your own installation or accounts, avoid privacy violations, data "
                "destruction and service disruption, do not access more data than needed to show the problem, "
                "and give us reasonable time to fix it before any public disclosure.", ""]
    return "\n".join(out)


def lint(text: str) -> dict:
    missing = [{"section": label, "advice": advice} for key, label, rx, advice in REQUIRED if not rx.search(text)]
    present = [label for key, label, rx, advice in REQUIRED if rx.search(text)]
    hints = [advice for key, rx, advice in RECOMMENDED if not rx.search(text)]
    problems = []
    if PLACEHOLDERS.search(text):
        problems.append("GitHub's template placeholder text is still in the file")
    for addr in EMAIL_IN_TEXT.findall(text):
        if not valid_email(addr):
            problems.append(f"email address {addr!r} does not look valid")
    return {"present": present, "missing": missing, "problems": problems, "hints": hints}


def _days(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= 365:
        raise argparse.ArgumentTypeError("must be a whole number of days from 1 to 365")
    return int(value)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="security-md-template-generator", description=__doc__)
    p.add_argument("--project", default=os.path.basename(os.getcwd()) or "this project",
                   help="project name (default: current folder name)")
    how = p.add_mutually_exclusive_group()
    how.add_argument("--contact", metavar="EMAIL", help="security contact email")
    how.add_argument("--github-advisories", action="store_true",
                     help="use GitHub private vulnerability reporting (the default when no --contact)")
    p.add_argument("--repo", metavar="OWNER/NAME", help="link straight to the repo's advisory form")
    p.add_argument("--supported", default="", metavar="1.x,2.x", help="versions that get security fixes")
    p.add_argument("--unsupported", default="", metavar="0.x", help="versions that no longer get fixes")
    p.add_argument("--ack-days", type=_days, default=3, help="days to acknowledge a report (default 3)")
    p.add_argument("--fix-days", type=_days, default=90, help="days to ship a fix (default 90)")
    p.add_argument("--pgp-url", metavar="URL", help="https link to your PGP public key")
    p.add_argument("--bounty", default="none",
                   help="'none' (default), 'hall-of-fame', or your own sentence describing paid rewards")
    p.add_argument("--safe-harbor", action="store_true", help="add a safe-harbor paragraph for researchers")
    p.add_argument("--out", metavar="PATH", help="write to a file instead of stdout")
    p.add_argument("--force", action="store_true", help="overwrite --out if it exists")
    p.add_argument("--check", metavar="PATH", help="lint an existing SECURITY.md instead of generating one")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    err = lambda msg: (print(f"security-md-template-generator: {msg}", file=sys.stderr), 2)[1]  # noqa: E731

    if a.check:
        try:
            with open(a.check, encoding="utf-8", errors="replace") as fh:
                rep = lint(fh.read())
        except OSError as exc:
            return err(str(exc))
        print(f"Checking {a.check}")
        for label in rep["present"]:
            print(f"  ok       {label}")
        for m in rep["missing"]:
            print(f"  MISSING  {m['section']} - {m['advice']}")
        for prob in rep["problems"]:
            print(f"  PROBLEM  {prob}")
        for hint in rep["hints"]:
            print(f"  hint     {hint}")
        bad = len(rep["missing"]) + len(rep["problems"])
        print(f"\n{bad} problem(s)" if bad else "\nAll required sections are present")
        return 1 if bad else 0

    if a.contact and not valid_email(a.contact):
        return err(f"--contact {a.contact!r} is not a valid email address")
    if a.repo and not REPO.match(a.repo):
        return err(f"--repo must look like OWNER/NAME, got {a.repo!r}")
    if a.pgp_url and not re.match(r"^https://[^\s/]+\.[^\s/]+/\S*$", a.pgp_url):
        return err("--pgp-url must be an https:// link")
    if a.fix_days < a.ack_days:
        return err("--fix-days cannot be shorter than --ack-days")
    if not a.project.strip():
        return err("--project cannot be empty")
    supported, unsupported = _versions(a.supported), _versions(a.unsupported)
    if set(supported) & set(unsupported):
        return err("a version cannot be both supported and unsupported")
    bounty = a.bounty.strip()
    bounty = bounty.lower() if bounty.lower() in ("none", "hall-of-fame", "hall of fame") else bounty
    bounty = "hall-of-fame" if bounty == "hall of fame" else bounty or "none"
    text = generate(a.project.strip(), a.contact, a.repo, supported, unsupported, a.ack_days, a.fix_days,
                    a.pgp_url, bounty, a.safe_harbor)
    if not a.out:
        print(text, end="")
        return 0
    if os.path.exists(a.out) and not a.force:
        return err(f"{a.out} already exists; pass --force to overwrite it")
    try:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        return err(str(exc))
    print(f"Wrote {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
