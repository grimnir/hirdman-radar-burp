#!/usr/bin/env python3
"""Checks and notes for a release, run by .github/workflows/release.yml and testable locally.

  release_checks.py notes   --tag v0.2.0 --changelog CHANGELOG.md --readme README.md --readme README.ru.md
                            --date 2026-11-21 [--date ...] --sha256 HEX --out notes.md
  release_checks.py reachable STATUS          status of GitHub's compare "main...<tag commit>"
  release_checks.py ci-runs --required "Test on JDK 21" ...   reads "name<TAB>started_at<TAB>conclusion" lines

Every failure prints one line starting with "error:" and exits 1.
"""
import argparse
import re
import sys

VERSION = re.compile(r"v(\d+\.\d+\.\d+)")
LINK_DEFINITION = re.compile(r"^\[[^\]]+\]: ")


def fail(message):
    print("error: " + message, file=sys.stderr)
    sys.exit(1)


def changelog_section(path, version):
    """The text of the section "## [version] - date" and its date; fails when it is missing or empty."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    start = None
    date = None
    for i, line in enumerate(lines):
        m = re.fullmatch(r"## \[" + re.escape(version) + r"\] - (\d{4}-\d{2}-\d{2})", line)
        if m:
            start, date = i, m.group(1)
            break
    if start is None:
        fail(f"{path} has no section '## [{version}] - YYYY-MM-DD'")
    body = []
    for line in lines[start + 1:]:
        if line.startswith("## ") or LINK_DEFINITION.match(line):
            break
        body.append(line)
    text = "\n".join(body).strip()
    if not text:
        fail(f"the {version} section of {path} is empty")
    return text, date


def readme_version(path):
    with open(path, encoding="utf-8") as f:
        found = re.search(r"img\.shields\.io/badge/version-(\d+\.\d+\.\d+)-", f.read())
    if not found:
        fail(f"{path} has no version badge")
    return found.group(1)


def notes(args):
    m = VERSION.fullmatch(args.tag)
    if not m:
        fail(f"tag '{args.tag}' is not vX.Y.Z")
    version = m.group(1)
    text, date = changelog_section(args.changelog, version)
    if date not in args.date:
        fail(f"the {version} section is dated {date}, but the tag's commit is dated {' or '.join(args.date)}")
    for readme in args.readme:
        shown = readme_version(readme)
        if shown != version:
            fail(f"{readme} shows version {shown}, the tag is {version}")
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text + "\n\nSHA-256: " + args.sha256 + "\n")


def reachable(args):
    # The compare is main...<commit>: "behind" means the commit is an ancestor of main, "identical" is main's tip.
    if args.status not in ("behind", "identical"):
        fail(f"the tag's commit is not on main (compare status '{args.status}')")


def ci_runs(args):
    latest = {}
    for line in sys.stdin.read().splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        name, started, conclusion = parts
        # A re-run of a check replaces the earlier run of the same name.
        if name in args.required and (name not in latest or started >= latest[name][0]):
            latest[name] = (started, conclusion)
    for name in args.required:
        if name not in latest:
            fail(f"no check run '{name}' on the tag's commit")
        if latest[name][1] != "success":
            fail(f"check run '{name}' is '{latest[name][1] or 'not finished'}', not success")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    n = sub.add_parser("notes")
    n.add_argument("--tag", required=True)
    n.add_argument("--changelog", required=True)
    n.add_argument("--readme", action="append", required=True)
    n.add_argument("--date", action="append", required=True,
                   help="a date the commit has: in UTC and in the author's own zone")
    n.add_argument("--sha256", required=True)
    n.add_argument("--out", required=True)
    n.set_defaults(run=notes)
    r = sub.add_parser("reachable")
    r.add_argument("status")
    r.set_defaults(run=reachable)
    c = sub.add_parser("ci-runs")
    c.add_argument("--required", action="append", required=True)
    c.set_defaults(run=ci_runs)
    args = p.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
