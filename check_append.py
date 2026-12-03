#!/usr/bin/env python3
"""Fail a push to this repository that does more than append one root.

    python3 check_append.py <before-sha> <after-sha>
    python3 check_append.py --self-test

Accepted: the push changes roots.txt and nothing else, the new roots.txt is the
old one plus exactly one line `<index> <ISO-8601 time> <64 hex>`, and its index
is above the last one. The first push of the repository (before = zeros) only
needs every line in that format with rising indexes.
"""

import re
import subprocess
import sys

LINE = re.compile(r"^(\d+) \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z [0-9a-f]{64}$")
FILE = "roots.txt"


def lines_ok(text: str) -> str | None:
    last = -1
    for n, line in enumerate(text.splitlines(), 1):
        m = LINE.match(line)
        if not m:
            return f"line {n} is not `<index> <time> <root>`"
        if int(m.group(1)) <= last:
            return f"line {n} does not raise the index"
        last = int(m.group(1))
    if text and not text.endswith("\n"):
        return "the file does not end with a newline"
    return None


def check(old: str | None, new: str, changed: list) -> str | None:
    if old is None:
        return lines_ok(new)
    if changed != [FILE]:
        return f"the push changes {', '.join(changed) or 'nothing'}, not only {FILE}"
    if not new.startswith(old):
        return f"the push rewrites existing lines of {FILE}"
    added = new[len(old):]
    if added.count("\n") != 1 or not added.endswith("\n"):
        return "the push does not add exactly one line"
    return lines_ok(new)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def self_test() -> int:
    root = "ab" * 32
    a = f"0 2026-11-30T00:00:00.123Z {root}\n"
    b = a + f"48 2026-12-01T00:00:00.456Z {root}\n"
    cases = [
        ("append", check(a, b, [FILE]) is None),
        ("first push", check(None, a, [FILE, "README.md"]) is None),
        ("edit", check(a, a.replace("0 2026", "1 2026"), [FILE]) is not None),
        ("delete", check(b, a, [FILE]) is not None),
        ("two lines", check("", b, [FILE]) is not None),
        ("lower index", check(b, b + f"3 2026-12-02T00:00:00Z {root}\n", [FILE]) is not None),
        ("same index", check(b, b + f"48 2026-12-02T00:00:00Z {root}\n", [FILE]) is not None),
        ("bad line", check(a, a + "49 yesterday deadbeef\n", [FILE]) is not None),
        ("other file", check(a, b, [FILE, "verify.py"]) is not None),
    ]
    failed = [name for name, ok in cases if not ok]
    for name in failed:
        print(f"self-test failed: {name}", file=sys.stderr)
    return 1 if failed else 0


def main(argv: list) -> int:
    if argv == ["--self-test"]:
        return self_test()
    before, after = argv
    new = git("show", f"{after}:{FILE}")
    if set(before) == {"0"}:
        error = check(None, new, [])
    else:
        changed = git("diff", "--name-only", before, after).split()
        error = check(git("show", f"{before}:{FILE}"), new, changed)
    if error:
        print(f"append-only: {error}", file=sys.stderr)
        return 1
    print("append-only: one root appended")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
