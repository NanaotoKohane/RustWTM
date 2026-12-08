"""PreToolUse guard: refuses code or commands that starve the host of a
system resource. A test that reserved nearly the whole address space as
thread stacks crashed Windows three times (bugcheck 0x1A / 0x3453), so such
code is stopped before it is written or run. See CLAUDE.md.

Reads the hook payload on stdin, scans every string in `tool_input`, and
exits 2 (block, reason on stderr) on a match; 0 otherwise.
"""

import json
import re
import sys

# Each pattern names one way to starve the machine.
PATTERNS = [
    (
        r"\bexhaust\w*[\s_]*(the[\s_]+)?(address[\s_]*space|memory|handles?|threads?|commit|pool|stack)",
        "exhausting a system resource",
    ),
    (
        r"stack_size\s*\(\s*(1\s*<<\s*(2[6-9]|[3-6]\d)|\d{9,}|[a-z_]\w*\s*\))",
        "a thread stack of 64 MiB or more (or of a computed size)",
    ),
    (
        r"(VirtualAlloc\w*|reserve|with_capacity|vec!\s*\[[^\]]*;)\s*\(?[^)\n]*1\s*<<\s*(3[4-9]|[4-6]\d)",
        "a reservation of 16 GiB or more",
    ),
    (
        r"(?s)loop\s*\{.{0,400}?(thread::(Builder|spawn)|CreateThread|OpenProcess|CreateEvent\w*|DuplicateHandle|VirtualAlloc).{0,400}?Err\(\s*_?\w*\s*\)\s*=>\s*(break|size\s*/=)",
        "a loop that takes threads, handles or memory until the system refuses",
    ),
    (
        r"\b(EmptyWorkingSet|SetProcessWorkingSetSize\w*)\s*\([^)]*GetCurrentProcess",
        "squeezing this process's own working set",
    ),
]


def strings(value):
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            yield current
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def main():
    try:
        payload = json.load(sys.stdin)
    except ValueError as exc:
        print(f"Blocked: invalid hook payload JSON ({exc}).", file=sys.stderr)
        return 2
    if not isinstance(payload, dict):
        print("Blocked: hook payload must be a JSON object.", file=sys.stderr)
        return 2
    for raw_text in strings(payload.get("tool_input", {})):
        normalized = re.sub(r"(?<=[0-9a-fA-FxXoObB])_+(?=[0-9a-fA-F])", "", raw_text)
        for text in (raw_text, normalized):
            for pattern, what in PATTERNS:
                m = re.search(pattern, text, re.IGNORECASE)
                if m:
                    snippet = " ".join(m.group(0).split())[:120]
                    print(
                        f"Blocked: {what} ({snippet!r}). Code like this crashed "
                        "Windows three times on this machine. Prove failure paths "
                        "through a seam (a spawn/alloc function passed in, as "
                        "run_client in crates/wtm-service/src/ipc_server.rs does); "
                        "see CLAUDE.md. If real exhaustion is unavoidable, ask the "
                        "user: it may only run in a VM.",
                        file=sys.stderr,
                    )
                    return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"Blocked: guard error ({exc}).", file=sys.stderr)
        sys.exit(2)
