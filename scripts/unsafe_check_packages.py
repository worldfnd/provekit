#!/usr/bin/env python3
"""Print `-p <package>` for every workspace package whose sources contain
Kani proofs (`kani`) or Miri tests (`miri`), for use as

    cargo kani $(scripts/unsafe_check_packages.py kani)
    cargo miri test $(scripts/unsafe_check_packages.py miri) ::miri::

Miri tests are the tests in a module named `miri`, so the `::miri::` test
filter on the cargo line selects exactly the tests found here.
"""

import json
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "kani": r"#\[kani::proof",
    "miri": r"mod miri",
}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in PATTERNS:
        print(f"usage: {sys.argv[0]} kani|miri", file=sys.stderr)
        return 2
    tool = sys.argv[1]

    root = Path(
        subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
    )
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1",
             "--manifest-path", str(root / "Cargo.toml")],
            check=True, capture_output=True, text=True,
        ).stdout
    )

    packages = []
    for package in metadata["packages"]:
        directory = Path(package["manifest_path"]).parent.relative_to(root)
        # In a git pathspec `*` also matches `/`, so this covers every .rs
        # file below the package directory. git grep -q exits 0 on a match,
        # 1 on none, and higher on an error.
        grep = subprocess.run(
            ["git", "-C", str(root), "grep", "-q", "-E", PATTERNS[tool],
             "--", f"{directory}/*.rs"],
        )
        if grep.returncode > 1:
            return 1
        if grep.returncode == 0:
            packages.append(package["name"])

    if not packages:
        print(f"error: no {tool} sources found", file=sys.stderr)
        return 1
    print(" ".join(f"-p {name}" for name in sorted(packages)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
