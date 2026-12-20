"""Check that every release version and the registry name agree.

Compares pyproject.toml, both versions in server.json, the README's
``mcp-name`` line, and (with ``--tag vX.Y.Z``) the git tag. Exits non-zero
with a list of mismatches. Uses only the standard library.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", help="git tag being released, e.g. v0.2.0")
    args = parser.parse_args()

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    version = project["version"]

    problems = []
    if server["version"] != version:
        problems.append(f"server.json version {server['version']} != pyproject {version}")
    for package in server["packages"]:
        if package["identifier"] == project["name"] and package["version"] != version:
            problems.append(f"server.json package version {package['version']} != {version}")
    if args.tag and args.tag.removeprefix("v") != version:
        problems.append(f"tag {args.tag} != pyproject version {version}")
    names = re.findall(r"mcp-name:\s*(\S+?)(?:\s|-->)", readme)
    if names != [server["name"]]:
        problems.append(f"README mcp-name {names} != server.json name {server['name']}")
    if f"## [{version}]" not in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"):
        problems.append(f"CHANGELOG.md has no '## [{version}]' section")

    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if not problems:
        print(f"release metadata consistent: {project['name']} {version} ({server['name']})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
