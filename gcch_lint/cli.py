"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .rules import CLOUDS, Finding, fix_text, scan_text

DEFAULT_SUFFIXES = (
    ".ps1",
    ".psm1",
    ".psd1",
    ".py",
    ".js",
    ".ts",
    ".cs",
    ".sh",
    ".json",
    ".yml",
    ".yaml",
    ".tf",
    ".bicep",
    ".xml",
    ".config",
    ".ini",
    ".env",
    ".md",
)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "bin", "obj"}


def iter_files(paths: list[str]):
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            yield path
            continue
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in files:
                if name.lower().endswith(DEFAULT_SUFFIXES):
                    yield Path(root) / name


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def to_sarif(findings: list[Finding]) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "gcch-lint", "version": __version__}},
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "warning",
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": Path(f.path).as_posix()},
                                    "region": {"startLine": f.line, "startColumn": f.column},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gcch-lint",
        description="Find commercial Microsoft cloud endpoints and cmdlet calls in code meant for GCC High or DoD.",
    )
    parser.add_argument("paths", nargs="*", default=["."], help="files or folders to scan (default: current folder)")
    parser.add_argument("--cloud", choices=CLOUDS, default="usgov", help="target cloud: usgov is GCC High (default), usgovdod is DoD")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fix", action="store_true", help="rewrite hosts that have a one-to-one replacement, in place")
    parser.add_argument("--version", action="version", version=f"gcch-lint {__version__}")
    args = parser.parse_args(argv)

    findings: list[Finding] = []
    fixed_total = 0
    for path in iter_files(args.paths):
        text = read_text(path)
        if text is None:
            continue
        if args.fix:
            new_text, count = fix_text(text, args.cloud)
            if count:
                with open(path, "w", encoding="utf-8", newline="") as handle:
                    handle.write(new_text)
                fixed_total += count
                text = new_text
        findings.extend(scan_text(text, str(path), args.cloud))

    if args.format == "json":
        print(json.dumps([f.__dict__ for f in findings], indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}:{f.column}: {f.rule_id} {f.message}")
        summary = f"{len(findings)} finding(s)"
        if args.fix:
            summary += f", {fixed_total} host(s) rewritten"
        print(summary, file=sys.stderr)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
