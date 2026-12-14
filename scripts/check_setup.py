"""Inspect the Windows checkout without starting services or running setup."""

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from cbb.diagnostic_report import render
from cbb.diagnostics import inspect_deployment


def save_report(root, report, html=False):
    folder = root / "work" / "diagnostics"
    if not folder.resolve().is_relative_to(root.resolve()):
        raise ValueError("Report directory outside checkout")
    folder.mkdir(parents=True, exist_ok=True)
    suffix = "html" if html else "json"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    target = folder / f"setup-{stamp}.{suffix}"
    with target.open("x", encoding="utf-8") as stream:
        if html:
            stream.write(render(report))
        else:
            json.dump(report.document(), stream, indent=2, allow_nan=False)
        stream.write("\n")
    return target.name


def main(args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--windows-only", action="store_true", help="Skip Docker checks"
    )
    parser.add_argument(
        "--json", action="store_true", help="Print a machine-readable document"
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Save a dated JSON report under work/diagnostics",
    )
    parser.add_argument(
        "--html",
        action="store_true",
        help="Save a printable offline report under work/diagnostics",
    )
    options = parser.parse_args(args)
    report = inspect_deployment(ROOT, include_docker=not options.windows_only)
    if options.json:
        print(json.dumps(report.document(), allow_nan=False))
    else:
        print(report.text())
    for enabled, html in [(options.save, False), (options.html, True)]:
        if not enabled:
            continue
        try:
            filename = save_report(ROOT, report, html)
        except (OSError, ValueError, RuntimeError):
            print(
                "Unable to save report. Check the local work directory.",
                file=sys.stderr,
            )
            return 2
        print(f"Saved work/diagnostics/{filename}", file=sys.stderr)
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
