#!/usr/bin/env python3
"""Example CrashVision plugin (schema crashvision.plugin.v1).

Reads one JSON request on stdin, prints one JSON response on stdout.
This trivial analyzer flags a likely-missing Visual C++ 2015-2022 runtime.
"""
import json
import sys


def main() -> None:
    try:
        req = json.load(sys.stdin)
    except json.JSONDecodeError:
        req = {}

    imports = [d.lower() for d in req.get("pe", {}).get("imports", [])]
    findings, hypotheses = [], []

    if any(d.startswith("vcruntime140") or d.startswith("msvcp140") for d in imports):
        findings.append({
            "source": "example-vcrt",
            "severity": "HIGH",
            "title": "Imports the VC++ 2015-2022 runtime",
            "detail": "vcruntime140/msvcp140 present in the import table.",
        })
        hypotheses.append({
            "id": "example-missing-vcrt",
            "title": "Visual C++ 2015-2022 Redistributable may be missing",
            "confidence": 70,
            "severity": "HIGH",
            "human": "The app needs the VC++ 2015-2022 runtime; install it (x86 + x64).",
            "technical": "Static import of the v140 CRT DLLs.",
            "fixes": ["Install Microsoft Visual C++ 2015-2022 Redistributable (x86 and x64)"],
        })

    json.dump({
        "schema": "crashvision.plugin.v1",
        "plugin": "example-vcrt",
        "findings": findings,
        "hypotheses": hypotheses,
    }, sys.stdout)


if __name__ == "__main__":
    main()
