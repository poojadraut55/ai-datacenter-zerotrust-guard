"""Zero-Trust AI Data Center & Edge Robotics Guard CLI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .secret_shield import audit_env_permissions, scan_for_secrets
from .telemetry_quarantine import evaluate_telemetry_batch


def main() -> int:
    ap = argparse.ArgumentParser(prog="ztguard", description="Zero-Trust AI Data Center & Edge Robotics Guard")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s1 = sub.add_parser("scan-secrets", help="Scan a repository or workspace for leaked tokens/keys")
    s1.add_argument("path", nargs="?", default=".")

    s2 = sub.add_parser("lock-env", help="Audit and enforce 0600 permissions on .env files")
    s2.add_argument("path", nargs="?", default=".")
    s2.add_argument("--fix", action="store_true")

    s3 = sub.add_parser("quarantine", help="Run Detect->Isolate->Recover expectation gate on JSONL telemetry")
    s3.add_argument("jsonl")

    args = ap.parse_args()
    if args.cmd == "scan-secrets":
        leaks = scan_for_secrets(Path(args.path).resolve())
        print(json.dumps({"ok": len(leaks) == 0, "leaks_count": len(leaks), "leaks": leaks}, indent=2))
        return 0 if not leaks else 1
    if args.cmd == "lock-env":
        envs = audit_env_permissions(Path(args.path).resolve(), fix=bool(args.fix))
        print(json.dumps({"ok": all(e["strict_600"] for e in envs), "env_files": envs}, indent=2))
        return 0 if all(e["strict_600"] for e in envs) else 1
    if args.cmd == "quarantine":
        lines = Path(args.jsonl).read_text(encoding="utf-8").splitlines()
        recs = [json.loads(ln) for ln in lines if ln.strip()]
        res = evaluate_telemetry_batch(recs)
        print(json.dumps({"summary": res.summary(), "quarantined": res.quarantined}, indent=2))
        return 2 if res.circuit_breaker_tripped else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
