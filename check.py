"""Run CertGuard without evaluating inputs as shell code or logging raw metadata."""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

STATUS = {0: "ok", 1: "warning", 2: "critical", 3: "error"}
FORMAT = {"auto", "pem", "der", "pkcs12", "jks"}


@dataclass(frozen=True)
class Report:
    code: int
    count: int = 0
    minimum_days: float | None = None


def build_command(env: Mapping[str, str]) -> tuple[list[str], str]:
    host = env.get("CG_HOST", "").strip()
    cert = env.get("CG_CERTIFICATE_FILE", "").strip()
    config = env.get("CG_CONFIG_PATH", "").strip()
    policy = env.get("CG_FAIL_ON", "critical")
    if policy not in {"critical", "warning"}:
        raise ValueError("invalid failure policy")
    if sum(bool(x) for x in (host, cert, config)) != 1:
        raise ValueError("choose exactly one target")
    cmd = [sys.executable, "-I", "-m", "certguard.cli"]
    if config:
        if env.get("CG_CA_FILE", "").strip():
            raise ValueError("configure CA in TOML")
        return cmd + ["scan", "--json", "--", config], policy
    try:
        warn = int(env.get("CG_WARNING_DAYS", "30"))
        crit = int(env.get("CG_CRITICAL_DAYS", "7"))
        timeout = float(env.get("CG_TIMEOUT", "5"))
        port = int(env.get("CG_PORT", "443"))
    except ValueError:
        raise ValueError("invalid numeric input") from None
    if not 0 <= crit <= warn <= 3650:
        raise ValueError("invalid thresholds")
    if not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("invalid timeout")
    if not 1 <= port <= 65535:
        raise ValueError("invalid port")
    flags = ["--json", "--warning-days", str(warn), "--critical-days", str(crit),
             "--timeout", str(timeout)]
    ca = env.get("CG_CA_FILE", "").strip()
    if host:
        options = ["--port", str(port)] + flags
        if ca:
            options += ["--ca-file", ca]
        return cmd + ["check"] + options + ["--", host], policy
    if ca:
        raise ValueError("CA only supported for host or in TOML")
    fmt = env.get("CG_INVENTORY_FORMAT", "auto")
    if fmt not in FORMAT:
        raise ValueError("invalid inventory format")
    return cmd + ["inventory", "--format", fmt] + flags + ["--", cert], policy


def summarize(exit_code: int, payload: str) -> Report:
    if exit_code not in STATUS:
        return Report(3)
    try:
        data = json.loads(payload)
        if data["schema_version"] != 1 or data["exit_code"] != exit_code:
            return Report(3)
        results = data["results"]
        if not isinstance(results, list) or not results:
            return Report(3)
        codes = {value: key for key, value in STATUS.items()}
        if max(codes[row["status"]] for row in results) != exit_code:
            return Report(3)
        days = []
        for result in results:
            value = result.get("remaining_days")
            if value is not None:
                if type(value) not in (int, float) or not math.isfinite(value):
                    return Report(3)
                days.append(float(value))
        return Report(exit_code, len(results), min(days) if days else None)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return Report(3)


def scan(cmd: Sequence[str]) -> Report:
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True,
                                   errors="replace", timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return Report(3)
    return summarize(completed.returncode, completed.stdout)


def should_pass(report: Report, policy: str) -> bool:
    return policy in {"critical", "warning"} and report.code < (2 if policy == "critical" else 1)


def output_values(report: Report, policy: str) -> dict[str, str]:
    return {
        "status": STATUS[report.code],
        "exit-code": str(report.code),
        "target-count": str(report.count),
        "minimum-days": "" if report.minimum_days is None else f"{report.minimum_days:.4f}",
        "gate": "pass" if should_pass(report, policy) else "fail",
    }


def write_report(report: Report, policy: str, env: Mapping[str, str]) -> None:
    values = output_values(report, policy)
    # Only constants and validated numeric fields enter runner commands or output files.
    if env.get("GITHUB_OUTPUT"):
        with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            stream.write("".join(f"{k}={v}\n" for k, v in values.items()))
    if env.get("GITHUB_STEP_SUMMARY"):
        with Path(env["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
            stream.write("## CertGuard certificate check\n\n"
                         f"- Overall status: **{values['status']}**\n"
                         f"- Checked targets: {values['target-count']}\n"
                         f"- Minimum remaining days: {values['minimum-days'] or 'Unavailable'}\n"
                         f"- Policy: **{values['gate']}**\n")
    print(f"CertGuard status: {values['status']}; checked targets: {report.count}.")
    if report.code == 1:
        print("::warning::One or more certificates are within the warning threshold.")
    elif report.code >= 2:
        print("::error::A critical certificate condition or scan error was detected.")


def main() -> int:
    env = os.environ
    policy = env.get("CG_FAIL_ON", "critical")
    try:
        cmd, policy = build_command(env)
        report = scan(cmd)
    except ValueError:
        report = Report(3)
    write_report(report, policy, env)
    # The separate composite gate step applies the policy after outputs are available.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
