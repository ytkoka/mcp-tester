"""`mcp-tester scan`: scan an MCP server from the command line or CI, without the web UI.

Exit codes: 0 when no finding reaches --fail-on, 1 when one does, 2 when the scan could not run
(the server was unreachable, a credential was missing, bad arguments).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any, TextIO

import scanner

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
FAIL_ON_CHOICES = ("high", "medium", "low", "never")


class ScanError(Exception):
    """The scan could not run (exit code 2)."""


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("remote-mcp-server-tester")
    except Exception:
        return "dev"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-tester scan",
        description="Scan an MCP server for tool poisoning, hidden content, secrets, risky parameters and weak "
                    "connection security. Heuristic: a clean result does not prove the server is safe.",
        epilog="Credentials are read from environment variables, never from arguments, so they stay out of "
               "process lists and CI logs. Exit codes: 0 pass, 1 findings at or above --fail-on, 2 scan error.",
    )
    p.add_argument("url", help="MCP server URL (Streamable HTTP or SSE)")
    p.add_argument("--transport", choices=("auto", "streamable_http", "sse"), default="auto",
                   help="transport to use (default: auto, Streamable HTTP then SSE)")

    auth = p.add_argument_group("authentication (values come from environment variables)")
    auth.add_argument("--bearer-token-env", metavar="VAR", help="send the token in $VAR as a Bearer token")
    auth.add_argument("--header-env", metavar="NAME=VAR", help="send header NAME with the value of $VAR")
    auth.add_argument("--oauth-token-url", metavar="URL", help="OAuth client-credentials token endpoint")
    auth.add_argument("--oauth-client-id", metavar="ID")
    auth.add_argument("--oauth-client-secret-env", metavar="VAR", help="client secret in $VAR")
    auth.add_argument("--oauth-scope", metavar="SCOPE")

    checks = p.add_argument_group("checks")
    checks.add_argument("--active-auth", action="store_true",
                        help="also run the active auth checks: requests with no credential, a forged credential and a "
                             "foreign Origin. Only against servers you own or may test")
    checks.add_argument("--fail-on", choices=FAIL_ON_CHOICES, default="high",
                        help="exit 1 if a finding has this severity or higher (default: high; never: always exit 0 "
                             "after a successful scan). Info findings never fail")

    base = p.add_argument_group("baseline (rug pulls, new tools, wider annotations, new token scopes)")
    base.add_argument("--baseline", metavar="FILE",
                      help="compare tool definitions and token scopes with this file, committed to the repository. "
                           "A missing file is an error unless --update-baseline is given")
    base.add_argument("--update-baseline", action="store_true",
                      help="write the server's current definitions to --baseline, accepting every change. Changes "
                           "are still reported but do not fail the run; review the file's diff before committing it")

    out = p.add_argument_group("output (use - for stdout)")
    out.add_argument("--json", metavar="FILE", help="write the JSON report (same format as the web UI's export)")
    out.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0")
    out.add_argument("--sarif-file", metavar="PATH",
                     help="repository file to attach SARIF results to; GitHub code scanning shows results only "
                          "with a file location (default: the --baseline file, if any)")
    out.add_argument("--markdown", metavar="FILE", help="write the Markdown report")
    out.add_argument("-q", "--quiet", action="store_true", help="no summary on stderr")
    return p


def _env(var: str, what: str) -> str:
    v = os.environ.get(var)
    if not v:
        raise ScanError(f"{what}: environment variable {var} is not set or empty")
    return v


def build_auth(args: argparse.Namespace) -> dict:
    """The AuthConfig fields for the chosen method, with secrets read from the environment."""
    chosen = [m for m, on in (("bearer", args.bearer_token_env), ("header", args.header_env),
                              ("oauth2_cc", args.oauth_token_url)) if on]
    if len(chosen) > 1:
        raise ScanError("choose one authentication method: --bearer-token-env, --header-env or --oauth-token-url")
    if not chosen:
        return {"type": "none"}
    if chosen[0] == "bearer":
        return {"type": "bearer", "token": _env(args.bearer_token_env, "--bearer-token-env")}
    if chosen[0] == "header":
        name, sep, var = args.header_env.partition("=")
        if not sep or not name.strip() or not var.strip():
            raise ScanError("--header-env takes NAME=VAR, e.g. X-API-Key=MCP_API_KEY")
        return {"type": "header", "header_name": name.strip(), "header_value": _env(var.strip(), "--header-env")}
    if not args.oauth_client_id or not args.oauth_client_secret_env:
        raise ScanError("--oauth-token-url needs --oauth-client-id and --oauth-client-secret-env")
    return {"type": "oauth2_cc", "oauth_token_url": args.oauth_token_url, "oauth_client_id": args.oauth_client_id,
            "oauth_client_secret": _env(args.oauth_client_secret_env, "--oauth-client-secret-env"),
            "oauth_scope": args.oauth_scope}


def failing_findings(report: dict, fail_on: str, accepted_baseline: bool = False) -> list[dict]:
    """Findings at or above the threshold. Active-check findings count: the user asked for them.
    With accepted_baseline (--update-baseline), differences from the baseline don't count."""
    if fail_on == "never":
        return []
    floor = scanner.SEVERITY_ORDER[fail_on]
    return [f for f in report["poisoning"]["findings"]
            if scanner.SEVERITY_ORDER.get(f["severity"].lower(), 0) >= floor
            and not (accepted_baseline and f["category_id"] in scanner.PINNING_CATEGORIES)]


def read_baseline(args: argparse.Namespace) -> dict | None:
    """The baseline to compare with, or None when there is none (no --baseline, or a new file
    that --update-baseline will create)."""
    if not args.baseline:
        return None
    try:
        with open(args.baseline, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        if args.update_baseline:
            return None
        raise ScanError(f"baseline {args.baseline} not found; create it with --update-baseline and commit it")
    except OSError as e:
        raise ScanError(f"could not read baseline {args.baseline}: {e}") from e
    try:
        return scanner.load_baseline(text)
    except ValueError as e:
        raise ScanError(f"baseline {args.baseline}: {e}") from e


def baseline_coverage(args: argparse.Namespace, scan: dict) -> str:
    """scan_coverage.rug_pull for the CLI: the browser's wording, about a file instead of a browser."""
    if not args.baseline:
        return "not checked (no --baseline)"
    if not scan["pinnedBefore"]:
        return "Baseline created from this scan"
    text = scanner.pinning_summary(scan)
    text = {"Matches the pinned definitions": "Matches the baseline"}.get(text, text.replace("since last scan", "since the baseline"))
    return f"Baseline updated, accepting: {text}" if args.update_baseline else text


async def run_scan(args: argparse.Namespace, baseline: dict | None = None) -> tuple[dict, dict]:
    """Connect, scan and build the report. Returns (report, the baseline this server would have now).
    Raises ScanError when the scan cannot run."""
    import main  # the web app's connect and probe code; imported late so --help stays fast

    auth = build_auth(args)
    try:
        data = await main.fetch_server(args.url, main.AuthConfig(**auth), args.transport)
    except Exception as e:
        raise ScanError(f"could not connect: {e}") from e

    conn = {"url": args.url, "auth": auth}
    granted = (data.get("auth_token_info") or {}).get("scope")
    if isinstance(granted, str):
        conn["grantedScope"] = granted  # the scope an OAuth client-credentials token was issued with
    tools, resources, prompts = data["tools"], data["resources"], data["prompts"]
    scan = scanner.scan_server(tools, resources, prompts, conn, baseline)

    probe = None
    if args.active_auth:
        transport = data["transport_used"] if args.transport == "auto" else args.transport
        try:
            probe = await main.run_auth_probe(main.AuthProbeRequest(url=args.url, auth=main.AuthConfig(**auth),
                                                                     transport="sse" if transport == "sse" else "auto"))
        except Exception as e:
            raise ScanError(f"active auth checks failed: {e}") from e

    ts = data["token_summary"]
    report = scanner.build_report(
        version=_version(),
        inspected_at=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        url=args.url, conn=conn, server_info=data.get("server_info") or {}, transport=data.get("transport_used"),
        tools=tools, resources=resources, prompts=prompts, scan=scan, probe=probe,
        timing={"mcp_fetch_ms": data.get("fetch_time_ms"), "roundtrip_ms": None},
        tokens={"provider": "generic", "tool_count": data["tool_count"], "tool_tokens": ts["tools_total"],
                "est_per_request": ts["per_request_estimate"]},
        rug_pull=baseline_coverage(args, scan),
    )
    return report, scanner.make_baseline(tools, conn)


def _write(path: str, text: str, stdout: TextIO) -> None:
    if path == "-":
        stdout.write(text if text.endswith("\n") else text + "\n")
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write(text if text.endswith("\n") else text + "\n")


def write_outputs(args: argparse.Namespace, report: dict, stdout: TextIO) -> None:
    if args.json:
        _write(args.json, json.dumps(report, indent=2, ensure_ascii=False), stdout)
    if args.sarif:
        sarif = scanner.render_sarif(report, args.sarif_file or args.baseline)
        _write(args.sarif, json.dumps(sarif, indent=2, ensure_ascii=False), stdout)
    if args.markdown:
        _write(args.markdown, scanner.render_markdown(report), stdout)


def summary(report: dict, failing: list[dict], fail_on: str, accepted_baseline: bool = False) -> str:
    vd = report["verdict"]
    srv = report["server"]
    c = vd["counts"]
    lines = [
        f"MCP security scan: {srv['name'] or 'unknown server'} ({srv['url']})",
        f"Verdict: {vd['grade']} ({vd['score']}/100), {vd['title']}",
        f"Findings: {c['high']} high, {c['medium']} medium, {c['low']} low",
    ]
    for f in report["poisoning"]["findings"]:
        if f["severity"] == "INFO":
            continue
        subject = "connection" if f["target_type"] == "connection" or not f["target"] else f"{f['target_type']} {f['target']}"
        accepted = " (accepted into the baseline)" if accepted_baseline and f["category_id"] in scanner.PINNING_CATEGORIES else ""
        lines.append(f"  {f['severity']:<6} {subject}: {f['category']}: {f['description']}{accepted}")
    lines.append(f"Baseline: {report['scan_coverage']['rug_pull']}")
    if fail_on == "never":
        lines.append("Result: pass (--fail-on never)")
    else:
        lines.append(f"Result: {'FAIL' if failing else 'pass'} ({len(failing)} finding{'s' if len(failing) != 1 else ''} "
                     f"at {fail_on} or above)")
    return "\n".join(lines)


def main(argv: list[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = build_parser().parse_args(argv)
    if args.sarif_file and not args.sarif:
        print("mcp-tester scan: error: --sarif-file needs --sarif", file=stderr)
        return EXIT_ERROR
    if args.update_baseline and not args.baseline:
        print("mcp-tester scan: error: --update-baseline needs --baseline FILE", file=stderr)
        return EXIT_ERROR
    # The web app logs every request at INFO; on the command line only problems matter.
    logging.getLogger().setLevel(logging.WARNING)
    for name in ("httpx", "mcp", "main"):
        logging.getLogger(name).setLevel(logging.WARNING)

    try:
        baseline = read_baseline(args)
        report, current = asyncio.run(run_scan(args, baseline))
    except ScanError as e:
        # The raw URL can carry a credential in its query string; report the sanitized one.
        msg = str(e).replace(args.url, scanner.sanitize_url_for_report(args.url))
        print(f"mcp-tester scan: error: {msg}", file=stderr)
        return EXIT_ERROR

    failing = failing_findings(report, args.fail_on, args.update_baseline)
    try:
        write_outputs(args, report, stdout)
        if args.update_baseline:
            with open(args.baseline, "w", encoding="utf-8") as f:
                f.write(scanner.dump_baseline(current))
    except OSError as e:
        print(f"mcp-tester scan: error: could not write a file: {e}", file=stderr)
        return EXIT_ERROR
    if not args.quiet:
        print(summary(report, failing, args.fail_on, args.update_baseline), file=stderr)
    return EXIT_FINDINGS if failing else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
