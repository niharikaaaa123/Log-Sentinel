import argparse
from html import escape
from pathlib import Path

from .detector import detect_ssh, detect_web

ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}


def html_report(alerts):
    rows = "".join(
        f"<tr><td class='{a.severity}'>{a.severity}</td><td>{escape(a.rule)}</td>"
        f"<td>{escape(a.ip)}</td><td>{escape(a.detail)}</td></tr>" for a in alerts)
    return (
        "<!doctype html><meta charset='utf-8'><title>Log Sentinel report</title>"
        "<style>body{font-family:sans-serif;margin:2rem}table{border-collapse:collapse}"
        "td,th{border:1px solid #ccc;padding:8px;text-align:left}"
        ".CRITICAL{color:#b00020;font-weight:bold}.HIGH{color:#d35400}"
        ".MEDIUM{color:#8a6d00}</style>"
        f"<h1>Log Sentinel report</h1><p>{len(alerts)} alerts</p><table>"
        "<tr><th>Severity</th><th>Rule</th><th>Source IP</th><th>Detail</th></tr>"
        f"{rows}</table>")


def main():
    parser = argparse.ArgumentParser(prog="sentinel", description="Detect attacks in logs")
    parser.add_argument("--ssh", type=Path, help="SSH auth log")
    parser.add_argument("--web", type=Path, help="web access log")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--report", type=Path, help="write an HTML report here")
    args = parser.parse_args()
    if not (args.ssh or args.web):
        parser.error("give --ssh and/or --web")

    alerts = []
    if args.ssh:
        alerts += detect_ssh(args.ssh.read_text(errors="replace").splitlines(), args.threshold)
    if args.web:
        alerts += detect_web(args.web.read_text(errors="replace").splitlines())
    alerts.sort(key=lambda a: ORDER[a.severity])

    for a in alerts:
        print(f"[{a.severity}] {a.rule} | {a.ip} | {a.detail}")
    print(f"{len(alerts)} alerts")
    if args.report:
        args.report.write_text(html_report(alerts), encoding="utf-8")


if __name__ == "__main__":
    main()
