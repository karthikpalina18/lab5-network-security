import argparse
import json
import os
import smtplib
import socket
import socketserver
import time
from collections import deque
from datetime import datetime, timezone
from email.message import EmailMessage
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4

EVENT_INDEX = "lab5-events"
ALERT_INDEX = "lab5-alerts"
ES = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")

BURSTS = {
    "ssh_failure": ("SSH-01", "Repeated SSH login failures", "high", 5, None),
    "firewall_deny": ("NET-01", "Denied traffic to multiple ports", "medium", 6, "destination_port"),
    "http_denied": ("WEB-01", "Denied requests across multiple paths", "medium", 5, "path"),
}
SINGLE = {
    "privileged_account_added": ("IAM-01", "Unapproved privileged account change", "high"),
    "protected_file_changed": ("FIM-01", "Unapproved protected file change", "high"),
}
PROPERTIES = {"@timestamp": {"type": "date"}, "source_ip": {"type": "ip"},
              "destination_ip": {"type": "ip"}, "destination_port": {"type": "integer"},
              "evidence_count": {"type": "integer"}}
PROPERTIES.update({name: {"type": "keyword"} for name in (
    "run_id", "event_id", "kind", "sensor", "path", "account", "rule_id", "title", "severity", "evidence_ids"
)})


def timestamp():
    return datetime.now(timezone.utc).isoformat()


class Detector:
    def __init__(self):
        self.recent = deque()

    def detect(self, event, now):
        while self.recent and now - self.recent[0][0] >= 60:
            self.recent.popleft()
        kind = event["kind"]
        if kind in SINGLE and event.get("approved") is False:
            rule_id, title, severity = SINGLE[kind]
            evidence = [event]
        elif kind in BURSTS:
            rule_id, title, severity, threshold, distinct = BURSTS[kind]
            key = tuple(event[k] for k in ("run_id", "kind", "source_ip", "destination_ip"))
            matches = [old for _, group, old in self.recent if group == key]
            self.recent.append((now, key, event))
            before = len({old[distinct] for old in matches}) if distinct else len(matches)
            evidence = matches + [event]
            after = len({old[distinct] for old in evidence}) if distinct else len(evidence)
            if not before < threshold <= after:
                return None
        else:
            return None
        alert = dict(event)
        alert.update(rule_id=rule_id, title=title, severity=severity,
                     evidence_count=len(evidence), evidence_ids=[row["event_id"] for row in evidence])
        return alert


def elastic(method, path, payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    request = Request(ES + path, data=body, method=method, headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=5) as response:
        return None if method == "HEAD" else json.load(response)


def notify(alert):
    mail = EmailMessage()
    mail["From"] = "ids@lab.invalid"
    mail["To"] = "admin@lab.invalid"
    mail["Subject"] = f"[{alert['severity']}] {alert['rule_id']} {alert['title']}"
    mail.set_content(
        f"UTC: {alert['@timestamp']}\nRun: {alert['run_id']}\n"
        f"Source: {alert['source_ip']}\nDestination: {alert['destination_ip']}\n"
        f"Evidence IDs: {', '.join(alert['evidence_ids'])}\n"
        "Open Kibana and filter by run_id and rule_id. Review the raw evidence "
        "and validate the activity with the system owner."
    )
    with smtplib.SMTP(os.getenv("SMTP_HOST", "localhost"), 1025, timeout=5) as smtp:
        smtp.send_message(mail)


def serve():
    for attempt in range(90):
        try:
            for index in (EVENT_INDEX, ALERT_INDEX):
                try:
                    elastic("HEAD", f"/{index}")
                except HTTPError as exc:
                    if exc.code != 404:
                        raise
                    elastic("PUT", f"/{index}", {"mappings": {"properties": PROPERTIES}})
            break
        except (OSError, URLError):
            if attempt == 89:
                raise
            time.sleep(2)
    detector = Detector()
    lock = Lock()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            while line := self.rfile.readline(65537):
                if len(line) > 65536:
                    return
                try:
                    event = json.loads(line)
                    with lock:
                        event["@timestamp"] = timestamp()
                        elastic("POST", f"/{EVENT_INDEX}/_doc", event)
                        alert = detector.detect(event, time.monotonic())
                        if alert:
                            elastic("POST", f"/{ALERT_INDEX}/_doc", alert)
                    if alert:
                        print(f"Alert {alert['rule_id']} for {alert['run_id']}", flush=True)
                        notify(alert)
                except (ValueError, KeyError, TypeError, OSError, smtplib.SMTPException) as exc:
                    print(f"Processing error: {exc}", flush=True)

    with socketserver.ThreadingTCPServer(("0.0.0.0", 5515), Handler) as server:
        print("IDS listening on TCP 5515", flush=True)
        server.serve_forever()


def fixtures(run):
    def event(kind, sensor, source, **details):
        return dict(run_id=run, event_id=uuid4().hex, kind=kind, sensor=sensor,
                    source_ip=f"192.0.2.{source}", destination_ip="198.51.100.20", **details)

    yield event("ssh_failure", "sshd", 99, account="operator")
    yield event("privileged_account_added", "identity-audit", 99, account="approved-test", approved=True)
    yield event("protected_file_changed", "file-integrity", 99, path="/etc/sudoers", approved=True)
    for _ in range(6):
        yield event("firewall_deny", "firewall", 99, destination_port=443)
    for _ in range(5):
        yield event("http_denied", "reverse-proxy", 99, path="/restricted")
    for _ in range(6):
        yield event("ssh_failure", "sshd", 10, account="operator")
    for port in (21, 22, 25, 53, 80, 443):
        yield event("firewall_deny", "firewall", 11, destination_port=port)
    for path in ("/restricted/a", "/restricted/b", "/restricted/c", "/restricted/d", "/restricted/e"):
        yield event("http_denied", "reverse-proxy", 12, path=path)
    yield event("privileged_account_added", "identity-audit", 13, account="unexpected-test", approved=False)
    yield event("protected_file_changed", "file-integrity", 14, path="/etc/sudoers", approved=False)


def self_test():
    rows = list(fixtures("self-test"))
    detector = Detector()
    alerts = [alert for i, row in enumerate(rows) if (alert := detector.detect(row, i))]
    expected = {"SSH-01": 5, "NET-01": 6, "WEB-01": 5, "IAM-01": 1, "FIM-01": 1}
    assert len(alerts) == len(expected)
    assert {alert["rule_id"]: alert["evidence_count"] for alert in alerts} == expected
    assert all(alert["source_ip"] != "192.0.2.99" for alert in alerts)
    ssh = [row for row in rows if row["kind"] == "ssh_failure" and row["source_ip"] == "192.0.2.10"]
    detector = Detector()
    assert all(detector.detect(row, i * 60) is None for i, row in enumerate(ssh))
    print(f"PASS | {len(rows)} fixture events | {len(alerts)} alerts | zero control alerts")
    for alert in alerts:
        print(f"{alert['rule_id']} | {alert['severity']} | {alert['source_ip']} | "
              f"{alert['evidence_count']} evidence event(s)")
    print("PASS | 60-second expiration boundary")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("serve", "replay", "test"))
    args = parser.parse_args()
    if args.command == "serve":
        serve()
    elif args.command == "test":
        self_test()
    else:
        run = uuid4().hex
        rows = list(fixtures(run))
        with socket.create_connection(("127.0.0.1", 5514), timeout=5) as connection:
            for row in rows:
                connection.sendall(json.dumps(row).encode() + b"\n")
        print(f"Sent {len(rows)} events to syslog-ng. Kibana run_id: {run}")


if __name__ == "__main__":
    main()

