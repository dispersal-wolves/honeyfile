"""Create and monitor local canary files."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(path: Path) -> dict[str, object]:
    try:
        info = path.stat()
        digest = hash_file(path)
    except FileNotFoundError:  # deleted before or while it was read
        return {"exists": False}
    return {
        "exists": True,
        "sha256": digest,
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "file_id": f"{info.st_dev}:{info.st_ino}",
    }


def compare(expected: dict[str, object], actual: dict[str, object]) -> list[str]:
    if expected.get("exists") and not actual.get("exists"):
        return ["deleted"]
    if not expected.get("exists") and actual.get("exists"):
        return ["created"]
    if not actual.get("exists"):
        return []
    events = []
    if expected.get("file_id") != actual.get("file_id"):
        events.append("replaced")
    if expected.get("sha256") != actual.get("sha256"):
        events.append("content_changed")
    elif expected.get("mtime_ns") != actual.get("mtime_ns"):
        events.append("metadata_changed")
    return events


EVENT_DETAILS = {
    "deleted": ("critical", "The canary file was deleted or moved away."),
    "created": ("high", "A file now exists where the baseline recorded none."),
    "replaced": ("critical", "The canary file was replaced by a different file."),
    "content_changed": ("critical", "The canary file's content changed."),
    "metadata_changed": ("high", "The canary file's modification time changed without a content change."),
}


def findings_for(target: Path, events: list[str]) -> list[dict[str, str]]:
    """Describe each event in the finding shape the other pack tools emit."""
    findings = []
    for event in events:
        severity, message = EVENT_DETAILS.get(event, ("high", f"The canary file reported {event}."))
        findings.append({"event": event, "severity": severity, "target": target.name, "message": message})
    return findings


def default_state(path: Path) -> Path:
    return path.with_name(path.name + ".dw-honey.json")


def write_state(path: Path, target: Path) -> None:
    data = {
        "schema": "dispersal-wolves/honeyfile/v1",
        "target": target.name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expected": snapshot(target),
    }
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def read_state(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


def send_webhook(url: str, event: dict[str, object], allow_http: bool) -> None:
    if not url.startswith("https://") and not (allow_http and url.startswith("http://")):
        raise ValueError("webhooks require HTTPS; use --allow-http only on trusted local networks")
    request = urllib.request.Request(
        url,
        data=json.dumps(event).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "dispersal-honeyfile/0.1"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status >= 400:
            raise RuntimeError(f"webhook returned HTTP {response.status}")


def command_create(args: argparse.Namespace) -> int:
    if args.target.exists() and not args.force:
        print(f"Refusing to overwrite existing file: {args.target}", file=sys.stderr)
        return 2
    args.target.parent.mkdir(parents=True, exist_ok=True)
    marker = secrets.token_hex(16)
    content = args.content if args.content is not None else f"Dispersal Wolves canary {marker}\n"
    args.target.write_text(content, encoding="utf-8", newline="\n")
    state_path = args.state or default_state(args.target)
    write_state(state_path, args.target)
    print(f"Created canary: {args.target}\nState: {state_path}")
    return 0


def inspect(target: Path, state_path: Path) -> tuple[list[str], dict[str, object]]:
    state = read_state(state_path)
    actual = snapshot(target)
    return compare(state["expected"], actual), actual


def command_status(args: argparse.Namespace) -> int:
    state_path = args.state or default_state(args.target)
    try:
        events, actual = inspect(args.target, state_path)
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"Cannot read canary state: {exc}", file=sys.stderr)
        return 2
    report = {
        "schema": "dispersal-wolves/honeyfile-status/v1",
        "target": str(args.target),
        "status": "changed" if events else "intact",
        "summary": {"events": len(events)},
        "findings": findings_for(args.target, events),
        "events": events,
        "actual": actual,
    }
    print(json.dumps(report, indent=2) if args.format == "json" else f"{report['status'].upper()}: {args.target}" + (f" ({', '.join(events)})" if events else ""))
    return 1 if events else 0


def command_watch(args: argparse.Namespace) -> int:
    state_path = args.state or default_state(args.target)
    # Read the baseline once: re-reading it every poll would let anyone who
    # rewrites the canary and its state file together go unnoticed.
    try:
        expected = read_state(state_path)["expected"]
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"Cannot read canary state: {exc}", file=sys.stderr)
        return 2
    last_events: tuple[str, ...] = ()
    last_error = ""
    print(f"Watching {args.target}; press Ctrl+C to stop.")
    try:
        while True:
            try:
                actual = snapshot(args.target)
            except OSError as exc:  # a read failure must not stop monitoring
                if str(exc) != last_error:
                    print(f"Cannot inspect canary: {exc}", file=sys.stderr, flush=True)
                last_error = str(exc)
                time.sleep(args.interval)
                continue
            last_error = ""
            events = compare(expected, actual)
            signature = tuple(events)
            if events and signature != last_events:
                event = {
                    "schema": "dispersal-wolves/honeyfile-event/v1",
                    "time": datetime.now(timezone.utc).isoformat(),
                    "target": args.target.name,
                    "events": events,
                    "findings": findings_for(args.target, events),
                    "actual": actual,
                }
                print(json.dumps(event), flush=True)
                if args.webhook:
                    try:
                        send_webhook(args.webhook, event, args.allow_http)
                    except Exception as exc:  # delivery failure must not stop monitoring
                        print(f"Webhook delivery failed: {exc}", file=sys.stderr)
            last_events = signature
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    state_help = "baseline state file (default: <target>.dw-honey.json next to the target)"
    create = sub.add_parser("create", help="write a new canary file and record its baseline")
    create.add_argument("target", type=Path, help="canary file to create")
    create.add_argument("--state", type=Path, help=state_help)
    create.add_argument("--content", help="text to write instead of a random canary marker")
    create.add_argument("--force", action="store_true", help="overwrite the target if it already exists")
    create.set_defaults(func=command_create)
    status = sub.add_parser("status", help="check a canary once against its baseline (exit 0 intact, 1 changed, 2 error)")
    status.add_argument("target", type=Path, help="canary file to check")
    status.add_argument("--state", type=Path, help=state_help)
    status.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")
    status.set_defaults(func=command_status)
    watch = sub.add_parser("watch", help="poll a canary and print a JSON event whenever its changes differ")
    watch.add_argument("target", type=Path, help="canary file to watch")
    watch.add_argument("--state", type=Path, help=state_help)
    watch.add_argument("--interval", type=float, default=2.0, help="seconds between checks (default: 2.0)")
    watch.add_argument("--webhook", help="HTTPS URL that receives each event as a JSON POST")
    watch.add_argument("--allow-http", action="store_true", help="also allow plain http:// webhooks; use only on trusted local networks")
    watch.set_defaults(func=command_watch)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
