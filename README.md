<p align="center">
  <img src="docs/banner.svg" alt="Honeyfile — Dispersal Wolves" width="100%">
</p>

# Honeyfile

**A small tripwire for files that should stay untouched.**

Creates and watches canary files for modification, movement, or deletion and can send generic webhook events.

## Start

```console
python src/honeyfile.py create ./important-record.txt
python src/honeyfile.py watch ./important-record.txt
```

`status --format json` prints one JSON document for scripts and Pack Sentinel. It carries a `schema` of `dispersal-wolves/honeyfile-status/v1` and a `findings` list, one entry per event with `event`, `severity`, `target`, and `message`. The exit code is 0 when the canary is intact, 1 when it changed, and 2 on error. Events printed by `watch` carry the same `findings` list.

```console
python src/honeyfile.py status ./important-record.txt --format json
```

For a global `honeyfile` command, run `python -m pip install .`.

Run the command with `--help` for every option. The tool works locally, collects no telemetry, and supports machine-readable output where applicable.

## Principles

- **Local first.** Host data stays on the host unless you explicitly configure a webhook.
- **Safe by default.** Inspection is read-only and mutation requires a deliberate command.
- **Small contract.** The tool solves one defensive job and reports its limits plainly.
- **Scriptable.** Stable exit codes and structured output make automation practical.

## Platform

The initial release targets Linux. Portable behavior is also tested on Windows where the underlying operating-system facilities allow it. See [the threat model](docs/threat-model.md) for trust boundaries and non-goals.

## Development

This repository uses **Python** and the standard library only. Version 0.1 detects replacement, content changes, metadata changes, and deletion. Read-access detection is not claimed on platforms that cannot provide it reliably.

```console
python -m compileall -q src
python -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) © Dispersal Wolves.
