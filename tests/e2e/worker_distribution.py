#!/usr/bin/env python3
"""Validate nginx worker ownership for replay probe connections.

The stream access log is configured as ``$pid $remote_port``.  This helper
joins those records with the source ports printed by replay_probe.py and the
upstream source port captured by tcp_relay.py.  It deliberately fails closed
on malformed, missing, duplicate, or out-of-date evidence.
"""
import argparse
import json
import re
import sys


class ValidationError(Exception):
    """Evidence is incomplete or does not satisfy the scenario contract."""


def is_integer(value):
    """JSON booleans are not valid numeric evidence."""
    return isinstance(value, int) and not isinstance(value, bool)


def parse_access_log(path, relevant_ports):
    """Return relevant source-port -> worker-PID lists.

    The per-run nginx log remains open across traffic and reload generations,
    so records for unrelated source ports may belong to exited workers and are
    intentionally ignored.  Every line is still syntax-checked; a record for
    a recording/probe port remains authoritative and is retained verbatim so
    stale, duplicate, or non-live ownership cannot be hidden.
    """
    if not relevant_ports:
        raise ValidationError("no relevant source ports were supplied")
    by_port = {}
    with open(path, "r", encoding="ascii") as stream:
        for line_no, raw in enumerate(stream, 1):
            line = raw.rstrip("\r\n")
            match = re.fullmatch(r"[ \t]*([0-9]+)[ \t]+([0-9]+)[ \t]*", line)
            if match is None:
                raise ValidationError(
                    f"access log line {line_no} is not '<pid> <remote_port>'"
                )
            pid = int(match.group(1))
            port = int(match.group(2))
            if pid <= 0 or port <= 0 or port > 65535:
                raise ValidationError(
                    f"access log line {line_no} has invalid pid/port"
                )
            if port in relevant_ports:
                by_port.setdefault(port, []).append(pid)
    if not by_port:
        raise ValidationError("access log has no records for relevant source ports")
    return by_port


def parse_relay_counts(path):
    try:
        with open(path, "r", encoding="ascii") as stream:
            data = json.load(stream)
    except (OSError, ValueError) as exc:
        raise ValidationError(f"cannot read relay counts: {exc}") from exc

    if not isinstance(data, dict):
        raise ValidationError("relay counts JSON is not an object")
    dump_id = data.get("dump_conn_id")
    dump_port = data.get("dump_upstream_source_port")
    if not is_integer(dump_id) or dump_id <= 0:
        raise ValidationError("relay counts have no data-bearing dump_conn_id")
    if not is_integer(dump_port) or not 1 <= dump_port <= 65535:
        raise ValidationError("relay counts have no valid dump upstream source port")

    connections = data.get("connections")
    if not isinstance(connections, dict):
        raise ValidationError("relay counts have no connection metadata")
    connection = connections.get(str(dump_id))
    if not isinstance(connection, dict):
        raise ValidationError("dump connection metadata is missing")
    recorded_port = connection.get("upstream_source_port")
    if (not is_integer(recorded_port) or
            not 1 <= recorded_port <= 65535):
        raise ValidationError("connection metadata has an invalid source port")
    if recorded_port != dump_port:
        raise ValidationError("dump source port disagrees with connection metadata")
    return dump_port


def parse_probes(path, expected):
    rows = []
    indices = set()
    ports = set()
    with open(path, "r", encoding="ascii") as stream:
        for line_no, raw in enumerate(stream, 1):
            fields = raw.rstrip("\r\n").split("\t")
            if len(fields) != 3:
                raise ValidationError(f"probe record line {line_no} is malformed")
            if not re.fullmatch(r"[1-9][0-9]*", fields[0]):
                raise ValidationError(f"probe record line {line_no} has bad index")
            index = int(fields[0])
            if index < 1 or index > expected or index in indices:
                raise ValidationError(f"probe record line {line_no} has duplicate/bad index")
            indices.add(index)
            status = fields[1]
            if status == "ERROR":
                raise ValidationError(f"probe {index} reported an execution error")
            if status != "0":
                raise ValidationError(f"probe {index} returned {status}, expected 0")
            if not re.fullmatch(r"[0-9]+", fields[2]):
                raise ValidationError(f"probe {index} has no numeric source port")
            port = int(fields[2])
            if not 1 <= port <= 65535:
                raise ValidationError(f"probe {index} has invalid source port")
            if port in ports:
                raise ValidationError(f"probe source port {port} is duplicated")
            ports.add(port)
            rows.append((index, port))
    if len(rows) != expected or indices != set(range(1, expected + 1)):
        raise ValidationError(f"expected exactly {expected} indexed probe records")
    return [port for _, port in sorted(rows)]


def validate(access_log, relay_counts, probes, workers, expected, minimum_cross):
    if not workers:
        raise ValidationError("no live nginx workers were supplied")
    live_workers = set(workers)
    if any(pid <= 0 for pid in live_workers):
        raise ValidationError("live worker PID is invalid")

    recording_port = parse_relay_counts(relay_counts)
    probe_ports = parse_probes(probes, expected)
    relevant_ports = set(probe_ports)
    relevant_ports.add(recording_port)
    access = parse_access_log(access_log, relevant_ports)
    unknown_access_workers = sorted({
        pid for owners in access.values() for pid in owners
        if pid not in live_workers
    })
    if unknown_access_workers:
        raise ValidationError(
            "access log contains non-live worker PID(s): "
            + ",".join(str(pid) for pid in unknown_access_workers)
        )
    if recording_port in probe_ports:
        raise ValidationError("recording source port was reused by a replay probe")

    recording_workers = access.get(recording_port, [])
    if len(recording_workers) != 1:
        raise ValidationError(
            f"recording source port {recording_port} maps to "
            f"{len(recording_workers)} access-log records"
        )
    recording_worker = recording_workers[0]
    if recording_worker not in live_workers:
        raise ValidationError("recording connection maps to a non-live worker")

    probe_workers = []
    for port in probe_ports:
        owners = access.get(port, [])
        if len(owners) != 1:
            raise ValidationError(
                f"probe source port {port} maps to {len(owners)} access-log records"
            )
        worker = owners[0]
        if worker not in live_workers:
            raise ValidationError(
                f"probe source port {port} maps to non-live worker {worker}"
            )
        probe_workers.append(worker)

    observed = set(probe_workers)
    missing = sorted(live_workers - observed)
    if missing:
        raise ValidationError(
            "live workers handled no replay probe: "
            + ",".join(str(pid) for pid in missing)
        )
    cross_worker = sum(worker != recording_worker for worker in probe_workers)
    if cross_worker < minimum_cross:
        raise ValidationError(
            f"only {cross_worker} probes crossed recording worker; "
            f"need at least {minimum_cross}"
        )

    print(
        "worker-distribution PASS "
        f"probes={len(probe_ports)} "
        f"live_workers={','.join(str(pid) for pid in sorted(live_workers))} "
        f"recording_port={recording_port} recording_worker={recording_worker} "
        f"cross_worker={cross_worker} unique_source_ports={len(set(probe_ports))}"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--access-log", required=True)
    parser.add_argument("--relay-counts", required=True)
    parser.add_argument("--probes", required=True)
    parser.add_argument("--workers", required=True,
                        help="space-separated live nginx worker PIDs")
    parser.add_argument("--expected-probes", type=int, default=30)
    parser.add_argument("--min-cross-worker", type=int, default=5)
    args = parser.parse_args()
    if args.expected_probes <= 0 or args.min_cross_worker < 0:
        parser.error("probe and cross-worker bounds are invalid")
    try:
        workers = [int(value) for value in args.workers.split()]
        validate(args.access_log, args.relay_counts, args.probes, workers,
                 args.expected_probes, args.min_cross_worker)
    except (OSError, ValueError, ValidationError) as exc:
        print(f"worker-distribution FAIL: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
