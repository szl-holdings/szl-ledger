import json
import os

from .schema import GENESIS_PREV, LedgerError, make_record, strict_json_loads, validate_record


def _dump(record):
    return json.dumps(record, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _read_lines(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", newline="") as f:
            raw = f.read()
    except (UnicodeError, OSError) as exc:
        raise LedgerError("ledger unreadable or not UTF-8") from exc
    # A missing final newline cannot be safely appended to. Existing CRLF
    # ledgers are read normally; new records use a portable literal LF.
    if raw and not raw.endswith("\n"):
        raise LedgerError("ledger missing final line terminator")
    lines = raw.split("\n")[:-1]
    if any(not line.strip() for line in lines):
        raise LedgerError("blank record line")
    return lines


def read_events(path):
    """Read and fully validate a ledger file. Fails closed."""
    out = []
    for i, line in enumerate(_read_lines(path)):
        try:
            record = strict_json_loads(line)
        except ValueError as e:
            raise LedgerError("line %d: invalid JSON: %s" % (i + 1, e))
        prev = None if i == 0 else out[-1]["record_sha256"]
        validate_record(record, prev=prev)
        if i == 0 and record["prev_sha256"] != GENESIS_PREV:
            raise LedgerError("first record is not genesis")
        out.append(record)
    return out


def append_event(path, type_, id_, ts, payload):
    """Append one event. The existing chain must validate first (fail closed)."""
    records = read_events(path)
    prev = records[-1]["record_sha256"] if records else GENESIS_PREV
    record = make_record(type_, id_, ts, prev, payload)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(_dump(record) + chr(10))
    return record


def verify_chain(path):
    """Full-chain verification. Returns (ok, problems)."""
    try:
        if not read_events(path):
            return False, ["ledger is missing or contains no records"]
        return True, []
    except LedgerError as e:
        return False, [str(e)]
