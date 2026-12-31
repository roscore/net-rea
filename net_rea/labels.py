"""Exact, forward-only matching with no nearest-neighbour tie breaking."""
import csv
from fractions import Fraction
from io import StringIO
import json
import re

from .capture import public_name
from .formats import Reject, cite
from .infer import unique

COLUMNS = {"timestamp", "action", "value"}


def load_labels(path):
    with path.open("rb") as f:
        raw = f.read(131073)
    if len(raw) > 131072:
        raise Reject("label file too large")
    try:
        text = raw.decode("utf-8-sig")
        if path.suffix.lower() == ".csv":
            reader = csv.DictReader(StringIO(text, newline=""), strict=True)
            if len(reader.fieldnames or []) != 3 or set(reader.fieldnames) != COLUMNS:
                raise ValueError
            items = list(reader)
        elif path.suffix.lower() == ".json":
            items = json.loads(text, parse_float=str, object_pairs_hook=unique)
        else:
            raise ValueError
        if type(items) is not list or not 1 <= len(items) <= 256:
            raise ValueError
        result = []
        for i, row in enumerate(items, 1):
            if type(row) is not dict or set(row) != COLUMNS:
                raise ValueError
            stamp, action, value = str(row["timestamp"]), row["action"], str(row["value"])
            if (not public_name(action) or not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,9})?", stamp)
                    or not re.fullmatch(r"-?[0-9]{1,9}", value)):
                raise ValueError
            result.append((Fraction(stamp), i, action, int(value)))
        return sorted(result)
    except (ValueError, csv.Error, RecursionError):
        raise Reject("invalid label file or unsupported action") from None


def match(labels, packets, window_ms, notes):
    if type(window_ms) is not int or not 1 <= window_ms <= 5000:
        raise Reject("window must be 1 to 5000 ms")
    window = Fraction(window_ms, 1000)
    observations = []
    used = set()
    for t, i, action, x in labels:
        candidates = [(j,p) for j,p in enumerate(packets) if t <= p.time <= t+window]
        if not candidates:
            before = [p for p in packets if p.time < t]
            after = [p for p in packets if p.time > t+window]
            neighbors = before[-1:] + after[:1]
            raise Reject(f"label {i} has no forward match (adjacent frames)",
                         [n for p in neighbors for n in p.frames])
        if len(candidates) > 1:
            raise Reject(f"ambiguous forward match for label {i}",
                         [n for _,p in candidates for n in p.frames])
        j,p = candidates[0]
        if j in used:
            raise Reject(f"label {i} reuses an observation", p.frames)
        used.add(j)
        observations.append((action, x, p))
        notes.append(f"Label {i} matched {cite(p.frames)}")
    extra = [n for j,p in enumerate(packets) if j not in used for n in p.frames]
    if extra:
        notes.append(f"Outside label windows, ignored {cite(extra)}")
    return observations
