"""Small exact hypothesis space. Only complete, unambiguous layouts can encode."""
from dataclasses import dataclass
from fractions import Fraction
import json

from .checks import checks
from .formats import Reject, cite


@dataclass(frozen=True)
class Model:
    kind: str
    params: tuple

    def predict(self, value):
        if self.kind == "linear":
            m, k = self.params
            result = m*value+k
            if result.denominator != 1:
                raise ValueError("non-integral prediction")
            return int(result)
        table = dict(self.params)
        if value not in table:
            raise ValueError("unseen lookup value")
        return table[value]


def sequence(ys):
    return len(ys) >= 4 and all((b-a) % 256 == 1 for a,b in zip(ys,ys[1:]))


def counter_like(ys):
    steps = [b-a for a,b in zip(ys,ys[1:])]
    return (all(d >= 0 for d in steps) or all(d <= 0 for d in steps)
            or len({d % 256 for d in steps}) == 1)


def fit(pairs, kind):
    if kind == "linear":
        if len({x for x,_ in pairs}) < 4:
            return None
        a,b = pairs[0]
        c,d = next((x,y) for x,y in pairs if x != a)
        slope = Fraction(d-b, c-a)
        intercept = b-slope*a
        if slope and all(slope*x+intercept == y for x,y in pairs):
            return Model(kind, (slope, intercept))
    else:
        table = dict(pairs)
        if (len(table) >= 3 and len(set(table.values())) == len(table)
                and all(table[x] == y for x,y in pairs)):
            return Model(kind, tuple(sorted(table.items())))


def mapping(xs, ys):
    if len(xs) != len(ys) or len(set(xs)) < 3 or counter_like(ys):
        return None
    pairs = list(zip(xs,ys))
    accepted = []
    for kind in ("linear", "lookup"):
        if kind == "linear" and len(set(xs)) < 5:
            continue
        full = fit(pairs, kind)
        if full is None:
            continue
        for i, (x,y) in enumerate(pairs):
            fold = fit(pairs[:i]+pairs[i+1:], kind)
            if fold is None:
                break
            try:
                if fold.predict(x) != y:
                    break
            except ValueError:
                break
        else:
            accepted.append(full)
    if len(accepted) == 2:
        # Both agree only on observed inputs. Never extrapolate through a tie.
        return Model("agreement", tuple(sorted(dict(pairs).items())))
    return accepted[0] if accepted else None


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def read_object(record, keys):
    try:
        obj = json.loads(record.body.decode("utf8"), object_pairs_hook=unique)
        if (type(obj) is dict and set(obj) == set(keys)
                and all(type(v) is int and 0 <= v <= 255 for v in obj.values())):
            return tuple(obj[k] for k in keys)
    except (ValueError, RecursionError):
        pass
    raise Reject("excluded or invalid JSON schema", record.frames)


def binary_layout(rows, scope, refs, notes):
    prefix = scope.prefix
    bodies = [p.body for p in rows]
    width = len(bodies[0])
    for p in rows:
        if len(p.body) != width or width > 64 or not p.body.startswith(prefix):
            raise Reject("length or declared public prefix mismatch", p.frames)
    changing = [str(i) for i,col in enumerate(zip(*bodies)) if len(set(col)) > 1]
    notes.append(f"Changing byte offsets (zero-based) {', '.join(changing) or 'none'} {cite(refs)}")
    if scope.no_checksum:
        notes.append(f"No application trailer declared by operator {cite(refs)}")
        return None, [b[len(prefix):] for b in bodies]
    hits = []
    for name, compute in checks().items():
        size = len(compute(b""))
        if width <= size+len(prefix):
            continue
        bad = [p for p in rows if compute(p.body[:-size]) != p.body[-size:]]
        if not bad:
            hits.append((name, size))
        elif len(bad) == 1:
            notes.append(f"{name} rejected by {cite(bad[0].frames)}")
    if len(hits) > 1:
        raise Reject("tied trailer hypotheses " + ", ".join(h[0] for h in hits), refs)
    if not hits:
        raise Reject("no supported application checksum fits every observation", refs)
    name, size = hits[0]
    notes.append(f"Trailer candidate {name} over preceding bytes {cite(refs)}")
    return name, [b[len(prefix):-size] for b in bodies]


@dataclass
class Layout:
    action: str
    lower: int
    upper: int
    model: Model
    field: int
    counter: int | None
    trailer: str | None
    observations: int
    frame_count: int


def infer(rows, scope, notes):
    action = rows[0][0]
    xs = [x for _,x,_ in rows]
    records = [p for _,_,p in rows]
    refs = tuple(n for p in records for n in p.frames)
    if len({a for a,_,_ in rows}) != 1:
        raise Reject("multiple action layouts unsupported", refs)
    if len(set(xs)) < 3 or len(xs) < 5:
        raise Reject("insufficient distinct labels or observations", refs)
    if scope.format == "binary":
        trailer, matrix = binary_layout(records, scope, refs, notes)
    else:
        if scope.format == "http":
            notes.append(f"HTTP extraction and encoder cover JSON bodies only {cite(refs)}")
        trailer = None
        matrix = [read_object(p, scope.keys) for p in records]
    counters, fields, unresolved = [], [], []
    for index, ys in enumerate(zip(*matrix)):
        tag = (f"byte {index+len(scope.prefix)}" if scope.format == "binary"
               else f"JSON key #{index+1}")
        if sequence(ys):
            text = "changing, application sequence candidate (+1 modulo 256)"
            counters.append(index)
        elif len(set(ys)) == 1:
            text = "unexplained constant, no replay"
            unresolved.append(index)
        elif counter_like(ys):
            text = "changing, possible counter or trend, excluded from mapping"
            unresolved.append(index)
        elif model := mapping(xs, ys):
            desc = ("linear and lookup tie, observed inputs only"
                    if model.kind == "agreement" else model.kind)
            text = f"changing, {desc}, leave-one-out {len(xs)}/{len(xs)}"
            fields.append((index, model))
        else:
            text = "changing, no mapping passed all leave-one-out folds"
            unresolved.append(index)
        notes.append(f"{tag} — {text} {cite(refs)}")
    if len(fields) > 1 or len(counters) > 1:
        raise Reject("ambiguous field hypotheses", refs)
    if unresolved or not fields:
        raise Reject("unsupported or unresolved field layout", refs)
    field, model = fields[0]
    return Layout(action, min(xs), max(xs), model, field,
                  counters[0] if counters else None, trailer, len(rows), len(set(refs)))
