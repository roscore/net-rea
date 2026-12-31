"""net-rea v0.1 | offline only."""
from pathlib import Path

from .capture import Scope, records
from .formats import MAX_CAPTURE, Reject
from .generate import STUB, render, preview
from .infer import infer, read_object
from .labels import load_labels, match
from .passive import announcements


def analyze(capture, labels, scope, out, window_ms=200, *, passive=False):
    """Write redacted findings and a pure driver. Rejects leave a disabled stub."""
    capture, labels, out = map(Path, (capture, labels, out))
    out.mkdir(exist_ok=True, parents=True)
    driver, report = out / "driver.py", out / "report.md"
    draft = preview(scope)
    for target in (driver, report, *(out / path for path in draft)):
        if not target.resolve().is_relative_to(out.resolve()):
            raise Reject("unsafe output path")
        if target.is_symlink() or (target.exists() and
                (target.samefile(capture) or target.samefile(labels) or target.stat().st_nlink > 1)):
            raise Reject("unsafe output path")
    driver.write_text(STUB, encoding="utf8")
    for path, text in draft.items():
        (out / path).parent.mkdir(exist_ok=True, parents=True)
        (out / path).write_text(text, encoding="utf8")
    notes = []
    header = ("# net-rea v0.1 | offline analysis\n\n"
              "Known unauthenticated plaintext declared by operator. "
              "Candidate models only. No device validation.\n\n")
    try:
        actions = load_labels(labels)
        with capture.open("rb") as f:
            data = f.read(MAX_CAPTURE+1)
        selected = []
        for p in records(data, scope):
            if scope.format != "binary":
                read_object(p, scope.keys)
            if len(selected) >= 4096:
                raise Reject("selected record limit", p.frames)
            selected.append(p)
        rows = match(actions, selected, window_ms, notes)
        layout = infer(rows, scope, notes)
        if passive:
            notes.extend(announcements(data, scope.dst))
        source = render(scope, layout)
    except Reject as error:
        notes.append(str(error))
        report.write_text(header+"## Rejected | encoder disabled\n\n- " +
                          "\n- ".join(notes)+"\n", encoding="utf8")
        raise
    report.write_text(header+"## Supported candidate | simulation only\n\n- " +
                      "\n- ".join(notes)+"\n", encoding="utf8")
    for path, text in preview(scope, layout).items():
        (out / path).write_text(text, encoding="utf8")
    driver.write_text(source, encoding="utf8")
    return layout
