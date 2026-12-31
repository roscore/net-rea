"""Command line entry point. All inputs and outputs are local files."""
import argparse
from pathlib import Path
import sys

from . import Scope, analyze
from .examples import fixture
from .formats import Reject
from .simulator import verify


def demo(device, out):
    capture, labels, scope = fixture(out, device)
    layout = analyze(capture, labels, scope, out)
    path = out / "driver.py"
    namespace = {}
    exec(compile(path.read_bytes(), "driver.py", "exec"), namespace)
    good, bad = verify(device, namespace["encode"])
    summary = (f"{device} | {scope.protocol.upper()} {scope.format} | {layout.model.kind} | "
               f"{layout.trailer or 'no trailer'}")
    result = f"Simulation passed | {good} state updates | {bad} corrupt or stale packets rejected"
    with (out / "report.md").open("a", encoding="utf8") as f:
        f.write(f"\n## Synthetic verification\n\n{result}\n")
    print(summary)
    count = layout.observations
    print(f"Evidence | {layout.frame_count} frames | {count} matches | leave-one-out {count}/{count}")
    print(result)
    print(f"Artifacts in {out}")


def parser():
    root = argparse.ArgumentParser(prog="python -m net_rea", allow_abbrev=False)
    sub = root.add_subparsers(required=True, dest="command")
    example = sub.add_parser("demo", allow_abbrev=False)
    example.add_argument("--device", required=True, choices=["lamp", "fan"])
    example.add_argument("--out", type=Path)
    run = sub.add_parser("analyze", allow_abbrev=False)
    for name in ("capture", "labels", "out"):
        run.add_argument("--"+name, type=Path, required=True)
    run.add_argument("--source", required=True, help="controller private IPv4")
    run.add_argument("--target", required=True, help="device private IPv4")
    run.add_argument("--source-port", type=int, required=True)
    run.add_argument("--target-port", type=int, required=True)
    run.add_argument("--protocol", choices=("udp","tcp"), required=True)
    run.add_argument("--format", choices=("binary","json","http"), required=True)
    run.add_argument("--known-plaintext", action="store_true", required=True,
                     help="I confirm authorized private LAN, unauthenticated plaintext only")
    run.add_argument("--window-ms", type=int, default=200)
    run.add_argument("--passive-evidence", action="store_true",
                     help="cite target multicast announcements already in the capture")
    run.add_argument("--prefix", default="", help="declared public binary prefix in hex")
    run.add_argument("--no-checksum", action="store_true",
                     help="binary format is known to have no application checksum")
    run.add_argument("--size", type=int, default=0, help="fixed TCP binary record length")
    run.add_argument("--keys", nargs="+", default=[], help="public JSON field names in order")
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "demo":
            demo(args.device, args.out or Path("demo-output") / args.device)
        else:
            scope = Scope(args.source, args.source_port, args.target, args.target_port,
                          args.protocol, args.format, args.known_plaintext,
                          bytes.fromhex(args.prefix), args.size, tuple(args.keys), args.no_checksum)
            analyze(args.capture, args.labels, scope, args.out, args.window_ms,
                    passive=args.passive_evidence)
            print("Wrote report.md, driver.py and read-only Home Assistant draft")
    except Reject as error:
        print(f"Rejected | {error}", file=sys.stderr)
        return 2
    except ValueError:
        print("Invalid scope, input or unsupported command", file=sys.stderr)
        return 2
    except OSError:
        print("Local file operation failed", file=sys.stderr)
        return 2
    except RuntimeError as error:
        print(f"Verification failed | {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
