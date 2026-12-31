"""Independent synthetic receiver specifications, in memory only."""
import json


class Receiver:
    def __init__(self, device, expected):
        if device not in ("fan", "lamp"):
            raise ValueError("unknown synthetic receiver")
        self.device = device
        self.state = (expected, None)

    def accept(self, data):
        expected, _ = self.state
        if type(data) is not bytes:
            return False
        if self.device == "lamp":
            if len(data) != 4:
                return False
            opcode, serial, level, check = data
            if opcode != 165 or level > 200 or level & 1:
                return False
            if (opcode + serial + level - check) & 255:
                return False
            value = level >> 1
        else:
            if (not data.lstrip().startswith(b"{") or not data.endswith(b"\n")
                    or data.count(b"\n") != 1):
                return False
            try:
                pairs = json.loads(data.decode("ascii"), object_pairs_hook=list)
                obj = dict(pairs)
                if (len(pairs) != 2 or set(obj) != {"seq", "speed"}
                        or any(type(v) is not int for v in obj.values())):
                    return False
                serial = obj["seq"]
                value = {0: 0, 7: 1, 25: 2, 42: 3}[obj["speed"]]
            except (ValueError, TypeError, KeyError, RecursionError):
                return False
        if serial != expected:
            return False
        self.state = ((serial+1) & 255, value)
        return True


def verify(device, encode):
    """Exercise freshly generated code. A failed check stops the demo."""
    lamp = device == "lamp"
    action = "brightness" if lamp else "speed"
    commands = [37, 81, 1, 53] if lamp else [3, 1, 0, 2]
    sim = Receiver(device, 90)
    accepted = rejected = 0
    for i, value in enumerate(commands):
        serial = 90+i
        payload = encode(action, value, sequence=serial)
        if not isinstance(payload, bytes) or not payload:
            raise RuntimeError("no encoded data")
        damaged = payload[:-1] + bytes([payload[-1] ^ 1]) if lamp else payload[:-2] + b"!\n"
        previous = sim.state
        if sim.accept(damaged) or sim.state != previous:
            raise RuntimeError("corruption accepted")
        rejected += 1
        if not sim.accept(payload) or sim.state != (serial+1, value):
            raise RuntimeError("unexpected simulated state")
        accepted += 1
        previous = sim.state
        if sim.accept(payload) or sim.state != previous:
            raise RuntimeError("stale sequence accepted")
        rejected += 1
    try:
        encode(action, 101 if lamp else 4, sequence=94)
    except ValueError:
        return accepted, rejected
    raise RuntimeError("unobserved range accepted")
