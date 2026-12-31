"""Render standalone Python from known parameters. No packet templates."""
from pathlib import Path
import json

STUB = '''"""Unresolved evidence. Encoding disabled."""

def encode(action, value, *, sequence=None):
    raise ValueError("encoding disabled")
'''


def render(scope, layout):
    model = layout.model
    src = '"""Offline, pure application encoder. Returns bytes only."""\n'
    if model.kind == "linear":
        src += "from fractions import Fraction\n"
    if layout.trailer:
        src += Path(__file__).with_name("checks.py").read_text(encoding="utf8")
    elif scope.format != "binary":
        src += "import json\n"
    src += f'''

def encode(action, value, *, sequence=None):
    if type(action) is not str or action != {layout.action!r} or type(value) is not int:
        raise ValueError("unsupported action or value")
    if not {layout.lower} <= value <= {layout.upper}:
        raise ValueError("outside observed range")
'''
    if model.kind == "linear":
        m,k = model.params
        src += f'''    result = {m!r} * value + {k!r}
    if result.denominator != 1:
        raise ValueError("fractional byte")
    wire = int(result)
'''
    else:
        src += f'''    table = {dict(model.params)!r}
    if value not in table:
        raise ValueError("unseen lookup value")
    wire = table[value]
'''
    if layout.counter is None:
        src += '''    if sequence is not None:
        raise ValueError("unexpected sequence")
'''
        values = ["wire"]
    else:
        src += '''    if type(sequence) is not int or not 0 <= sequence <= 255:
        raise ValueError("explicit unsigned byte sequence required")
'''
        values = ["wire", "wire"]
        values[layout.counter] = "sequence"
    args = ", ".join(values)
    if scope.format == "binary":
        src += f'''    data = {scope.prefix!r} + bytes([{args}])
'''
        if layout.trailer:
            src += f"    return data + checks()[{layout.trailer!r}](data)\n"
        else:
            src += "    return data\n"
    else:
        suffix = b"\n" if scope.protocol == "tcp" and scope.format == "json" else b""
        src += f'''    obj = dict(zip({tuple(scope.keys)!r}, [{args}]))
    return json.dumps(obj, separators=(",", ":")).encode("ascii") + {suffix!r}
'''
    return src


def preview(scope, layout=None):
    """Static model metadata only. HA is not required to generate this draft."""
    domain = "net_rea_preview"
    folder = Path("custom_components") / domain
    manifest = {"domain": domain, "name": "net-rea offline preview",
                "version": "0.1.0", "iot_class": "calculated",
                "requirements": [], "codeowners": []}
    attributes = {"simulation_only": True}
    if layout:
        attributes.update(format=scope.format, transport=scope.protocol,
                          has_sequence=layout.counter is not None,
                          trailer=layout.trailer or "none")
    sensor = f'''"""Read-only offline analysis summary. No device or driver access."""
from homeassistant.components.sensor import SensorEntity


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    async_add_entities([ModelPreview()])


class ModelPreview(SensorEntity):
    _attr_name = "net-rea offline model"
    _attr_should_poll = False
    _attr_native_value = {layout.model.kind if layout else "disabled"!r}
    _attr_extra_state_attributes = {attributes!r}
'''
    return {
        folder / "__init__.py": '"""Generated net-rea read-only draft."""\n',
        folder / "manifest.json": json.dumps(manifest, indent=2)+"\n",
        folder / "sensor.py": sensor,
        Path("configuration.example.yaml"): "sensor:\n  - platform: net_rea_preview\n",
    }
