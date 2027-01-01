# net-rea v0.1

Offline application protocol analysis for **authorized, known, unauthenticated plaintext** on the same private LAN. Given a local Ethernet capture, an exact traffic direction and timestamped actions, net-rea proposes a small field model, cites the evidence and generates a pure Python encoder for simulation.

Built by net-rea contributors · Python 3.11 standard library · MIT

> **Status: research preview.** The analyzer is deliberately strict: it only accepts a layout when every observation is explained exactly, and it refuses otherwise. In v0.1 that strictness also refuses most real smart-home protocols we tried (see below). Treat a rejection as "not supported yet", not as proof that the device has no simple control field.

## Tested against real protocols

Payloads below were produced by the real open-source client library talking to a local fake device (or built from the vendor's public format documentation), then wrapped into private-LAN pcaps with eight labelled brightness changes. Reproduce with [`tests/real_protocols/harness.py`](tests/real_protocols/harness.py).

| Protocol | Source of bytes | Result | Why |
| --- | --- | --- | --- |
| Synthetic lamp / fan (`demo`) | built-in | ✅ accepted | exact linear / lookup, SUM8, sequence |
| 1 value byte, exact scale | hand-built | ✅ accepted | |
| prefix + value + SUM8 | hand-built | ✅ accepted | |
| prefix + value, **0–100 → 0–255 with rounding** | hand-built | ❌ rejected | affine fit must be exact; rounding breaks it |
| prefix + value + constant trailing byte | hand-built | ❌ rejected | any unexplained constant after the prefix disables encoding |
| 16-bit little-endian value | hand-built | ❌ rejected | only single-byte fields |
| Yeelight (TCP JSON lines) | `yeelight` library | ❌ rejected | `{"id","method","params":[…]}` – array params and string fields are refused |
| WiZ (UDP JSON) | documented format | ❌ rejected | nested `params` object |
| LIFX LAN (UDP binary) | `lifxlan` library | ❌ rejected | 49-byte header, 16-bit HSBK fields, no application checksum |
| Magic Home / LEDENET (TCP binary) | `flux_led` library | ❌ rejected | rounded scale + constant mode bytes before the SUM8 trailer |
| WLED realtime DRGB / WARLS (UDP) | documented format | ❌ rejected | rounded 0–255 scale, repeated RGB bytes, constant header bytes |

Roadmap for v0.2, driven by these cases: tolerate rounding (`round`/`floor` of an affine model, still leave-one-out), allow operator-declared constant bytes anywhere, 16-bit fields in both byte orders, repeated-value channels (R=G=B), and JSON paths into nested objects and arrays.

## Related projects

- [usb-rea](https://github.com/emirmrkaljevic/usb-rea) – the same capture → labels → evidence → driver idea for USB gadgets; net-rea is its LAN-plaintext counterpart.
- [REA: Reverse Engineer Anything](https://github.com/morluto/rea) – agent toolkit for apps, games, binaries and recorded traffic (pcap summaries via TShark). Broad inspection; net-rea only fits control-field models for one labelled LAN stream.
- [Netzob](https://github.com/netzob/netzob) – academic protocol inference, modelling and fuzzing. Much more general; no action labels or Home Assistant output.

## Run from the checkout

No installation or hardware is needed. Both examples generate deterministic capture and label files, run the normal analyzer, load the resulting `driver.py` and verify it in memory.

```console
python -m unittest discover -v
python -m net_rea demo --device lamp
python -m net_rea demo --device fan
```

From the checkout, `./net-rea demo --device lamp` (POSIX shells) and `net-rea.cmd demo --device lamp` (Windows Command Prompt) run the same CLI. The launchers use the `python` on your PATH (3.11 or newer).

The lamp uses UDP, linear brightness and SUM8. The fan uses split TCP JSON records, a nonlinear speed table and a wrapping application sequence. See [validation and device cases](docs/VALIDATION.md) for what the tests establish.

To repeat analysis independently on those **synthetic files**, run these after the demos.

```console
python -m net_rea analyze --capture demo-output/lamp/lamp.pcap --labels demo-output/lamp/labels.csv --source 192.168.7.2 --source-port 45000 --target 192.168.7.3 --target-port 7000 --protocol udp --format binary --prefix a5 --known-plaintext --out analysis-output/lamp
python -m net_rea analyze --capture demo-output/fan/fan.pcapng --labels demo-output/fan/labels.json --source 10.1.8.7 --source-port 43000 --target 10.1.8.9 --target-port 5500 --protocol tcp --format json --keys speed seq --known-plaintext --out analysis-output/fan
```

### Output contract

Use a dedicated local output directory. Repeated runs overwrite generated files with the same names.

| File | Meaning |
| --- | --- |
| `report.md` | Matched frame numbers, changing offsets or declared key positions, candidate models, rejection reasons and ambiguities. No packet dumps, addresses, field values, paths or raw labels. |
| `driver.py` | Standalone pure function `encode(action, value, *, sequence=None) -> bytes`. No transport, device access, automatic sequence increment or stored packet template. |
| `custom_components/net_rea_preview/`, `configuration.example.yaml` | Read-only Home Assistant draft. A non-polling sensor describes the local model. It never loads the driver or reads device state. Untested in Home Assistant. |
| Capture and labels | Created by `demo` only. The examples are fictional. |

An accepted model still needs independent validation. Only `demo` executes the generated module. For the synthetic lamp, `encode("brightness", 37, sequence=80)` returns `bytes([165, 80, 74, 63])`. Callers supply an integer sequence in 0–255 exactly when a sequence field exists. Unsupported values and actions raise `ValueError`.

An evidence rejection exits with code 2, records the problem and leaves the encoder and preview disabled. Invalid CLI arguments, scope or filesystem errors can prevent output creation. Check the exit status before using any files. A failed simulator check stops the demo with a nonzero status.

## Inputs and matching

The source and target are distinct RFC 1918 IPv4 addresses. Both ports and the transport are mandatory. This directed tuple must identify a single stream. The operator is responsible for confirming the LAN boundary and the traffic type. `--known-plaintext` explicitly attests to authorized, unauthenticated plaintext, including for raw binary.

Labels are UTF-8 CSV or a JSON array with the same three fields. Use Unix epoch seconds, optionally with up to nine decimal places. Give one public action name per analysis (ASCII letter followed by up to 31 letters, digits or underscores) and signed integer values with up to nine digits. These short excerpts show the schema. Use the complete demo labels for fitting.

```csv
timestamp,action,value
1700000000,brightness,0
1700000001.000,brightness,75
```

```json
[
  {"timestamp": 1700000000, "action": "speed", "value": 2},
  {"timestamp": 1700000001.000, "action": "speed", "value": 1}
]
```

Labels are sorted by exact time then input order. Each needs exactly one previously unused message beginning in the inclusive interval from the label through `--window-ms` later (default 200, range 1–5000). A second candidate, a reused record or a missing match rejects the run. Times refer to the first contributing frame. Citations use one-based packet numbers across the original capture, including filtered packets in the numbering. Messages outside all windows are excluded from fitting.

Optional `--passive-evidence` adds frame references from the same file for announcements sourced by the exact target. It recognizes a narrow subset of mDNS PTR answers (UDP 5353 to 224.0.0.251 port 5353) and SSDP alive notifications (UDP 1900 to 239.255.255.250 port 1900). It omits names, identifiers and URLs, never follows links, and has no effect on matching or encoding. Silence gives no evidence about device capabilities.

### Supported records

- Classic pcap 2.4 with either byte order and microsecond or nanosecond timestamps. pcapng 1.0 supports one section, one Ethernet interface, Enhanced Packet Blocks, timestamp resolution and offset. Limits are 32 MiB, 100,000 frames, 4,096 selected records, 128 KiB of labels and 256 labels.
- Ethernet II and one optional VLAN tag, IPv4 only. No IP fragment reassembly. No validation of link, IP or transport checksums. Truncation may invalidate the entire file.
- UDP uses one message per datagram. TCP accepts a single, contiguous, in-order direction with sequence wrap and split or coalesced records. Start at a message boundary. Retransmitted data, overlaps, gaps, connection reuse, unfinished records and decreasing timestamps are rejected. No general TCP recovery or multiplexing.
- `binary` uses equal lengths up to 64 bytes. For TCP supply `--size N`. Optionally declare a known **public** constant prefix in hex with `--prefix` (up to 16 bytes). The remaining layout must resolve to one value byte, at most one sequence byte and a supported trailer. Use `--no-checksum` only when the format is independently known to have no application trailer.
- `json` takes a flat UTF-8 object of unsigned byte integers. Supply the complete, ordered list of public keys with `--keys`. The report uses one-based positions in this list. TCP uses LF-delimited objects. JSON is serialized afresh. Duplicate keys, unknown keys, additional fields, strings and booleans are refused. Records are limited to 4,096 bytes.
- `http` accepts only TCP `POST / HTTP/1.1` with exactly three headers, a numeric target `Host` (include port except on 80), `Content-Type: application/json` and a positive `Content-Length`. Header limit 1,024 bytes. The same JSON rules apply. Only the JSON body is encoded.

### How a model qualifies

1. Vary values in both directions. A +1 modulo 256 byte is classified as a possible application sequence, independently of TCP sequence numbers. Monotonic and constant-step fields are excluded from value fitting. Repeat identical inputs alone and no control model will qualify.
2. A nonzero affine model requires five distinct inputs, exact rational arithmetic and at least four distinct training values per fold. A one-to-one lookup requires at least three distinct inputs with another observation for every held-out value. Every observation must be predicted exactly when left out. Interpolation stays inside the observed range and must give an integral byte. When both models pass, only inputs where both agree are accepted.
3. For binary trailers, test SUM8, XOR8, CRC-8/SMBUS, CRC-16/ARC and CRC-16/IBM-3740 over all preceding application bytes. Each 16-bit variant is tested in both byte orders. Require one match across all observations. No parameter search. Tied checksums, multiple plausible fields, missing controls and unexplained fields disable encoding.

## Boundaries and permission

Use only local files and synthetic examples for testing. No live capture, discovery, scanning, network transport, cloud services, authentication analysis, decryption or hardware interaction. The tool refuses selected streams with recognized TLS-like records, common protected ports or sensitive markers. These conservative checks have false positives and **cannot reliably detect arbitrary protected traffic**. Do not supply encrypted, authenticated, mixed, credential-bearing or otherwise disallowed material.

The intended basis for use is express authorization to examine the traffic and independently implement only what is necessary for interoperability. Confirm lawful access, applicable privacy and license terms, and permission from the relevant rights holders and network participants. As one jurisdiction-specific example, [Korea's Copyright Act, Article 101-4](https://law.go.kr/LSW/lsLinkProc.do?joBrNo=04&joNo=010104&lsNm=%EC%A0%80%EC%9E%91%EA%B6%8C%EB%B2%95&mode=11) conditions its program-code decompilation exception on lawful use or permission, the necessary compatibility information not being readily available, and limiting the analysis to what compatibility requires. It also restricts use and disclosure of the resulting information. This tool does not decompile code or assume that exception applies to packet capture. Seek qualified advice if rights are unclear.

Keep captures, labels and generated artifacts private. The driver necessarily contains public field names, declared constants and fitted parameters. Never put secrets or private identifiers into these inputs. Only share synthetic reproductions in [device requests](.github/ISSUE_TEMPLATE/device-request.md).
