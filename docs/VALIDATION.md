# v0.1 validation

All evidence is synthetic. No devices, external services, real traffic or third-party packages were used. Run from the checkout with Python 3.11.

```console
python -m unittest discover -v
python -m net_rea demo --device lamp
python -m net_rea demo --device fan
```

The [README](../README.md) includes full commands for repeating each analysis without the verification step. The example captures and reports are regenerated locally under `demo-output/`.

## Device cases

Reproduction notes and CLI captures: [UDP lamp](cases/lamp.md) and [TCP fan](cases/fan.md).

| Case | Fitting evidence | Independent verification | Limits |
| --- | --- | --- | --- |
| Fictional lamp | Classic pcap, Ethernet/IPv4/UDP, 8 frames and 8 CSV labels. Declared public prefix. Byte 1 sequence, byte 2 linear brightness, final SUM8. | 8/8 leave-one-out. Generated driver exercised at unseen brightness 37, 81, 1, 53 and unseen sequences 90–93. Accepted four updates. Rejected four bad sums and four stale commands. | Integer brightness 0–100 only. No physical lamp, responses or timing tested. |
| Fictional fan | pcapng, Ethernet/IPv4/TCP, 16 frames, 8 JSON labels. Two segments per LF-delimited record. Sequence wraps from 255 to 0. Each of four levels occurs twice. | 8/8 leave-one-out. Encoded levels 3, 1, 0, 2 in a new order with unseen sequences 90–93. Accepted four updates. Rejected four malformed records and four stale commands. | Known levels only. No extrapolation, physical fan or transport tested. |

`net_rea/examples.py` writes capture bytes and labels. The analyzer reads those files through its public path. The demo compiles the generated `driver.py` from disk and calls its actual encoder. The in-memory receiver in `net_rea/simulator.py` imports only the standard JSON library. It decodes the two fictional formats independently, checks the expected next sequence and commits state only on acceptance. Each damaged packet precedes the corresponding valid one. Rejection must leave state unchanged. The demo also checks an unsupported command value. Tests supply deliberately broken encoders to ensure verification fails.

## Coverage

| Area | Synthetic check | Status |
| --- | --- | --- |
| Capture decoding | Both byte orders, microsecond and nanosecond pcap, pcapng resolution and offset, VLAN, frame numbering, private endpoint and port selection | Passed |
| TCP and UDP | Split and coalesced messages, wrap, gaps, overlaps, reuse, truncation and fragments | Passed for documented subset |
| Evidence matching | Epoch precision, sorted labels, inclusive window boundary, preceding packet, ties, reuse, invalid label data, single-action limit | Passed |
| Models | Exact fractions, outliers, singleton lookup observations, repeated identical labels, incidental counters and trends, ambiguous fields, agreement-only tie policy | Passed |
| Trailers | Generated fixed-length TCP encoders evaluated with the ASCII input `123456789`. Expected SUM8 `dd`, XOR8 `31`, CRC-8/SMBUS `f4`, CRC-16/ARC `bb3d`, CRC-16/IBM-3740 `29b1`. Both orders checked for 16-bit results. Corruption and ties tested. | Passed |
| HTTP/JSON | Strict POST body extraction, split headers, duplicate length, cookies, authorization, transfer encoding, duplicate JSON keys, unexpected fields and wrong types | Passed for documented subset |
| Privacy and rejection | Selected TLS-like data including split headers, excluded ports and markers, missing public prefix, redacted reports, disabled encoder after rejected fit | Passed for tested patterns only |
| Passive evidence | Synthetic target mDNS PTR and SSDP alive, alternate source, malformed answer, excluded header, no identity output, identical driver with option on and off | Passed |
| CLI and files | Both demos, repeatable artifacts, directed analysis and required plaintext declaration, generated code import checks | Passed |
| Home Assistant | Manifest, generated sensor syntax, model metadata, reset after failed analysis | Draft only. No Home Assistant runtime test |
| Real products and networks | Hardware, real captures, app or firmware compatibility, generic detection of protected traffic | Untested and outside scope |

Local run on Python 3.11.16 passed 46 unittest cases. Sample end-to-end demo times including Python startup were about 0.28 s for lamp and 0.21 s for fan. Timing depends on local storage and interpreter startup. Passing a synthetic case does not establish real-world compatibility or authorization.
