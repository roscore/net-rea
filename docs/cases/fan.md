# Fictional TCP fan

Run `python -m net_rea demo --device fan`. This fictional case regenerates a PCAPNG and JSON labels. In `demo-output/fan/report.md`, frames 1–16 support eight newline-delimited objects (two TCP segments each), the application sequence, and a lookup for four observed speeds. The reported JSON positions refer to the declared ordered keys.

The independent receiver checks the four modes in a new order with unseen sequence numbers, and rejects four malformed and four stale messages. The encoder does not extrapolate new modes. See the [captured CLI output](../evidence/demo-fan.png). No real fan was tested.