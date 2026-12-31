# Fictional UDP lamp

Run `python -m net_rea demo --device lamp`. This fictional case regenerates a classic PCAP and CSV labels. In `demo-output/lamp/report.md`, frames 1–8 support the application sequence at byte 1, the linear value at byte 2, and the SUM8 trailer. The declared public prefix is not inferred.

The independent receiver checks four withheld brightness values and rejects four corrupt and four stale messages. The resulting Python encoder only returns bytes. See the [captured CLI output](../evidence/demo-lamp.png). No real lamp was tested.