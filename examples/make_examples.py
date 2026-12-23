"""Writes examples/signins.csv: 14 days of synthetic sign-ins with seven injected attacks."""
from pathlib import Path

from ssowatch.synth import generate, write_csv

rows, labels = generate()
write_csv(Path(__file__).parent / "signins.csv", rows)
print(f"{len(rows)} events, scenarios: {', '.join(r for r, _ in labels)}")
