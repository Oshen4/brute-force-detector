Use This Command to test the python file directly:
.venv\Scripts\python.exe -m pip install pytest
.venv\Scripts\python.exe -m pytest


# Brute-Force Login Detector

A Python tool that detects brute-force login attempts from authentication logs
using a sliding window, a min-heap, and a Bloom filter.


![Demo output](images/demo.png)

## How it works

- **Sliding window (deque):** each IP keeps only its last 60 seconds of failed
  login timestamps, so an alert fires when an IP crosses the threshold, and
  memory stays bounded no matter how long the log is.
- **Hash map:** maps each IP to its recent attempts in O(1).
- **Min-heap:** reports the top-k offending IPs without sorting everything.
- **Bloom filter:** checks IPs against a known-bad list in O(1) using very
  little memory.

## Complexity

| Operation | Time |
|---|---|
| Process one event | O(1) amortized |
| Top-k offenders | O(n log k) |
| Blocklist check | O(1) |

## Tradeoffs and limitations

- The Bloom filter can return false positives (never false negatives), so a
  match is a hint, not proof.
- Uses synthetic data and a single detection rule.
- State is in memory only (no persistence).

## Run it

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
python main.py
pytest
```

## License

MIT

