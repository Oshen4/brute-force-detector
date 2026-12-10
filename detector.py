import hashlib
import heapq
from collections import defaultdict, deque

class BloomFilter:
    """Space-efficient set. May give false positives, never false negatives."""
    def __init__(self, size=10_000, hashes=3):
        self.size, self.hashes = size, hashes
        self.bits = bytearray(size)

    def _indexes(self, item):
        for i in range(self.hashes):
            digest = hashlib.sha256(f"{i}:{item}".encode()).hexdigest()
            yield int(digest, 16) % self.size

    def add(self,item):
        for idx in self._indexes(item):
            self.bits[idx] = 1

    def __contains__(self, item):
        return all(self.bits[idx] for idx in self._indexes(item))


class BruteForceDetector:
    def __init__(self, threshold=5, window=60, blocklist=()):
        self.threshold = threshold # Failed attempts that trigger an alert
        self.window = window # Sliding window in seconds
        self.attempts = defaultdict(deque)
        self.totals = defaultdict(int)
        self.alerts = {} # ip -> timestamp of first alert
        self.blocklist = BloomFilter()
        for ip in blocklist:
            self.blocklist.add(ip)

    def process(self, ts, ip):
        """Record one failed login. Returns True if this event triggers a new alert."""
        self.totals[ip] += 1
        q = self.attempts[ip]
        q.append(ts)
        while q and ts - q[0] > self.window: # Slide the window forward
            q.popleft()
        if len(q) >= self.threshold and ip not in self.alerts:
            self.alerts[ip] = ts
            return True
        return False

    def top_offenders(self, k=3):
        return heapq.nlargest(k, self.totals.items(), key=lambda kv: kv[1])