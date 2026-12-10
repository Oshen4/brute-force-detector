from detector import BruteForceDetector, BloomFilter

def test_alert_triggers_inside_window():
    d = BruteForceDetector(threshold=3, window=10)
    results = [d.process(t, "1.1.1.1") for t in (0, 2, 4)]
    assert results == [False, False, True]

def test_no_alert_when_spread_out():
    d = BruteForceDetector(threshold=3, window=10)
    assert not any(d.process(t, "1.1.1.1") for t in (0, 20, 40, 60))

def test_alert_fires_once_per_ip():
    d = BruteForceDetector(threshold=2, window=10)
    assert [d.process(t, "1.1.1.1") for t in (0, 1, 2, 3)] == [False, True, False, False]

def test_bloom_no_false_negatives():
    bf = BloomFilter()
    ips = [f"10.0.0.{i}" for i in range(100)]
    for ip in ips:
        bf.add(ip)
    assert all(ip in bf for ip in ips)