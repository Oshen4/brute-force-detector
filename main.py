import random
from detector import BruteForceDetector

ATTACKERS = ["203.0.113.5", "198.51.100.23"]
NORMAL = [f"192.0.2.{i}" for i in range(1, 100)]

def generate_failed_logins(n=3000, seed=1):
    rnd = random.Random(seed)
    t = 0
    for _ in range(n):
        t += rnd.randint(0,2)
        ip = rnd.choice(ATTACKERS) if rnd.random() < 0.3 else rnd.choice(NORMAL)
        yield t, ip

if __name__ == "__main__":
    detector = BruteForceDetector(threshold=5, window=60,
                                  blocklist=["203.0.113.5"])
    for ts, ip in generate_failed_logins():
        if detector.process(ts, ip):
            known = " (on blocklist)" if ip in detector.blocklist else ""
            print(f"[ALERT t={ts}s] {ip} hit {detector.threshold} failures "
                  f"in {detector.window}s{known}")

    print("\nTop offenders:")
    for ip, count in detector.top_offenders(3):
        print(f"  {ip}: {count} failed attempts")