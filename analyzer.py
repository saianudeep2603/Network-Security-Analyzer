from collections import Counter

class TrafficAnalyzer:
    def __init__(self, threshold=100):
        self.packet_count = Counter()
        self.threshold = threshold

    def analyze(self, ip):
        self.packet_count[ip] += 1
        if self.packet_count[ip] > self.threshold:
            print(f"[!] Potential DoS attack detected from {ip}")
