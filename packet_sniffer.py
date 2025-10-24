from scapy.all import sniff, conf
from analyzer import TrafficAnalyzer
from logger import log_packet
from datetime import datetime
import signal
import sys

# ✅ Use Layer 3 socket fallback (for systems without Npcap)
conf.L3socket

# Initialize analyzer
analyzer = TrafficAnalyzer(threshold=100)

# Global stats
packet_stats = {
    "total_packets": 0,
    "unique_ips": set(),
    "ip_counter": analyzer.packet_count,
    "suspicious_ips": set(),
    "stop_sniffing": False
}

def process_packet(packet):
    """
    Process every captured packet: log, count, and detect suspicious IPs.
    """
    if packet.haslayer('IP'):
        ip_layer = packet['IP']
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto

        print(f"[+] Packet: {src_ip} → {dst_ip} | Protocol: {proto}")
        log_packet(src_ip, dst_ip, proto)
        analyzer.analyze(src_ip)

        packet_stats["total_packets"] += 1
        packet_stats["unique_ips"].add(src_ip)
        if analyzer.packet_count[src_ip] > analyzer.threshold:
            packet_stats["suspicious_ips"].add(src_ip)

def signal_handler(sig, frame):
    """
    Triggered when user presses Ctrl+C (SIGINT).
    """
    print("\n\n[!] Capture stopped by user. Generating summary...\n")
    packet_stats["stop_sniffing"] = True  # tell sniff() to exit
    summary_text = generate_summary()
    print(summary_text)
    save_summary(summary_text)
    sys.exit(0)

# Register signal handler for Ctrl+C
signal.signal(signal.SIGINT, signal_handler)

def stop_filter(_):
    """Stops sniff() when flag is set"""
    return packet_stats["stop_sniffing"]

def start_sniffing(interface=None):
    """
    Starts live packet capture and prints/saves summary after stopping.
    """
    print("[*] Starting packet capture... Press Ctrl+C to stop.")
    sniff(filter="ip", prn=process_packet, store=False, iface=interface, stop_filter=stop_filter)

def generate_summary():
    """
    Creates a text summary of the analysis results.
    """
    lines = []
    lines.append("=" * 50)
    lines.append("📊 NETWORK TRAFFIC SUMMARY")
    lines.append("=" * 50)
    lines.append(f"Total Packets Captured : {packet_stats['total_packets']}")
    lines.append(f"Unique Source IPs       : {len(packet_stats['unique_ips'])}")

    # Top 5 active IPs
    if analyzer.packet_count:
        lines.append("\nTop 5 Active Source IPs:")
        for ip, count in analyzer.packet_count.most_common(5):
            lines.append(f"   {ip:<20} Packets: {count}")

    # Suspicious IPs
    if packet_stats["suspicious_ips"]:
        lines.append("\n🚨 Suspicious IPs Detected:")
        for ip in packet_stats["suspicious_ips"]:
            lines.append(f"   {ip}")
    else:
        lines.append("\n✅ No suspicious activity detected.")

    lines.append("=" * 50)
    lines.append("Logs saved in network_log.csv")
    lines.append(f"Report generated at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 50)

    return "\n".join(lines)

def save_summary(summary_text):
    """
    Saves the generated summary into a text file with timestamp.
    (UTF-8 encoding ensures emoji/unicode compatibility)
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"summary_report_{timestamp}.txt"
    with open(filename, "w", encoding="utf-8") as f:  # <-- encoding fix
        f.write(summary_text)
    print(f"\n📝 Summary saved as: {filename}")

