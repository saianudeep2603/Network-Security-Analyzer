# Network Security Analyzer (Mini Project)

## 📖 Overview
A Python-based network traffic analyzer that captures live packets, identifies suspicious activity, and logs results in real time.

## ⚙️ Tech Stack
- Python 3.x
- Scapy
- Wireshark (optional for verification)

## 🧩 Features
- Real-time packet sniffing
- Logs IPs, destinations, and protocols
- Detects potential DoS (Denial of Service) attacks
- Optimized parsing for better performance

## ▶️ Run Instructions
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the analyzer:
   ```bash
   python main.py
   ```
3. (Optional) Verify packets using Wireshark.

## 📊 Output Example
```
[+] Packet: 192.168.1.5 → 8.8.8.8 | Protocol: 17
[+] Packet: 192.168.1.7 → 192.168.1.10 | Protocol: 6
[!] Potential DoS attack detected from 192.168.1.100
```

## 📂 Log Output
All packets are saved in `network_log.csv` with:
- Timestamp
- Source IP
- Destination IP
- Protocol
