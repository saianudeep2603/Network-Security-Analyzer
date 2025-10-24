import csv
from datetime import datetime

LOG_FILE = "network_log.csv"

def log_packet(src_ip, dst_ip, protocol):
    with open(LOG_FILE, "a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([datetime.now(), src_ip, dst_ip, protocol])
