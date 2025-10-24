from packet_sniffer import start_sniffing

if __name__ == "__main__":
    print("=" * 50)
    print("  NETWORK SECURITY ANALYZER  ")
    print("=" * 50)
    print("Capturing live packets...\n")

    try:
        start_sniffing()
    except KeyboardInterrupt:
        print("\n[!] Capture stopped by user.")
    except PermissionError:
        print("[!] Run the script as Administrator (or with sudo).")
