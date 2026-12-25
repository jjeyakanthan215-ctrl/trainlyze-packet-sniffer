from datetime import datetime
import textwrap
from scapy.all import sniff, Ether, IP, TCP, UDP, Raw, wrpcap

INSECURE_PORTS = {
    21: "FTP (Unencrypted File Transfer)",
    23: "Telnet (Unencrypted Remote Shell)",
    80: "HTTP (Unencrypted Web Traffic)",
    110: "POP3 (Unencrypted Email)",
    143: "IMAP (Unencrypted Email)",
}

PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

MAX_PACKETS = 30
LOG_FILE = "packet_audit_log.txt"
PCAP_FILE = "sample_capture.pcap"

captured_packets = []
alerts = []
log_lines = []


def log_and_print(text: str):
    print(text)
    log_lines.append(text)


def analyze_packet(pkt):
    captured_packets.append(pkt)
    count = len(captured_packets)

    if Ether in pkt and IP in pkt:
        src_mac = pkt[Ether].src.upper()
        dst_mac = pkt[Ether].dst.upper()
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        ttl = pkt[IP].ttl
        proto = pkt[IP].proto
        proto_name = PROTOCOL_MAP.get(proto, f"Other({proto})")

        log_and_print(
            f"\n[Packet #{count}] ETH: {src_mac} -> {dst_mac} | "
            f"IPv4: {src_ip} -> {dst_ip} | TTL: {ttl} | Proto: {proto_name} ({proto})"
        )

        if TCP in pkt:
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            seq = pkt[TCP].seq
            ack = pkt[TCP].ack
            flags = pkt[TCP].sprintf("%TCP.flags%")
            log_and_print(
                f"   TCP: {src_port} -> {dst_port} | Seq: {seq} | Ack: {ack} | Flags: {flags}"
            )

            matched_port = dst_port if dst_port in INSECURE_PORTS else (
                src_port if src_port in INSECURE_PORTS else None
            )
            if matched_port:
                alert_msg = (
                    f"   [ALERT] Unencrypted traffic detected: {INSECURE_PORTS[matched_port]} "
                    f"({src_ip}:{src_port} -> {dst_ip}:{dst_port})"
                )
                log_and_print(alert_msg)
                alerts.append(alert_msg.strip())

                if Raw in pkt:
                    preview = pkt[Raw].load[:80].decode("utf-8", errors="ignore").replace("\r", " ").replace("\n", " ")
                    if preview.strip():
                        log_and_print(f"   Payload Preview: {textwrap.shorten(preview, width=75)}")

        elif UDP in pkt:
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            length = pkt[UDP].len
            log_and_print(f"   UDP: {src_port} -> {dst_port} | Length: {length}")


def main():
    log_lines.append("=== Trainlyze Cyber Security Task 1: Packet Analysis Audit Log (Windows) ===")
    log_lines.append(f"Capture Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log_lines.append("-" * 70)

    print("=== Trainlyze Project 01: Network Packet Analyzer & Traffic Sniffer (Windows) ===")
    print(f"[*] Capturing up to {MAX_PACKETS} IPv4 packets (Press Ctrl+C to stop early)...\n")

    sniff(filter="ip", count=MAX_PACKETS, prn=analyze_packet, store=False)

    # Save .pcap capture file and text audit report
    if captured_packets:
        wrpcap(PCAP_FILE, captured_packets)

    log_lines.append("\n" + "-" * 70)
    log_lines.append(f"Total IPv4 Packets Captured: {len(captured_packets)}")
    log_lines.append(f"Unencrypted Protocol Alerts: {len(alerts)}")
    for a in alerts:
        log_lines.append(f" - {a}")

    with open(LOG_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")

    print(f"\n[*] Audit complete.")
    print(f"[*] Log saved to: {LOG_FILE}")
    print(f"[*] PCAP saved to: {PCAP_FILE} ({len(alerts)} plaintext alert(s)).")


if __name__ == "__main__":
    main()