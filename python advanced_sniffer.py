#!/usr/bin/env python3
import sys
import os

try:
    from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw
except ImportError:
    print("[*] Installing required library: Scapy...")
    os.system('pip install scapy')
    from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw

try:
    from colorama import init, Fore, Style
except ImportError:
    print("[*] Installing required library: Colorama...")
    os.system('pip install colorama')
    from colorama import init, Fore, Style


init(autoreset=True)


SUSPICIOUS_KEYWORDS = ["password", "passwd", "user", "username", "login", "admin", "secret", "token"]

def inspect_payload(payload_bytes):

    try:

        payload_text = payload_bytes.decode('utf-8', errors='ignore').lower()
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in payload_text:
                return True, keyword
    except Exception:
        pass
    return False, None

def process_packet(packet):

    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    proto_name = "IP"
    info = ""
    is_suspicious = False
    alert_keyword = ""

    if packet.haslayer(TCP):
        proto_name = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        info = f"Port: {sport} -> {dport}"

        if packet.haslayer(Raw):
            payload = packet[Raw].load
            # فحص إذا كان الاتصال يمثل بروتوكول HTTP (بورت 80)
            if dport == 80 or sport == 80 or b"HTTP" in payload:
                proto_name = "HTTP"
                try:
                    lines = payload.decode('utf-8', errors='ignore').split('\r\n')
                    info = f"HTTP Request: {lines[0]}"
                except Exception:
                    info = "HTTP Data Traffic"
            

            has_alert, keyword = inspect_payload(payload)
            if has_alert:
                is_suspicious = True
                alert_keyword = keyword


    elif packet.haslayer(UDP):
        proto_name = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport
        info = f"Port: {sport} -> {dport}"


        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            proto_name = "DNS"
            try:
                qname = packet[DNSQR].qname.decode('utf-8', errors='ignore')
                info = f"Query: {qname}"
            except Exception:
                info = "DNS Query"


    if is_suspicious:

        print(f"{Fore.RED}{Style.BRIGHT}[⚠️ ALERT] {src_ip} -> {dst_ip} | {proto_name} | {info} | Found Keyword: '{alert_keyword}'")
    else:

        if proto_name == "HTTP":
            color = Fore.GREEN
        elif proto_name == "DNS":
            color = Fore.CYAN
        elif proto_name == "TCP":
            color = Fore.BLUE
        else:
            color = Fore.WHITE
            
        print(f"{color}[+] {src_ip} -> {dst_ip} | {proto_name} | {info}")

def main():

    print(Fore.YELLOW + "="*60)
    print(Fore.YELLOW + "      Advanced Packet Sniffer & Traffic Inspection Tool     ")
    print(Fore.YELLOW + "      Developed for IEEE Graduation Project by Maha Essam   ")
    print(Fore.YELLOW + "="*60)
    print(f"[*] Starting live capture... Monitoring network interface.")
    print(f"[*] Press {Fore.RED}Ctrl+C{Fore.RESET} to stop capturing and exit.\n")

    try:

        sniff(prn=process_packet, store=False)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[*] Capturing stopped by user. Exiting gracefully.")
    except PermissionError:
        print(f"\n{Fore.RED}[-] Error: Please run CMD as Administrator to allow network sniffing!")
        sys.exit(1)

if __name__ == "__main__":
    main()