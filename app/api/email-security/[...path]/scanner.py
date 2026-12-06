import sys
from scapy.all import IP, TCP, sr1, conf

# Disable Scapy verbose output
conf.verb = 0

def check_port(target_ip, port):
    """Sends a TCP SYN packet to check if a port is open."""
    packet = IP(dst=target_ip) / TCP(dport=port, flags="S")
    response = sr1(packet, timeout=1.0)

    if response is None:
        return "Filtered / Closed"
    elif response.haslayer(TCP):
        # TCP Flag 0x12 means SYN-ACK (Port is open)
        if response.getlayer(TCP).flags == 0x12:
            return "Open"
        elif response.getlayer(TCP).flags == 0x14:
            return "Closed"
    return "Unknown"

if __name__ == "__main__":
    target = "127.0.0.1"  # Local loopback test target
    ports_to_scan = [80, 443, 22, 445, 8080]

    print(f"[*] Starting basic port scan on target: {target}")
    for p in ports_to_scan:
        status = check_port(target, p)
        print(f"[+] Port {p}: {status}")