import re
import hashlib
from scapy.all import rdpcap, IP, TCP, UDP, ICMP, sniff, Raw, load_layer, PcapReader
# NEW: Import DNS layers
from scapy.layers.dns import DNS, DNSQR

EMAIL_REGEX = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
KEYWORD_REGEX = re.compile(r'(?i)(password=|passwd=|confidential|secret_key)')

def check_for_leaks(packet):
    if Raw in packet:
        payload = packet[Raw].load.decode('utf-8', errors='ignore')
        if EMAIL_REGEX.search(payload): return "Email Exfiltration"
        if KEYWORD_REGEX.search(payload): return "Sensitive Keyword Leak"
    return None

# NEW: Covert Channel Detection Engine
def check_covert_channels(packet):
    # 1. Catch ICMP (Ping) Tunnels
    if ICMP in packet and Raw in packet:
        # A standard Windows ping is 32 bytes. Anything larger is highly suspicious.
        if len(packet[Raw].load) > 64:
            return "ICMP Covert Tunnel"
            
    # 2. Catch DNS Tunnels
    if DNS in packet and DNSQR in packet:
        try:
            query = packet[DNSQR].qname.decode('utf-8', errors='ignore')
            # If the domain name is ridiculously long, it's likely hiding base64 data
            if len(query) > 50:
                return "DNS Covert Tunnel"
        except Exception:
            pass
            
    return None

def process_packet(pkt, index):
    proto = "OTHER"
    sport, dport = 0, 0

    if TCP in pkt:
        proto = "TCP"
        sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
    elif UDP in pkt:
        proto = "UDP"
        sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
    # Handle ICMP protocols
    elif ICMP in pkt:
        proto = "ICMP"
        sport, dport = 0, 0 # ICMP does not use standard ports

    # Run remaining intelligence engines
    leak_type = check_for_leaks(pkt)
    covert_type = check_covert_channels(pkt)
    
    # Combine standard leaks and covert channels
    final_threat = covert_type if covert_type else leak_type

    return {
        "packet_id": index + 1,
        "timestamp": float(pkt.time),
        "src_ip": pkt[IP].src,
        "dst_ip": pkt[IP].dst,
        "protocol": proto,
        "src_port": sport,
        "dst_port": dport,
        "length": len(pkt),
        "leak_type": final_threat,       
        "is_leaked": bool(final_threat)
    }

def parse_pcap_file(filepath: str):
    parsed_data = []
    try:
        # PcapReader streams the file one packet at a time, preventing memory crashes
        with PcapReader(filepath) as pcap_reader:
            for i, pkt in enumerate(pcap_reader):
                # Safety limit: Stop at 5000 packets so the API request doesn't time out
                if i >= 5000:
                    break
                
                if IP in pkt:
                    parsed_data.append(process_packet(pkt, i))
    except Exception as e:
        print(f"Parser Error Recovered: {e}")
        
    return parsed_data