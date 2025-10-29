#Hello
# LIVE NETWORK PACKET AI CLASSIFIER (Groq + Scapy)


from groq import Groq
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Ether
import json
import time
import threading
from queue import Queue
from typing import Dict, Any
from datetime import datetime

#CONFIG
API_KEY = "Your Api Key"
client = Groq(api_key=API_KEY)

#Change to your interface: 'eth0', 'wlan0', 'Wi-Fi', 'Ethernet'
#Run `scapy.all.IFACES` to list
#macOS: "en0", Linux: "eth0", Windows: "Ethernet"
INTERFACE = "en0"  

#Filter: only your local network
LOCAL_NET = "10.0.0.0/24" 

#Rate limiting
MAX_PER_SEC = 3
DELAY = 1.0 / MAX_PER_SEC

#Queue for thread
packet_queue = Queue()
results = []

# PROMPT 
SYSTEM_PROMPT = """You are a real-time network intrusion detection system. 
Classify each packet as good (normal) or bad (suspicious). 
Return ONLY valid JSON: 
{"is_good": true/false, "reason": "...", "risk_level": "low/medium/high", "recommendation": "..."}"""

FEW_SHOT = """
EXAMPLE 1: Source IP: 192.168.1.100, Dest IP: 8.8.8.8, Proto: UDP, SrcPort: 54321, DstPort: 53, Len: 78, Payload: "DNS query"
→ {"is_good": true, "reason": "Normal DNS.", "risk_level": "low", "recommendation": "allow"}

EXAMPLE 2: Source IP: 203.0.113.10, Dest IP: 192.168.1.50, Proto: TCP, SrcPort: 12345, DstPort: 22, Len: 40, Flags: S, Payload: ""
→ {"is_good": false, "reason": "External SSH probe.", "risk_level": "high", "recommendation": "block"}
"""
#########
# 1. EXTRACT COMPREHENSIVE PACKET DATA (Wireshark-level)

def extract_full_packet_data(pkt) -> Dict[str, Any]:
    """Extract all available packet data like Wireshark"""
    if not pkt.haslayer(IP):
        return None

    packet_data = {
        "metadata": {
            "timestamp": datetime.now().isoformat(),
            "interface": INTERFACE,
            "packet_length": len(pkt)
        },
        "ethernet": {},
        "ip": {},
        "transport": {},
        "payload": {}
    }

    # ETHERNET LAYER
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        packet_data["ethernet"] = {
            "src_mac": eth.src,
            "dst_mac": eth.dst,
            "type": hex(eth.type)
        }

    # IP LAYER
    ip = pkt[IP]
    packet_data["ip"] = {
        "version": ip.version,
        "header_length": ip.ihl,
        "tos": ip.tos,
        "total_length": ip.len,
        "identification": ip.id,
        "flags": str(ip.flags),
        "fragment_offset": ip.frag,
        "ttl": ip.ttl,
        "protocol": ip.proto,
        "checksum": hex(ip.chksum),
        "src_ip": ip.src,
        "dst_ip": ip.dst
    }

    # TCP LAYER
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        packet_data["transport"] = {
            "protocol": "TCP",
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "sequence_number": tcp.seq,
            "acknowledgment_number": tcp.ack,
            "data_offset": tcp.dataofs,
            "flags": str(tcp.flags),
            "window_size": tcp.window,
            "checksum": hex(tcp.chksum),
            "urgent_pointer": tcp.urgptr,
            "options": str(tcp.options) if tcp.options else None
        }

    # UDP LAYER
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        packet_data["transport"] = {
            "protocol": "UDP",
            "src_port": udp.sport,
            "dst_port": udp.dport,
            "length": udp.len,
            "checksum": hex(udp.chksum)
        }

    # ICMP LAYER
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        packet_data["transport"] = {
            "protocol": "ICMP",
            "type": icmp.type,
            "code": icmp.code,
            "checksum": hex(icmp.chksum),
            "id": icmp.id if hasattr(icmp, 'id') else None,
            "sequence": icmp.seq if hasattr(icmp, 'seq') else None
        }
    else:
        packet_data["transport"] = {
            "protocol": "Other"
        }

    # DNS LAYER (if present)
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        packet_data["dns"] = {
            "query_response": "Response" if dns.qr else "Query",
            "query_name": dns.qd.qname.decode() if dns.qd else None,
            "query_type": dns.qd.qtype if dns.qd else None
        }

    # PAYLOAD
    raw = bytes(pkt.payload)
    payload_hex = raw[:200].hex()  # First 200 bytes as hex
    payload_ascii = raw[:200].decode("utf-8", errors="ignore")

    packet_data["payload"] = {
        "length": len(raw),
        "hex": payload_hex,
        "ascii": payload_ascii,
        "truncated": len(raw) > 200
    }

    return packet_data

# 2. EXTRACT IMPORTANT DATA FOR AI ANALYSIS

def extract_ai_summary(full_data: Dict[str, Any]) -> str:
    """Extract only important fields to send to AI for analysis"""
    ip = full_data["ip"]
    transport = full_data["transport"]
    payload = full_data["payload"]

    proto = transport.get("protocol", "Unknown")
    src_port = transport.get("src_port", "N/A")
    dst_port = transport.get("dst_port", "N/A")
    flags = transport.get("flags", "N/A")

    payload_preview = payload["ascii"][:100]
    if payload["truncated"] or len(payload["ascii"]) > 100:
        payload_preview += "..."

    summary = (
        f"Source IP: {ip['src_ip']}, Dest IP: {ip['dst_ip']}, Proto: {proto}, "
        f"SrcPort: {src_port}, DstPort: {dst_port}, "
        f"TTL: {ip['ttl']}, Len: {ip['total_length']}, "
        f"Flags: {flags}, Payload: \"{payload_preview}\""
    )
    if "dns" in full_data:
        dns = full_data["dns"]
        summary += f" | DNS {dns['query_response']}: {dns['query_name']}"

    return summary

# 2. AI CLASSIFIER 

def classify_packet(packet_text: str) -> Dict[str, Any]:
    user_msg = f"{FEW_SHOT}\nNOW ANALYSE:\n{packet_text}"

    try:
        stream = client.chat.completions.create(
            model="qwen/qwen3-32b",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_msg}
            ],
            temperature=0.0,
            max_completion_tokens=512,
            top_p=1.0,
            stream=True,
        )

        buffer = ""
        for chunk in stream:
            delta = chunk.choices[0].delta.content or ""
            buffer += delta
            print(delta, end="", flush=True)

        # Parse JSON
        start = buffer.find("{")
        end = buffer.rfind("}") + 1
        json_str = buffer[start:end]
        return json.loads(json_str)

    except Exception as e:
        return {"is_good": None, "reason": f"API error: {e}", "risk_level": "unknown"}


# 3. Worker thread

def worker():
    while True:
        full_packet_data = packet_queue.get()
        if full_packet_data is None:
            break

        # Extract AI summary for analysis
        ai_summary = extract_ai_summary(full_packet_data)

        print(f"\n[AI] Analyzing: {ai_summary}")
        verdict = classify_packet(ai_summary)
        print(f"\n[VERDICT] → {verdict}")

        # Store EVERYTHING: full packet data + AI input + AI verdict
        results.append({
            "full_packet_data": full_packet_data,
            "ai_analysis_input": ai_summary,
            "ai_verdict": verdict
        })

        packet_queue.task_done()
        time.sleep(DELAY)  # Rate limit


# 4. Packet callback (

def packet_handler(pkt):
    if not pkt.haslayer(IP):
        return

    # Capture ALL packets, xtract full data
    full_data = extract_full_packet_data(pkt)
    if full_data:
        packet_queue.put(full_data)

#5.  Start Live Capture
def start_live_capture():
    print(f"Starting live capture on {INTERFACE}...")
    print("Press Ctrl+C to stop.\n")

    # Start worker
    threading.Thread(target=worker, daemon=True).start()

    # Start sniffing
    try:
        sniff(
            iface=INTERFACE,
            
            prn=packet_handler,
            # Only IP packets
            filter="ip",  
            # Don't store in memory
            store=False,  
            # Capture all packets on WiFi
            promisc=True  
        )
    except KeyboardInterrupt:
        print("\nStopping...")
        # Signal worker to stop
        packet_queue.put(None)  
        time.sleep(1)


# 6. RUN

if __name__ == "__main__":
    start_live_capture()

    # Save results
    with open("live_verdicts.json", "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved {len(results)} verdicts to live_verdicts.json")