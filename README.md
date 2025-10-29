# Live Network Packet Classifier

Real-time network intrusion detection using AI to analyze packets as they come in.

## How to Run

1. Get a Groq API key from https://console.groq.com/

2. Open `livescan.py` and put your API key on line 15:
   ```python
   API_KEY = "your_actual_api_key_here"
   ```

3. Find your network interface name:
   ```bash
   python3 -c "from scapy.all import IFACES; print(IFACES)"
   ```
   
4. Update the interface on line 20 in `livescan.py`:
   - macOS usually: `en0` or `en1`
   - Linux usually: `eth0` or `wlan0`
   - Windows usually: `Ethernet` or `Wi-Fi`

5. Run the script:
   ```bash
   sudo python3 livescan.py
   ```
   (needs sudo for packet capture)

6. Let it run and watch packets get analyzed. Press `Ctrl+C` to stop.

7. Check `live_verdicts.json` for the full results.

## How It Works

The script captures live network traffic and sends each packet to an AI model (Qwen via Groq) to determine if it's suspicious or not.

**Process:**

1. **Packet Capture** - Uses Scapy to sniff network packets in real-time on your specified interface
2. **Data Extraction** - Pulls out all the important info from each packet (IPs, ports, protocols, payload, etc.)
3. **Queue System** - Packets go into a queue so we don't overload the API
4. **AI Analysis** - Sends a summary of each packet to the Groq API with examples of good/bad traffic
5. **Classification** - AI returns a verdict with risk level and recommendation
6. **Logging** - Everything gets saved to a JSON file with full packet details + AI analysis

The AI gets context from few-shot examples (normal DNS queries vs suspicious SSH probes) and classifies new packets based on that.

## Required Packages

```bash
pip install groq scapy
```

That's it. Just those two packages.

**Note:** On Linux you might also need to install `libpcap-dev` for Scapy to work:
```bash
sudo apt-get install libpcap-dev
```

## Optional Configuration

- **LOCAL_NET** (line 23): Set your local network range if you want to focus on specific traffic
- **MAX_PER_SEC** (line 26): Rate limit for API calls (default is 3 per second)
- Change the AI model on line 215 if you want a different one from Groq
