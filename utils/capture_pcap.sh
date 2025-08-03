#!/bin/bash

# === Configuration ===
INTERFACE=$1        # Change to your actual interface, e.g., lo, eth0, wlan0
PORT=$2              # Replace with your module's port
PCAP_FILE="captured_output.pcap"  # Output file for captured packet
MODULE_CMD="python3 my_module.py"  # Command to run your module

# === Start tcpdump in background ===
echo "[*] Starting packet capture on port $PORT..."
sudo tcpdump -i "$INTERFACE" port "$PORT" -w "$PCAP_FILE" &
TCPDUMP_PID=$!

# === Run your module ===
echo "[*] Running traffic-generating module..."
$MODULE_CMD

# === Stop tcpdump ===
echo "[*] Stopping packet capture..."
sudo kill "$TCPDUMP_PID"

echo "[*] Capture complete. Output saved to $PCAP_FILE"
