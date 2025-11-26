#!/bin/bash

DEVICE="/dev/secureram0"
MOUNT="/mnt/secure_zone/benchmark_data/sensor.log"

echo "======================================================"
echo "      SECURE RAM LIVE MONITOR (X-Ray View)"
echo "======================================================"
echo "Monitored Device: $DEVICE"
echo "Encryption Algo:  ChaCha20 (Hybrid HKDF)"
echo "======================================================"
echo ""

while true; do
    # 1. Grab 256 bytes of raw data from the middle of the disk 
    # (Skipping 10MB in to avoid file headers and hit the data payload)
    echo -e "\033[1;31m[RAW DEVICE VIEW] What the RAM Chips see ($DEVICE):\033[0m"
    sudo dd if=$DEVICE bs=256 count=1 skip=50000 2>/dev/null | hexdump -C
    
    echo ""
    echo -e "\033[1;32m[USER SPACE VIEW] What the App sees ($MOUNT):\033[0m"
    # Show the last few lines of the actual log file if it exists
    if [ -f "$MOUNT" ]; then
        tail -n 2 "$MOUNT" | cut -c 1-80
    else
        echo "(Waiting for file creation...)"
    fi
    
    echo "------------------------------------------------------"
    sleep 1
done