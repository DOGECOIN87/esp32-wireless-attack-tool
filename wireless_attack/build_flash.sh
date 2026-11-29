#!/bin/bash
# ============================================================================
# ESP32-S3 Wireless Attack Tool — Build & Flash Script
# ============================================================================
# Usage:
#   ./build_flash.sh              # Uses default port /dev/ttyACM0
#   ./build_flash.sh /dev/ttyUSB0 # Specify custom port
# ============================================================================

set -e

FQBN="esp32:esp32:esp32s3:USBMode=hwcdc,CDCOnBoot=cdc,FlashSize=16M"
PORT="${1:-/dev/ttyACM0}"
SKETCH_DIR="$(dirname "$0")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}============================================${NC}"
echo -e "${BLUE}  ESP32-S3 Wireless Attack Tool v3.0${NC}"
echo -e "${BLUE}  Build & Flash Script${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""

# Check if arduino-cli is installed
if ! command -v arduino-cli &> /dev/null; then
    echo -e "${RED}arduino-cli not found. Installing...${NC}"
    curl -fsSL https://raw.githubusercontent.com/arduino/arduino-cli/master/install.sh | sh -s -- -d $HOME/.local
    export PATH="$HOME/.local/bin:$PATH"
fi

# Check if port exists
if [ ! -e "$PORT" ]; then
    echo -e "${YELLOW}Warning: Port $PORT not found.${NC}"
    echo -e "${YELLOW}Available ports:${NC}"
    arduino-cli board list 2>/dev/null || true
    echo ""
    read -p "Continue anyway? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

# Compile
echo -e "${BLUE}[1/2] Compiling firmware...${NC}"
arduino-cli compile --fqbn "$FQBN" "$SKETCH_DIR"
echo -e "${GREEN}[1/2] Compile complete.${NC}"
echo ""

# Flash
echo -e "${BLUE}[2/2] Flashing to $PORT...${NC}"
arduino-cli upload -p "$PORT" --fqbn "$FQBN" "$SKETCH_DIR"
echo -e "${GREEN}[2/2] Flash complete.${NC}"
echo ""

echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  Firmware flashed successfully!${NC}"
echo -e "${GREEN}  Port: $PORT${NC}"
echo -e "${GREEN}  FQBN: $FQBN${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo -e "  1. Edit wireless_attack.ino and update WiFi credentials"
echo -e "  2. Re-run this script to flash the updated firmware"
echo -e "  3. Monitor output: arduino-cli monitor -p $PORT -c baudrate=115200"
echo -e "  4. Connect remote dashboard: python3 dashboard.py --local"
echo ""
