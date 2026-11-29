#!/usr/bin/env python3
"""
ESP32 Wireless Attack Tool — TCP Dashboard
==========================================
Remote control dashboard for the ESP32 device.
Connects via TCP to the ESP32's built-in TCP server on port 8080.

Usage:
    python3 dashboard.py --host 192.168.1.100 --port 8080
    python3 dashboard.py --local  # Connect to localhost (USB serial via tcpuart)
"""

import socket
import sys
import argparse
import select
import time

# ANSI color codes for visual feedback
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"

class ESP32Dashboard:
    def __init__(self, host="127.0.0.1", port=8080):
        self.host = host
        self.port = port
        self.sock = None
        self.connected = False
        self.buffer = ""

    def connect(self):
        """Connect to ESP32 TCP server."""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.settimeout(5.0)
            self.sock.connect((self.host, self.port))
            self.connected = True
            self._print(f"{Colors.GREEN}{Colors.BOLD}CONNECTED to ESP32 at {self.host}:{self.port}{Colors.RESET}")
            self._print(f"{Colors.CYAN}ESP32-S3 Wireless Attack Tool v3.0{Colors.RESET}")
            self._print(f"{Colors.CYAN}MAC: cc:ba:97:12:59:18{Colors.RESET}")
            self._print(f"{Colors.CYAN}SSID Pool: 61 targets{Colors.RESET}")
            self._print("")
            return True
        except Exception as e:
            self._print(f"{Colors.RED}Connection failed: {e}{Colors.RESET}")
            return False

    def disconnect(self):
        """Disconnect from ESP32."""
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
        self.connected = False
        self._print(f"{Colors.YELLOW}Disconnected from ESP32{Colors.RESET}")

    def send_command(self, command):
        """Send a command to the ESP32 and print the response."""
        if not self.connected:
            self._print(f"{Colors.RED}Not connected to ESP32{Colors.RESET}")
            return

        self._print(f"{Colors.BOLD}>>> {command}{Colors.RESET}")

        try:
            self.sock.sendall((command + "\n").encode())
            response = self._read_response()
            if response:
                self._print(response)
        except socket.timeout:
            self._print(f"{Colors.RED}Timeout waiting for response{Colors.RESET}")
        except Exception as e:
            self._print(f"{Colors.RED}Error: {e}{Colors.RESET}")

    def _read_response(self):
        """Read response from ESP32."""
        response = ""
        start_time = time.time()
        while True:
            try:
                data = self.sock.recv(4096)
                if data:
                    response += data.decode('utf-8', errors='replace')
                    start_time = time.time()
                else:
                    break
            except socket.timeout:
                break
            except Exception:
                break
            if time.time() - start_time > 10:
                break
        return response

    def _print(self, text):
        """Print formatted output."""
        print(text, end='')

    def show_menu(self):
        """Display the interactive menu."""
        self._print(f"""
{Colors.BOLD}{'='*60}{Colors.RESET}
{Colors.BOLD}  ESP32 Wireless Attack Tool — Remote Dashboard{Colors.RESET}
{Colors.BOLD}{'='*60}{Colors.RESET}
{Colors.CYAN}Available Commands:{Colors.RESET}
  {Colors.GREEN}1{Colors.RESET}. help              - Show available commands
  {Colors.GREEN}2{Colors.RESET}. scan              - Scan all channels
  {Colors.GREEN}3{Colors.RESET}. scan <ch>         - Scan specific channel (1-13)
  {Colors.GREEN}4{Colors.RESET}. deauth            - Deauth flood all APs
  {Colors.GREEN}5{Colors.RESET}. beacon [n]        - Beacon flood (default 50)
  {Colors.GREEN}6{Colors.RESET}. probe [n]         - Probe flood (default 100)
  {Colors.GREEN}7{Colors.RESET}. mitm              - MITM passive scan (15s)
  {Colors.GREEN}8{Colors.RESET}. combo             - Full 4-phase attack
  {Colors.GREEN}9{Colors.RESET}. stop              - Stop all attacks
  {Colors.GREEN}10{Colors.RESET}. status           - Show attack status
  {Colors.GREEN}11{Colors.RESET}. ssid_pool        - Show SSID pool
  {Colors.GREEN}12{Colors.RESET}. mac              - Show device MAC
  {Colors.GREEN}0{Colors.RESET}. quit              - Disconnect and exit
{Colors.BOLD}{'='*60}{Colors.RESET}
""")

    def run_interactive(self):
        """Run interactive dashboard loop."""
        if not self.connected:
            if not self.connect():
                return

        self.show_menu()

        while True:
            try:
                command = input(f"{Colors.BOLD}{Colors.CYAN}ESP32>{Colors.RESET} ").strip()

                if command == "":
                    continue
                elif command == "help":
                    self.send_command("help")
                elif command == "scan":
                    self.send_command("scan")
                elif command.startswith("scan"):
                    parts = command.split()
                    if len(parts) > 1:
                        self.send_command(f"scan {parts[1]}")
                    else:
                        self.send_command("scan")
                elif command == "deauth":
                    self.send_command("deauth")
                elif command == "beacon":
                    self.send_command("beacon")
                elif command.startswith("beacon"):
                    parts = command.split()
                    if len(parts) > 1:
                        self.send_command(f"beacon {parts[1]}")
                    else:
                        self.send_command("beacon")
                elif command == "probe":
                    self.send_command("probe")
                elif command.startswith("probe"):
                    parts = command.split()
                    if len(parts) > 1:
                        self.send_command(f"probe {parts[1]}")
                    else:
                        self.send_command("probe")
                elif command == "mitm":
                    self.send_command("mitm")
                elif command == "combo":
                    self.send_command("combo")
                elif command == "stop":
                    self.send_command("stop")
                elif command == "status":
                    self.send_command("status")
                elif command == "ssid_pool":
                    self.send_command("ssid_pool")
                elif command == "mac":
                    self.send_command("mac")
                elif command == "quit" or command == "exit" or command == "0":
                    self.send_command("stop")
                    self.disconnect()
                    self._print(f"{Colors.GREEN}Goodbye!{Colors.RESET}")
                    break
                else:
                    self._print(f"{Colors.YELLOW}Unknown command. Type 'help' for available commands.{Colors.RESET}")

            except KeyboardInterrupt:
                self._print(f"\n{Colors.YELLOW}Interrupted. Disconnecting...{Colors.RESET}")
                self.disconnect()
                break
            except Exception as e:
                self._print(f"\n{Colors.RED}Error: {e}{Colors.RESET}")
                self.disconnect()
                break


def main():
    parser = argparse.ArgumentParser(description="ESP32 Wireless Attack Tool Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="ESP32 IP address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="TCP port (default: 8080)")
    parser.add_argument("--local", action="store_true", help="Connect to localhost (USB via tcpuart)")

    args = parser.parse_args()

    host = "127.0.0.1" if args.local else args.host

    dashboard = ESP32Dashboard(host=host, port=args.port)
    dashboard.run_interactive()


if __name__ == "__main__":
    main()
