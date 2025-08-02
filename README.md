# HTTPS Request Tool (with TLS Fingerprint Spoofing & Anti-Bot Evasion)

## Overview
This tool performs HTTPS requests designed to bypass advanced anti-bot protections (Cloudflare, PerimeterX, Akamai, etc.) by mimicking real browser behavior at the TLS and HTTP layers. It supports proxy rotation, custom TLS fingerprints, browser-like headers, and anti-bot challenge detection.

**Key Features:**
- Spoof TLS fingerprints (ClientHello) to mimic Chrome, Firefox, Safari, or custom profiles
- Rotate proxies (HTTP/SOCKS5) per request or on error
- Mimic browser HTTP headers
- Detect and log anti-bot challenges (403, CAPTCHA, etc.)
- Manage cookies and redirects like a browser
- User-configurable timing randomization between requests
- Load/save session configs and fingerprint pools
- Minimal, clear logging (GUI and file)

---

## Requirements
- **Windows:** No installation needed for `.exe` (see below)
- **Go (if building from source):** Go 1.20 or newer

---

## Quick Start (Windows .exe)
1. **Unzip** the provided `.zip` file to any folder.
2. **Double-click** the `.exe` file to launch the app.
3. Fill in the fields (URLs, proxies, etc.) and click **Start**.
4. Logs will appear in the app and in `scraper.log`.

---

## Building & Running from Source
1. **Install Go:** [https://go.dev/dl/](https://go.dev/dl/)
2. **Clone or download** this repository.
3. Open a terminal in the project folder and run:
   ```
   go mod tidy
   go run main.go
   ```
4. The GUI will open. Use as described above.

---

## Usage Instructions

### Input Fields
- **Target URLs:** One per line (e.g. https://www.example.com)
- **Proxies:** One per line, format: `user:pass@ip:port` (HTTP or SOCKS5)
- **Number of Requests:** Total requests to send
- **Delay (ms):** Min/Max delay between requests (randomized)
- **TLS Profile:** Choose Chrome, Firefox, Safari, Random, or Advanced (custom JSON)
- **Request Type:** GET or POST
- **POST Body:** (Optional) For POST requests
- **Advanced ClientHello:** (Optional) JSON for custom TLS fingerprint (only if 'Advanced' selected)

### Buttons
- **Start:** Begin scraping with current settings
- **Stop:** (Placeholder, not implemented)
- **Load/Save Config:** Load/save session settings (YAML)
- **Load Fingerprint Pool:** Load a YAML file with multiple TLS+header profiles

### Logs
- All actions/results are shown in the log window and saved to `scraper.log`.
- Each log entry includes request status, proxy used, and JA3 hash.

---

## Fingerprint Pools & Configs
- **Fingerprint Pool:** Load a YAML file with multiple TLS+header profiles for randomization.
- **Session Config:** Save/load all current settings (YAML).

---

## Proxy & URL Format
- **Proxy:** `user:pass@ip:port` (e.g. `bob:secret@1.2.3.4:8080`)
- **URL:** Full URL, e.g. `https://www.example.com/page`

---

## Troubleshooting
- **App won’t start:** Ensure all files are unzipped and you’re on Windows. For Go source, ensure Go 1.20+ is installed.
- **No requests succeed:** Check your proxies and target URLs. Only working proxies are used.
- **Stop button:** This is a placeholder and does not stop scraping.
- **Crashes or errors:** Check `scraper.log` for details. If issues persist, contact support.

---

## Disclaimer
This tool is for educational and authorized testing purposes only. Do not use it to access or disrupt services without permission. 