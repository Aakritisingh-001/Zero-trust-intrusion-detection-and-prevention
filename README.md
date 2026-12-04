# Zero Trust Intrusion Detection and Prevention System (ZT-IDPS)

> **Core Principle:** *"Never Trust, Always Verify"* — Two-layer Zero Trust network security combining continuous per-packet identity verification, 60-second sliding-window behavioral detection, dynamic trust scoring (`ALLOW` / `RESTRICT` / `BLOCK`), active Windows Firewall blocking with 1-click unblock/allow, and persistent SQLite audit logging.

- **Live Deployed App:** https://zero-trust-intrusion-detection-and-prevention-cmv5yvbpbn64joyy.streamlit.app/
- **GitHub Repository:** https://github.com/Aakritisingh-001/Zero-trust-intrusion-detection-and-prevention

---

## Project Architecture

1. **Layer 1 — Zero Trust Gate (`detector.py`)**
   - Verifies every packet's source IP against `TRUSTED_IPS`.
   - Unknown source IPs receive Trust Score `0`, raise a **Zero Trust Violation (`SID:9001`)**, and get `BLOCK` immediately without passing to Layer 2.
2. **Layer 2 — Behavioral Detection (60-second sliding window)**
   - Even trusted devices are monitored continuously (*Assume Breach*):
     - **Port Scan (`SID:2001219`):** `>= 10` unique destination ports in 60s (`-40` trust)
     - **SSH Brute Force (`SID:2001220`):** `>= 5` attempts to port `22` in 60s (`-60` trust)
     - **ICMP Flood (`SID:2100366`):** `>= 20` ICMP packets in 60s (`-35` trust)
     - **TCP SYN Flood (`SID:2100498`):** `>= 30` TCP SYN packets in 60s (`-35` trust)
3. **Adaptive Policy Engine & Active Prevention**
   - `Score >= 70` -> `ALLOW`
   - `Score 30–69` -> `RESTRICT`
   - `Score < 30` -> `BLOCK` (Quarantined + Optional real Windows Firewall `netsh` block in Live Admin mode, with 1-click **Unblock & Allow** in the dashboard)
4. **Persistent Audit Logging (`logger_db.py`)**
   - Records every alert, trust-score change, and firewall block/unblock action in `logs/zt_idps.db` (SQLite) and `logs/zt_idps.log`, with CSV export.

---

## Repository Structure

| File | Purpose |
|---|---|
| `app.py` | Clean 3-tab Streamlit dashboard (`Live Monitor`, `Firewall & Access Control`, `Audit Logs`) |
| `detector.py` | Two-layer Zero Trust gate, 60s sliding-window detector, trust scoring, Windows Firewall prevention |
| `logger_db.py` | SQLite (`logs/zt_idps.db`) and text log (`logs/zt_idps.log`) persistence + CSV export |
| `requirements.txt` | Minimal Python dependencies (`streamlit`, `pandas`, `scapy`) |
| `START_LIVE.bat` | One-click Windows launcher for Live Packet Capture + Firewall Prevention (Administrator) |
| `START_DEMO.bat` | One-click Windows launcher for Demo & Simulation Mode (no Administrator/Npcap needed) |

---

## Quick Setup (Windows / Any Group Member's Laptop)

1. **Clone the repository**
   ```powershell
   git clone https://github.com/Aakritisingh-001/Zero-trust-intrusion-detection-and-prevention.git
   cd Zero-trust-intrusion-detection-and-prevention
   ```
2. **Install dependencies**
   ```powershell
   python -m pip install -r requirements.txt
   ```
3. **Demo & Simulation Mode (Offline / Cloud)**
   - Double-click `START_DEMO.bat` or run:
     ```powershell
     python -m streamlit run app.py
     ```
4. **Live Packet Capture & Firewall Prevention Mode (Kali VM / LAN Demo)**
   - Install **Npcap** (`https://npcap.com`) with *WinPcap API-compatible Mode* enabled.
   - Double-click `START_LIVE.bat` (auto-requests Administrator access) or run as Administrator:
     ```powershell
     python -m streamlit run app.py -- --live
     ```

---

## Live Kali VM Attack Demo Commands

```bash
# 1. Layer 1 (ZT Gate + Active Firewall Block) — Kali untrusted by default
ping <windows-target-ip>

# 2. Switch to "Firewall & Access Control" tab and click "Unblock & Allow"
#    (or click "Trust Kali VM (Layer 2 Demo)" in the sidebar), then run:
nmap -p 1-100 <windows-target-ip>
sudo hping3 -S -p 22 -c 10 <windows-target-ip>
sudo hping3 -S -p 80 -c 35 <windows-target-ip>
sudo ping -f <windows-target-ip>
```
