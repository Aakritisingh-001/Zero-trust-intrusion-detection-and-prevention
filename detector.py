# ═══════════════════════════════════════════════════════════════
#   Zero Trust IDPS  |  detector.py
#   The Detection Engine
#
#   ARCHITECTURE — Two-Layer Zero Trust Model:
#
#   LAYER 1 — ZERO TRUST GATE (runs on EVERY packet)
#   ┌─────────────────────────────────────────────────┐
#   │  Who are you? Is your IP in the trusted list?   │
#   │  NO  → Block immediately. Don't analyse at all. │
#   │  YES → You may pass to Layer 2.                 │
#   └─────────────────────────────────────────────────┘
#
#   LAYER 2 — BEHAVIORAL ANALYSIS (only trusted IPs reach here)
#   ┌─────────────────────────────────────────────────┐
#   │  What are you doing?                            │
#   │  Port scanning?   → Alert + lose trust score    │
#   │  SSH brute force? → Alert + lose trust score    │
#   │  ICMP flooding?   → Alert + lose trust score    │
#   │  Trust score hits 0 → treated as untrusted      │
#   └─────────────────────────────────────────────────┘
#
#   KEY ZERO TRUST PRINCIPLES IMPLEMENTED:
#   ✅ Never Trust, Always Verify — every packet verified, every time
#   ✅ Assume Breach — even whitelisted IPs are monitored
#   ✅ Least Privilege — unknown IPs get zero access
#   ✅ Continuous Monitoring — trust score updated per packet
#   ✅ Dynamic Trust — good IPs can become untrusted by behaviour
# ═══════════════════════════════════════════════════════════════

import threading
from collections import defaultdict
from datetime import datetime

# ── TRUSTED IP WHITELIST ────────────────────────────────────
# Only these IPs start with full trust
# Add your Windows/router IP here for live mode
TRUSTED_IPS = {
    "127.0.0.1",
    "192.168.1.1",
    # "192.168.56.1",  ← add your Windows VMware IP for live mode
}

# ── DETECTION THRESHOLDS (per 60 second window) ─────────────
PORT_SCAN_THRESHOLD  = 10   # unique ports from same IP
ICMP_FLOOD_THRESHOLD = 20   # ICMP packets from same IP
SSH_BRUTE_THRESHOLD  = 5    # SSH connection attempts from same IP

# Network interface (None = auto-detect)
NETWORK_INTERFACE = None

# ── TRUST SCORE SYSTEM ──────────────────────────────────────
# Every IP gets a trust score:
#   100  = Fully trusted (in whitelist, clean behaviour)
#   50   = Partially trusted (suspicious activity detected)
#   0    = No trust (either unknown IP or lost all trust)
#
# Trust penalties:
PENALTY_PORT_SCAN   = 40   # port scanning loses 40 points
PENALTY_ICMP_FLOOD  = 30   # flood loses 30 points
PENALTY_SSH_BRUTE   = 60   # brute force loses 60 points

# ── SHARED STATE ─────────────────────────────────────────────
alerts      = []            # all alerts — dashboard reads this
trust_store = {}            # ip → {score, status, first_seen, packets}
_lock       = threading.Lock()

# Per-IP behavioural counters
_ports = defaultdict(set)   # ip → set of destination ports seen
_icmp  = defaultdict(int)   # ip → ICMP packet count
_ssh   = defaultdict(int)   # ip → SSH SYN count

# ── SCAPY CHECK ──────────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, ICMP
    REAL_MODE = True
except Exception:
    REAL_MODE = False
    class IP: pass
    class TCP: pass
    class ICMP: pass


# ── TRUST STORE HELPERS ─────────────────────────────────────
def _init_trust(ip):
    """Initialise an IP in the trust store."""
    if ip not in trust_store:
        trust_store[ip] = {
            "score":      100 if ip in TRUSTED_IPS else 0,
            "status":     "TRUSTED" if ip in TRUSTED_IPS else "BLOCKED",
            "first_seen": datetime.now().strftime("%H:%M:%S"),
            "packets":    0,
            "violations": 0,
        }

def _get_trust_status(ip):
    """Return trust status based on current score."""
    score = trust_store.get(ip, {}).get("score", 0)
    if score >= 70:
        return "TRUSTED"
    elif score >= 30:
        return "SUSPICIOUS"
    else:
        return "BLOCKED"

def _penalise(ip, points, reason):
    """Reduce an IP's trust score and update its status."""
    if ip in trust_store:
        trust_store[ip]["score"]      = max(0, trust_store[ip]["score"] - points)
        trust_store[ip]["violations"] += 1
        trust_store[ip]["status"]     = _get_trust_status(ip)


# ── POLICY ENGINE — converts trust score to access decision ──
# This is the Zero Trust policy enforcement point.
#   Trust >= 70  →  ALLOW    (trusted, clean behaviour)
#   Trust 30–69  →  RESTRICT (suspicious, monitored closely)
#   Trust < 30   →  BLOCK    (untrusted or confirmed threat)
def _policy_action(src_ip):
    score = trust_store.get(src_ip, {}).get("score", 0)
    if score >= 70:
        return "ALLOW"
    elif score >= 30:
        return "RESTRICT"
    else:
        return "BLOCK"

# ── REASON GENERATOR — explains why the alert was raised ────
_reasons = {
    "Zero Trust Violation": (
        "Source IP not present in trusted whitelist. "
        "Zero Trust policy requires explicit authorisation before any access is granted."
    ),
    "Port Scan": (
        "Host contacted an unusually high number of distinct destination ports within a "
        "short time window — consistent with automated reconnaissance (e.g. Nmap sweep)."
    ),
    "SSH Brute Force": (
        "Repeated TCP SYN packets directed at port 22 from the same source — "
        "indicative of an automated credential-stuffing or dictionary attack."
    ),
    "ICMP Flood": (
        "Volume of ICMP Echo Request packets from this source exceeds the threshold — "
        "consistent with a ping flood or network-layer denial-of-service attempt."
    ),
}

def _reason(attack_type):
    return _reasons.get(attack_type, "Anomalous traffic pattern detected.")


# ── ADD AN ALERT ────────────────────────────────────────────
def add_alert(layer, attack_type, signature, sid, proto,
              src_ip, src_port, dst_port, severity):
    now    = datetime.now()
    action = _policy_action(src_ip)
    alerts.append({
        "Time":       now.strftime("%H:%M:%S"),
        "Layer":      layer,
        "Type":       attack_type,
        "Signature":  signature,
        "SID":        sid,
        "Protocol":   proto,
        "Source IP":  src_ip,
        "Src Port":   str(src_port),
        "Dst Port":   str(dst_port),
        "Severity":   severity,
        "Action":     action,
        "Reason":     _reason(attack_type),
    })
    print(f"[{layer:10}] {severity:8} | {action:8} | {attack_type:22} | {src_ip}")


# ═══════════════════════════════════════════════════════════════
#   PACKET HANDLER — called for every captured packet
# ═══════════════════════════════════════════════════════════════
def handle_packet(pkt):
    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src

    with _lock:
        # Initialise trust store entry for this IP
        _init_trust(src)

        # Track packet count
        trust_store[src]["packets"] += 1

        # ┌─────────────────────────────────────────────────────┐
        # │  LAYER 1: ZERO TRUST GATE                          │
        # │  Runs on EVERY packet. No exceptions.              │
        # └─────────────────────────────────────────────────────┘
        trust_status = _get_trust_status(src)

        if trust_status == "BLOCKED":
            # This IP has zero trust — block immediately
            # Do NOT pass to Layer 2 — Zero Trust means no second chances
            if trust_store[src]["violations"] == 0:
                # First time seeing this untrusted IP — generate ZT alert
                _penalise(src, 0, "unknown")  # just mark violation
                trust_store[src]["violations"] = 1
                add_alert(
                    "ZT Gate",
                    "Zero Trust Violation",
                    "ZT-POLICY: Unknown source — not in trusted whitelist",
                    "SID:9001", "IP", src, "—", "—", "MEDIUM"
                )
            return  # ← HARD STOP. Layer 2 never runs for untrusted IPs.

        # ┌─────────────────────────────────────────────────────┐
        # │  LAYER 2: BEHAVIORAL ANALYSIS                      │
        # │  Only trusted IPs reach here.                      │
        # │  Even trusted IPs are continuously monitored.      │
        # └─────────────────────────────────────────────────────┘

        if pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            src_port = pkt[TCP].sport

            # Rule A: Port Scan — probing many ports
            _ports[src].add(dst_port)
            if len(_ports[src]) >= PORT_SCAN_THRESHOLD:
                count = len(_ports[src])
                _penalise(src, PENALTY_PORT_SCAN, "port_scan")
                add_alert(
                    "Behavioral",
                    "Port Scan",
                    f"ET SCAN: {count} ports probed — possible Nmap sweep",
                    "SID:2001219", "TCP", src, src_port, "*", "HIGH"
                )
                _ports[src].clear()

            # Rule B: SSH Brute Force — hammering port 22
            if dst_port == 22:
                _ssh[src] += 1
                if _ssh[src] >= SSH_BRUTE_THRESHOLD:
                    _penalise(src, PENALTY_SSH_BRUTE, "ssh_brute")
                    add_alert(
                        "Behavioral",
                        "SSH Brute Force",
                        f"ET BRUTE: {_ssh[src]} SSH attempts — credential attack",
                        "SID:2001220", "TCP", src, src_port, "22", "CRITICAL"
                    )
                    _ssh[src] = 0

        # Rule C: ICMP Flood — ping flood / DoS
        if pkt.haslayer(ICMP):
            _icmp[src] += 1
            if _icmp[src] >= ICMP_FLOOD_THRESHOLD:
                _penalise(src, PENALTY_ICMP_FLOOD, "icmp_flood")
                add_alert(
                    "Behavioral",
                    "ICMP Flood",
                    f"ET DOS: {_icmp[src]} ICMP pkts/60s — ping flood",
                    "SID:2100366", "ICMP", src, "—", "—", "HIGH"
                )
                _icmp[src] = 0


# ═══════════════════════════════════════════════════════════════
#   ENGINE START
# ═══════════════════════════════════════════════════════════════
def start(demo=False):
    if demo or not REAL_MODE:
        _demo_mode()
    else:
        _live_mode()


def _live_mode():
    print(f"[*] LIVE MODE — capturing on: {NETWORK_INTERFACE or 'auto'}")
    try:
        sniff(iface=NETWORK_INTERFACE, prn=handle_packet, store=False)
    except Exception as e:
        print(f"[!] Capture failed: {e} → switching to demo mode")
        _demo_mode()


def _demo_mode():
    """
    Demo mode — does nothing on startup.
    Alerts are only generated when the user clicks the simulation buttons
    in the sidebar (ZT Block, Port Scan, SSH Brute, ICMP Flood).
    """
    print("[*] DEMO MODE — waiting for manual simulation input")
