"""
detector.py — Two-Layer Zero Trust Intrusion Detection & Prevention Engine

ARCHITECTURE:
  LAYER 1 — ZERO TRUST GATE (runs on every packet)
    Checks whether source IP is in TRUSTED_IPS.
    Unknown IP -> Score = 0 -> Policy = BLOCK (drops at Layer 1; Layer 2 does not run).

  LAYER 2 — BEHAVIORAL ANALYSIS (runs only for trusted / restricted IPs)
    60-second sliding-window inspection:
      - Port Scan (>= 10 unique dst ports / 60s) -> -40 trust
      - SSH Brute Force (>= 5 hits to :22 / 60s)  -> -60 trust
      - ICMP Flood (>= 20 ICMP packets / 60s)     -> -35 trust
      - TCP SYN Flood (>= 30 SYN packets / 60s)   -> -35 trust

  POLICY ENGINE & PREVENTION:
    Trust >= 70  -> ALLOW
    Trust 30-69  -> RESTRICT
    Trust < 30   -> BLOCK (Quarantined + Optional Windows Firewall Block)
"""

import atexit
import ctypes
import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

import logger_db

RULE_PREFIX = "ZT_IDPS_BLOCK_"


def _get_local_host_ips():
    ips = {"127.0.0.1", "192.168.1.1", "192.168.138.1", "192.168.138.2"}
    try:
        hostname = socket.gethostname()
        _, _, addr_list = socket.gethostbyname_ex(hostname)
        for addr in addr_list:
            if "." in addr:
                ips.add(addr)
    except Exception:
        pass
    # Also auto-protect active Windows default gateways (e.g., 10.71.182.101, 192.168.43.1)
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["ipconfig"], text=True, stderr=subprocess.DEVNULL, timeout=3
            )
            expect_gw_cont = False
            for line in out.splitlines():
                if "Default Gateway" in line or "IPv4 Address" in line:
                    for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line):
                        ips.add(match)
                    expect_gw_cont = "Default Gateway" in line
                elif expect_gw_cont and line.strip() and ":" not in line:
                    # Handle IPv4 gateway printed on indented continuation line below IPv6 gateway
                    for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line):
                        ips.add(match)
                else:
                    expect_gw_cont = False
        except Exception:
            pass
    return ips


# Host/infrastructure IPs that must never lock out this machine
PROTECTED_SELF_IPS = _get_local_host_ips()

# Whitelisted IPs allowed past Layer 1 (starts with local infrastructure)
TRUSTED_IPS = set(PROTECTED_SELF_IPS)

# Detection thresholds (60-second sliding window)
WINDOW_SECONDS = 60
PORT_SCAN_THRESHOLD = 10
ICMP_FLOOD_THRESHOLD = 20
SSH_BRUTE_THRESHOLD = 5
SYN_FLOOD_THRESHOLD = 30

# Trust penalties
PENALTY_PORT_SCAN = 40
PENALTY_ICMP_FLOOD = 35
PENALTY_SSH_BRUTE = 60
PENALTY_SYN_FLOOD = 35

# Shared runtime state
alerts = []               # Session alert feed
trust_store = {}          # ip -> {score, status, first_seen, packets, blocked_packets, violations}
normal_checks = []        # Verified ALLOW events from Normal Flow button
firewall_blocked = set()  # IPs currently blocked via Windows Firewall rule
_lock = threading.Lock()

# Sliding-window counters per IP
_port_events = defaultdict(deque)  # ip -> deque[(timestamp, dst_port)]
_ssh_events = defaultdict(deque)   # ip -> deque[timestamp]
_icmp_events = defaultdict(deque)  # ip -> deque[timestamp]
_syn_events = defaultdict(deque)   # ip -> deque[timestamp]
_outbound_peers = {}               # remote_ip -> last_outbound_timestamp

# Engine status
_stop_event = threading.Event()
_last_capture_error = None
firewall_enforcement_enabled = False

# Scapy availability check
try:
    from scapy.all import ICMP, IP, TCP, UDP, conf, get_if_list, sniff
    REAL_MODE = True
except Exception:
    REAL_MODE = False
    conf = None

    class IP:
        pass

    class TCP:
        pass

    class UDP:
        pass

    class ICMP:
        pass


def is_admin():
    """Return True if running with Administrator privileges on Windows."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_interfaces():
    """
    Return available capture interfaces as (label, scapy_name) tuples.
    Prioritizes VMware VMnet8 first, then active Wi-Fi/Ethernet adapters,
    skipping virtual noise adapters like WAN Miniport or Wi-Fi Direct.
    """
    if not REAL_MODE:
        return [("Demo / Cloud Mode (No Packet Driver)", None)]

    vmnet8_entry = None
    wifi_entries = []
    other_entries = []
    skip_words = ("loopback", "wan miniport", "wi-fi direct", "bluetooth")

    try:
        if conf is not None and hasattr(conf, "ifaces"):
            for iface_obj in conf.ifaces.values():
                desc = getattr(iface_obj, "description", "") or getattr(iface_obj, "name", "")
                dev = getattr(iface_obj, "network_name", None) or getattr(iface_obj, "name", None)
                ip_addr = getattr(iface_obj, "ip", "") or ""
                d_low = desc.lower()
                if not dev or any(w in d_low for w in skip_words):
                    continue
                label = f"{desc} ({ip_addr})" if ip_addr and ip_addr != "0.0.0.0" else desc
                if "vmnet8" in d_low or "192.168.138." in str(ip_addr):
                    vmnet8_entry = (f"{label} [VMware NAT]", dev)
                elif ("wi-fi" in d_low or "wireless" in d_low or "wlan" in d_low) and not str(ip_addr).startswith("169.254."):
                    wifi_entries.append((f"{label} [Wi-Fi]", dev))
                else:
                    other_entries.append((label, dev))
    except Exception:
        pass

    if not wifi_entries and not other_entries and vmnet8_entry is None:
        try:
            for dev in get_if_list():
                if "D2A922F5-B1A4-432E-B3EB-3B8FF4CC107D" in dev:
                    vmnet8_entry = ("VMware Network Adapter VMnet8 [VMware NAT]", dev)
                else:
                    other_entries.append((dev, dev))
        except Exception:
            pass

    ordered = []
    if vmnet8_entry:
        ordered.append(vmnet8_entry)
    ordered.extend(wifi_entries)
    ordered.extend(other_entries)
    ordered.append(("System Default (Auto)", None))
    return ordered


def get_default_interface():
    ifaces = list_interfaces()
    return ifaces[0][1] if ifaces else None


NETWORK_INTERFACE = get_default_interface()


# ── WINDOWS FIREWALL PREVENTION HELPERS ──────────────────────
def _is_safe_firewall_target(ip, manual=False):
    """
    Ensure we never block localhost, our own Windows adapters,
    virtual NAT gateways (.1/.2), or background public internet IPs.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False

    if ip in PROTECTED_SELF_IPS:
        return False
    if addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_unspecified:
        return False
    # Never block subnet gateway/router (.1 or .2)
    last_octet = int(str(addr).split(".")[-1])
    if last_octet in (1, 2, 255):
        return False
    # Auto-blocking only targets private/lab LAN IPs (e.g. Kali 192.168.138.135)
    if not manual and not addr.is_private:
        return False
    return True


def apply_firewall_block(ip, manual=False):
    """
    Create an inbound Windows Firewall block rule for the attacker IP.
    Returns (success: bool, message: str).
    """
    if not _is_safe_firewall_target(ip, manual=manual):
        return False, f"Protected or non-lab IP skipped ({ip})"

    if os.name != "nt" or not is_admin():
        return False, "Simulated policy quarantine (Windows Admin required for OS firewall)"

    if ip in firewall_blocked:
        return True, f"Already blocked in Windows Firewall ({ip})"

    rule_name = f"{RULE_PREFIX}{ip}"
    try:
        # Remove stale rule with same name first if any
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            capture_output=True, text=True, timeout=5,
        )
        res = subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}",
            ],
            capture_output=True, text=True, timeout=5,
        )
        if res.returncode == 0:
            firewall_blocked.add(ip)
            logger_db.log_trust_change(
                ip,
                trust_store.get(ip, {}).get("score", 0),
                trust_store.get(ip, {}).get("score", 0),
                "BLOCKED",
                "FIREWALL_BLOCK",
                f"Added Windows Firewall rule {rule_name}",
            )
            return True, f"Windows Firewall blocked {ip} ({rule_name})"
        return False, (res.stderr or res.stdout or "netsh failed").strip()
    except Exception as e:
        return False, str(e)


def remove_firewall_block(ip):
    """Delete the Windows Firewall block rule for an IP."""
    rule_name = f"{RULE_PREFIX}{ip}"
    firewall_blocked.discard(ip)
    if os.name != "nt" or not is_admin():
        return True, f"Removed policy quarantine for {ip}"

    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            capture_output=True, text=True, timeout=5,
        )
        logger_db.log_trust_change(
            ip,
            trust_store.get(ip, {}).get("score", 0),
            trust_store.get(ip, {}).get("score", 0),
            trust_store.get(ip, {}).get("status", "TRUSTED"),
            "FIREWALL_UNBLOCK",
            f"Removed Windows Firewall rule {rule_name}",
        )
        return True, f"Windows Firewall rule removed for {ip}"
    except Exception as e:
        return False, str(e)


def clear_all_firewall_rules():
    """Remove all firewall rules created by this ZT-IDPS session."""
    for ip in list(firewall_blocked):
        remove_firewall_block(ip)


def _cleanup_stale_firewall_rules():
    """Remove leftover ZT_IDPS_BLOCK_* rules from prior ungraceful exits."""
    if os.name != "nt" or not is_admin():
        return
    try:
        out = subprocess.check_output(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            text=True, stderr=subprocess.DEVNULL, timeout=5,
        )
        for line in out.splitlines():
            if RULE_PREFIX in line:
                rule_name = line.split(":", 1)[1].strip()
                if rule_name.startswith(RULE_PREFIX):
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                        capture_output=True, text=True, timeout=5,
                    )
    except Exception:
        pass


atexit.register(clear_all_firewall_rules)


# ── TRUST STORE & POLICY ENGINE ──────────────────────────────
def _score_to_status(score):
    if score >= 70:
        return "TRUSTED"
    if score >= 30:
        return "SUSPICIOUS"
    return "BLOCKED"


def _policy_action(src_ip):
    score = trust_store.get(src_ip, {}).get("score", 0)
    if score >= 70:
        return "ALLOW"
    if score >= 30:
        return "RESTRICT"
    return "BLOCK"


def _init_trust(ip):
    if ip not in trust_store:
        is_trusted = ip in TRUSTED_IPS
        trust_store[ip] = {
            "score": 100 if is_trusted else 0,
            "status": "TRUSTED" if is_trusted else "BLOCKED",
            "first_seen": datetime.now().strftime("%H:%M:%S"),
            "packets": 0,
            "blocked_packets": 0,
            "violations": 0,
        }


def _get_trust_status(ip):
    return _score_to_status(trust_store.get(ip, {}).get("score", 0))


def _penalise(ip, points, reason):
    """Reduce trust score for non-infrastructure IPs and enforce block if score < 30."""
    if ip not in trust_store:
        return
    old_score = trust_store[ip]["score"]
    if ip not in PROTECTED_SELF_IPS and points > 0:
        trust_store[ip]["score"] = max(0, old_score - points)
    trust_store[ip]["violations"] += 1
    new_score = trust_store[ip]["score"]
    new_status = _score_to_status(new_score)
    trust_store[ip]["status"] = new_status
    action = _policy_action(ip)

    if new_score != old_score:
        logger_db.log_trust_change(ip, old_score, new_score, new_status, action, reason)

    if action == "BLOCK" and firewall_enforcement_enabled:
        apply_firewall_block(ip, manual=False)


def _clear_ip_windows(ip):
    _port_events[ip].clear()
    _ssh_events[ip].clear()
    _icmp_events[ip].clear()
    _syn_events[ip].clear()


def trust_ip(ip, reason="Unblocked and whitelisted by admin"):
    """Whitelist an IP, remove any firewall block, and restore trust score to 100."""
    ip = ip.strip()
    if not ip:
        return
    with _lock:
        old_score = trust_store.get(ip, {}).get("score", 0)
        TRUSTED_IPS.add(ip)
        _init_trust(ip)
        trust_store[ip]["score"] = 100
        trust_store[ip]["status"] = "TRUSTED"
        _clear_ip_windows(ip)
        remove_firewall_block(ip)
        logger_db.log_trust_change(ip, old_score, 100, "TRUSTED", "ALLOW", reason)


def untrust_ip(ip, reason="Removed from whitelist by admin"):
    """Remove a non-infrastructure IP from TRUSTED_IPS and block it."""
    ip = ip.strip()
    if not ip or ip in PROTECTED_SELF_IPS:
        return False
    with _lock:
        old_score = trust_store.get(ip, {}).get("score", 0)
        TRUSTED_IPS.discard(ip)
        _init_trust(ip)
        trust_store[ip]["score"] = 0
        trust_store[ip]["status"] = "BLOCKED"
        _clear_ip_windows(ip)
        logger_db.log_trust_change(ip, old_score, 0, "BLOCKED", "BLOCK", reason)
        if firewall_enforcement_enabled:
            apply_firewall_block(ip, manual=True)
    return True


def quarantine_ip(ip, enforce_os_fw=True, reason="Manually blocked by admin"):
    """Immediately drop trust score to 0 and apply firewall block if enabled."""
    ip = ip.strip()
    if not ip or ip in PROTECTED_SELF_IPS:
        return False, "Cannot block protected local infrastructure IP."
    with _lock:
        old_score = trust_store.get(ip, {}).get("score", 0)
        TRUSTED_IPS.discard(ip)
        _init_trust(ip)
        trust_store[ip]["score"] = 0
        trust_store[ip]["status"] = "BLOCKED"
        logger_db.log_trust_change(ip, old_score, 0, "BLOCKED", "BLOCK", reason)
        if enforce_os_fw:
            ok, msg = apply_firewall_block(ip, manual=True)
            return True, msg
        return True, f"Policy quarantined {ip} (Score 0 / BLOCK)"


# ── REASON GENERATOR ─────────────────────────────────────────
_REASONS = {
    "Zero Trust Violation": (
        "Source IP is not in the trusted whitelist. "
        "Zero Trust Layer 1 denied access before further inspection."
    ),
    "Port Scan": (
        "Host probed >= 10 distinct destination ports inside a 60s window — "
        "consistent with automated Nmap port scanning."
    ),
    "SSH Brute Force": (
        "Repeated TCP connection attempts to port 22 inside a 60s window — "
        "consistent with an automated SSH credential brute-force attack."
    ),
    "ICMP Flood": (
        "ICMP Echo packet volume exceeded threshold in a 60s window — "
        "consistent with a ping flood / Denial-of-Service attempt."
    ),
    "TCP SYN Flood": (
        "Excessive half-open TCP SYN connection requests in a 60s window — "
        "consistent with a SYN flood DoS/DDoS attack against a service port."
    ),
}


def add_alert(layer, attack_type, signature, sid, proto, src_ip, src_port, dst_port, severity):
    now = datetime.now()
    action = _policy_action(src_ip)
    alert = {
        "Time": now.strftime("%H:%M:%S"),
        "Layer": layer,
        "Type": attack_type,
        "Signature": signature,
        "SID": sid,
        "Protocol": proto,
        "Source IP": src_ip,
        "Src Port": str(src_port),
        "Dst Port": str(dst_port),
        "Severity": severity,
        "Action": action,
        "Reason": _REASONS.get(attack_type, "Suspicious traffic pattern detected."),
    }
    alerts.append(alert)
    logger_db.log_alert(alert)
    print(f"[{layer:10}] {severity:8} | {action:8} | {attack_type:22} | {src_ip}")
    return alert


# ── SLIDING WINDOW & REAL PACKET HANDLER ─────────────────────
def _prune_window(ip, now):
    cutoff = now - WINDOW_SECONDS
    while _port_events[ip] and _port_events[ip][0][0] < cutoff:
        _port_events[ip].popleft()
    while _ssh_events[ip] and _ssh_events[ip][0] < cutoff:
        _ssh_events[ip].popleft()
    while _icmp_events[ip] and _icmp_events[ip][0] < cutoff:
        _icmp_events[ip].popleft()
    while _syn_events[ip] and _syn_events[ip][0] < cutoff:
        _syn_events[ip].popleft()


def _is_inbound_attack_or_unsolicited(pkt, src, src_addr, now):
    """
    Keep true Zero Trust inspection for unsolicited inbound packets (both LAN
    and external), while ignoring return packets for outbound browser/OS
    connections initiated by this host.
    """
    is_outbound_reply = (now - _outbound_peers.get(src, 0)) <= 120

    if pkt.haslayer(TCP):
        flags = int(pkt[TCP].flags)
        is_syn_only = bool(flags & 0x02) and not bool(flags & 0x10)
        if is_syn_only:
            return True  # New inbound connection / scan / SYN flood — always inspect
        # Ignore established ACK/FIN reply traffic from remote web/cloud servers
        if is_outbound_reply or (not src_addr.is_private and int(pkt[TCP].sport) in (80, 443, 53)):
            return False
        # Ignore established ACK-only replies to already open private sockets
        if bool(flags & 0x10) and not src_addr.is_private:
            return False
        return True

    if pkt.haslayer(ICMP):
        # ICMP type 8 = Echo Request (ping attack); type 0 = Echo Reply to our own ping
        if int(pkt[ICMP].type) == 0 and (is_outbound_reply or not src_addr.is_private):
            return False
        return True

    if pkt.haslayer(UDP):
        sport = int(pkt[UDP].sport)
        if sport in (67, 68) or is_outbound_reply or (not src_addr.is_private and sport in (53, 80, 443, 123)):
            return False
        return True

    return not is_outbound_reply


def handle_packet(pkt):
    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    now = time.time()

    try:
        src_addr = ipaddress.ip_address(src)
        dst_addr = ipaddress.ip_address(dst)
    except ValueError:
        return

    # Ignore broadcast, multicast (mDNS/SSDP), and link-local chatter
    if (
        dst_addr.is_multicast
        or dst_addr.is_unspecified
        or dst_addr.is_link_local
        or dst == "255.255.255.255"
        or dst.endswith(".255")
        or src_addr.is_multicast
        or src_addr.is_unspecified
        or src_addr.is_link_local
        or src.endswith(".255")
    ):
        return

    # Record outbound traffic initiated by this host so its return replies are not flagged
    if src in PROTECTED_SELF_IPS:
        with _lock:
            _init_trust(src)
            trust_store[src]["packets"] += 1
            _outbound_peers[dst] = now
        return

    # Only inspect traffic actually targeting this protected host
    if dst not in PROTECTED_SELF_IPS:
        return

    # Exempt legitimate return traffic for outbound web/OS sessions while keeping Zero Trust for unsolicited probes
    if not _is_inbound_attack_or_unsolicited(pkt, src, src_addr, now):
        return

    with _lock:
        _init_trust(src)
        trust_store[src]["packets"] += 1
        _prune_window(src, now)

        # ── LAYER 1: ZERO TRUST GATE ─────────────────────────
        if _get_trust_status(src) == "BLOCKED":
            trust_store[src]["blocked_packets"] += 1
            if trust_store[src]["violations"] == 0:
                trust_store[src]["violations"] = 1
                logger_db.log_trust_change(
                    src, 0, 0, "BLOCKED", "BLOCK", "Unknown IP blocked at Layer 1 ZT Gate"
                )
                if firewall_enforcement_enabled:
                    apply_firewall_block(src, manual=False)
                add_alert(
                    "ZT Gate",
                    "Zero Trust Violation",
                    "ZT-POLICY: Unknown source — not in trusted whitelist",
                    "SID:9001", "IP", src, "—", "—", "MEDIUM",
                )
            return  # Hard stop — untrusted sources never pass to Layer 2

        # ── LAYER 2: BEHAVIORAL ANALYSIS ─────────────────────
        if pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            src_port = pkt[TCP].sport
            is_syn = bool(int(pkt[TCP].flags) & 0x02) and not bool(int(pkt[TCP].flags) & 0x10)

            _port_events[src].append((now, dst_port))
            unique_ports = {p for _, p in _port_events[src]}
            if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                count = len(unique_ports)
                _penalise(src, PENALTY_PORT_SCAN, f"Port scan ({count} ports in 60s)")
                add_alert(
                    "Behavioral",
                    "Port Scan",
                    f"ET SCAN: {count} unique ports probed in 60s — Nmap sweep",
                    "SID:2001219", "TCP", src, src_port, "*", "HIGH",
                )
                _port_events[src].clear()
                _syn_events[src].clear()
                return

            if dst_port == 22:
                _ssh_events[src].append(now)
                if len(_ssh_events[src]) >= SSH_BRUTE_THRESHOLD:
                    attempts = len(_ssh_events[src])
                    _penalise(src, PENALTY_SSH_BRUTE, f"SSH brute force ({attempts} attempts in 60s)")
                    add_alert(
                        "Behavioral",
                        "SSH Brute Force",
                        f"ET BRUTE: {attempts} SSH attempts in 60s — credential attack",
                        "SID:2001220", "TCP", src, src_port, "22", "CRITICAL",
                    )
                    _ssh_events[src].clear()
                    _syn_events[src].clear()
                    return

            if is_syn:
                _syn_events[src].append(now)
                if len(_syn_events[src]) >= SYN_FLOOD_THRESHOLD:
                    syn_cnt = len(_syn_events[src])
                    _penalise(src, PENALTY_SYN_FLOOD, f"TCP SYN flood ({syn_cnt} SYNs in 60s)")
                    add_alert(
                        "Behavioral",
                        "TCP SYN Flood",
                        f"ET DOS: {syn_cnt} TCP SYN packets to :{dst_port} in 60s — SYN flood",
                        "SID:2100498", "TCP", src, src_port, str(dst_port), "HIGH",
                    )
                    _syn_events[src].clear()
                    return

        if pkt.haslayer(ICMP):
            _icmp_events[src].append(now)
            if len(_icmp_events[src]) >= ICMP_FLOOD_THRESHOLD:
                pings = len(_icmp_events[src])
                _penalise(src, PENALTY_ICMP_FLOOD, f"ICMP flood ({pings} packets in 60s)")
                add_alert(
                    "Behavioral",
                    "ICMP Flood",
                    f"ET DOS: {pings} ICMP packets in 60s — ping flood detected",
                    "SID:2100366", "ICMP", src, "—", "—", "HIGH",
                )
                _icmp_events[src].clear()


# ── DEMO / SIMULATION HELPERS ────────────────────────────────
def simulate_normal_traffic(ip="192.168.56.10"):
    with _lock:
        TRUSTED_IPS.add(ip)
        _init_trust(ip)
        trust_store[ip]["score"] = max(trust_store[ip]["score"], 85)
        trust_store[ip]["status"] = _score_to_status(trust_store[ip]["score"])
        trust_store[ip]["packets"] += 10
        entry = {
            "Time": datetime.now().strftime("%H:%M:%S"),
            "Source IP": ip,
            "Trust Score": trust_store[ip]["score"],
            "Action": "ALLOW",
        }
        normal_checks.append(entry)
        logger_db.log_trust_change(
            ip, trust_store[ip]["score"], trust_store[ip]["score"],
            "TRUSTED", "ALLOW", "Normal traffic verified — below behavioral thresholds",
        )
        return entry


def simulate_event(layer, atype, sig, sid, proto, ip, sp, dp, sev, pkt_count=15):
    with _lock:
        if layer == "ZT Gate":
            TRUSTED_IPS.discard(ip)
            _init_trust(ip)
            old_score = trust_store[ip]["score"]
            trust_store[ip]["score"] = 0
            trust_store[ip]["status"] = "BLOCKED"
            trust_store[ip]["violations"] += 1
            trust_store[ip]["packets"] += 1
            trust_store[ip]["blocked_packets"] += 1
            logger_db.log_trust_change(
                ip, old_score, 0, "BLOCKED", "BLOCK", "ZT Gate blocked unknown IP"
            )
            if firewall_enforcement_enabled:
                apply_firewall_block(ip, manual=False)
        elif layer == "Behavioral":
            TRUSTED_IPS.add(ip)
            _init_trust(ip)
            if trust_store[ip]["score"] == 0 and trust_store[ip]["violations"] == 0:
                trust_store[ip]["score"] = 100
                trust_store[ip]["status"] = "TRUSTED"
            trust_store[ip]["packets"] += int(pkt_count)
            penalty = {
                "Port Scan": PENALTY_PORT_SCAN,
                "SSH Brute Force": PENALTY_SSH_BRUTE,
                "ICMP Flood": PENALTY_ICMP_FLOOD,
                "TCP SYN Flood": PENALTY_SYN_FLOOD,
            }.get(atype, 25)
            _penalise(ip, penalty, f"Simulated {atype}")

        return add_alert(layer, atype, sig, sid, proto, ip, sp, dp, sev)


def clear_session():
    with _lock:
        alerts.clear()
        trust_store.clear()
        normal_checks.clear()
        _port_events.clear()
        _ssh_events.clear()
        _icmp_events.clear()
        _syn_events.clear()
        _outbound_peers.clear()


# ── ENGINE LIFECYCLE ─────────────────────────────────────────
def get_last_error():
    return _last_capture_error


def start(demo=False, iface=None):
    global _last_capture_error
    if demo or not REAL_MODE:
        _demo_mode()
        return

    _cleanup_stale_firewall_rules()
    _stop_event.clear()
    _last_capture_error = None
    _live_mode(iface if iface is not None else NETWORK_INTERFACE)


def stop_live():
    _stop_event.set()


def _live_mode(iface):
    global _last_capture_error
    print(f"[*] LIVE MODE — capturing on: {iface or 'auto'}")
    try:
        sniff(
            iface=iface,
            prn=handle_packet,
            store=False,
            stop_filter=lambda _: _stop_event.is_set(),
        )
    except Exception as e:
        _last_capture_error = str(e)
        print(f"[!] Capture failed: {e} -> falling back to demo mode")
        _demo_mode()


def _demo_mode():
    print("[*] DEMO MODE — ready for simulation or live capture")
