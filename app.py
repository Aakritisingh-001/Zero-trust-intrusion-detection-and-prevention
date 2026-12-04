"""
app.py — Zero Trust Intrusion Detection & Prevention System Dashboard

Run (Demo Mode):  python -m streamlit run app.py
Run (Live Mode):  python -m streamlit run app.py -- --live
"""

import datetime
import ipaddress
import os
import random
import sys
import threading
import time

import pandas as pd
import streamlit as st

import detector
import logger_db

LIVE_MODE_ARG = "--live" in sys.argv

# ── PAGE CONFIG ──────────────────────────────────────────────
st.set_page_config(
    page_title="Zero Trust IDPS",
    page_icon=None,
    layout="wide",
)

# ── CSS ──────────────────────────────────────────────────────
st.markdown(
    """
<style>
  #MainMenu, footer { visibility: hidden; }
  header[data-testid="stHeader"] { background: transparent; }
  .block-container { padding: 1rem 2rem 1.2rem; }

  section[data-testid="stSidebar"] > div { background: #0f172a; }
  section[data-testid="stSidebar"] p,
  section[data-testid="stSidebar"] span,
  section[data-testid="stSidebar"] label { color: #94a3b8 !important; }
  section[data-testid="stSidebar"] h2,
  section[data-testid="stSidebar"] h3 { color: #f1f5f9 !important; }
  section[data-testid="stSidebar"] .stButton > button {
    width: 100%; background: #1e293b; color: #cbd5e1;
    border: 1px solid #334155; border-radius: 6px;
    font-size: 12px; font-weight: 600; transition: all 0.15s;
  }
  section[data-testid="stSidebar"] .stButton > button:hover {
    background: #2563eb; border-color: #2563eb; color: #fff;
  }

  [data-testid="stMetricValue"] {
    font-size: 1.9rem !important;
    font-weight: 800 !important;
    font-family: 'Courier New', monospace !important;
  }
  [data-testid="stMetricLabel"] {
    font-size: 0.68rem !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.05em !important;
  }

  div[data-testid="stHorizontalBlock"] .stButton > button {
    border-radius: 5px;
    font-size: 13px;
    font-weight: 600;
    padding: 6px 0;
    border: 1px solid #334155;
  }
</style>
""",
    unsafe_allow_html=True,
)


# ── ENGINE STARTUP (ONCE PER SESSION) ────────────────────────
if "started" not in st.session_state:
    st.session_state.started = True
    st.session_state.start_time = datetime.datetime.now()
    st.session_state.live_enabled = LIVE_MODE_ARG and detector.REAL_MODE
    st.session_state.selected_iface = detector.get_default_interface()
    if st.session_state.live_enabled:
        detector.firewall_enforcement_enabled = detector.is_admin()
        threading.Thread(
            target=detector.start,
            kwargs={"demo": False, "iface": st.session_state.selected_iface},
            daemon=True,
        ).start()
    else:
        detector.firewall_enforcement_enabled = False
        detector.start(demo=True)


def uptime():
    d = datetime.datetime.now() - st.session_state.start_time
    h, r = divmod(int(d.total_seconds()), 3600)
    m, s = divmod(r, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


# ── SIDEBAR ──────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## ZT-IDPS")
    st.caption("Zero Trust Intrusion Detection & Prevention System")
    st.divider()

    is_live = st.session_state.get("live_enabled", False) and detector.REAL_MODE
    admin_ok = detector.is_admin()
    is_windows = os.name == "nt"
    db_alerts_total, db_trust_total = logger_db.get_db_counts()

    if is_live:
        mode_text = "LIVE CAPTURE"
        engine_text = "Scapy / Npcap Packet Capture"
    elif is_windows:
        mode_text = "DEMO MODE"
        engine_text = "Interactive Simulation"
    else:
        mode_text = "CLOUD SIMULATION"
        engine_text = "Interactive Zero Trust Engine"

    st.markdown(f"**Mode: {mode_text}**")
    st.caption(f"Uptime: `{uptime()}`")
    st.caption(f"Engine: {engine_text}")
    st.caption(f"Audit DB: `{db_alerts_total}` alerts | `{db_trust_total}` policy logs")

    # Show Live Capture, Interface, Firewall & Kali controls when launched in Live Mode
    show_live_panel = LIVE_MODE_ARG and detector.REAL_MODE
    iface_options = detector.list_interfaces() if show_live_panel else []
    iface_labels = [lbl for lbl, _ in iface_options]
    iface_map = dict(iface_options)
    has_vmnet8 = any("192.168.138." in lbl or "vmnet8" in lbl.lower() for lbl in iface_labels)

    if show_live_panel and iface_labels:
        chosen_lbl = st.selectbox("Capture Interface", iface_labels, index=0)
        chosen_dev = iface_map[chosen_lbl]
        if chosen_dev != st.session_state.get("selected_iface"):
            st.session_state.selected_iface = chosen_dev
            if is_live:
                detector.stop_live()
                threading.Thread(
                    target=detector.start,
                    kwargs={"demo": False, "iface": chosen_dev},
                    daemon=True,
                ).start()
                st.rerun()

        col_a, col_b = st.columns(2)
        with col_a:
            if st.button("Start Live") and not is_live:
                st.session_state.live_enabled = True
                threading.Thread(
                    target=detector.start,
                    kwargs={"demo": False, "iface": st.session_state.selected_iface},
                    daemon=True,
                ).start()
                st.rerun()
        with col_b:
            if st.button("Stop Live") and is_live:
                detector.stop_live()
                st.session_state.live_enabled = False
                detector.firewall_enforcement_enabled = False
                st.rerun()

        if is_windows:
            st.caption(f"Admin Firewall: {'Enabled' if admin_ok else 'Disabled (Run as Admin)'}")
            fw_toggle = st.checkbox(
                "Active Windows Firewall Block",
                value=detector.firewall_enforcement_enabled,
                disabled=(not admin_ok),
            )
            detector.firewall_enforcement_enabled = bool(fw_toggle and admin_ok)

    auto_refresh = st.checkbox("Auto-refresh (2s)", value=is_live) if show_live_panel else False

    cap_err = detector.get_last_error()
    if cap_err:
        st.warning(f"Capture notice: {cap_err}")

    if is_live and has_vmnet8:
        st.divider()
        st.markdown("**Kali VM Control**")
        KALI_IP = "192.168.138.135"
        kali_trusted = KALI_IP in detector.TRUSTED_IPS
        if kali_trusted:
            st.markdown(
                f"""
                <div style='background:#14532d;border-radius:6px;padding:8px 10px;
                            margin-bottom:6px;font-size:11px;color:#86efac'>
                  Kali VM ({KALI_IP}) is TRUSTED<br>
                  <span style='color:#4ade80'>Layer 2 behavioral monitoring active</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Untrust Kali (Layer 1 Demo)"):
                detector.untrust_ip(KALI_IP, reason="Switched to Layer 1 ZT Gate demo")
                detector.clear_session()
                st.rerun()
        else:
            st.markdown(
                f"""
                <div style='background:#4c1d1d;border-radius:6px;padding:8px 10px;
                            margin-bottom:6px;font-size:11px;color:#fca5a5'>
                  Kali VM ({KALI_IP}) is UNTRUSTED<br>
                  <span style='color:#f87171'>Layer 1 ZT Gate blocks first packet</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("Trust Kali VM (Layer 2 Demo)"):
                detector.clear_session()
                detector.trust_ip(KALI_IP, reason="Added Kali VM for Layer 2 insider-threat demo")
                st.rerun()

    st.divider()

    st.markdown("**Two-Layer Zero Trust Rules**")
    st.markdown(
        f"""
        <div style='background:#1e293b;border-radius:8px;padding:10px 12px;
                    border-left:3px solid #2563eb;font-size:11px;color:#94a3b8'>
          <b style='color:#e2e8f0'>Layer 1 — ZT Gate</b><br>
          Unknown IP &rarr; Score 0 &rarr; BLOCK<br><br>
          <b style='color:#e2e8f0'>Layer 2 — Behavioral (60s window)</b><br>
          Port Scan: &ge;{detector.PORT_SCAN_THRESHOLD} ports (-40)<br>
          SSH Brute: &ge;{detector.SSH_BRUTE_THRESHOLD} hits on :22 (-60)<br>
          ICMP Flood: &ge;{detector.ICMP_FLOOD_THRESHOLD} pings (-{detector.PENALTY_ICMP_FLOOD})<br>
          SYN Flood: &ge;{detector.SYN_FLOOD_THRESHOLD} SYNs (-{detector.PENALTY_SYN_FLOOD})<br><br>
          <span style='color:#16a34a;font-weight:700'>ALLOW</span> &ge; 70 &nbsp;|&nbsp;
          <span style='color:#d97706;font-weight:700'>RESTRICT</span> 30&ndash;69 &nbsp;|&nbsp;
          <span style='color:#dc2626;font-weight:700'>BLOCK</span> &lt; 30
        </div>
        """,
        unsafe_allow_html=True,
    )


# ── HEADER ───────────────────────────────────────────────────
fw_badge = (
    "<span style='color:#22c55e;font-weight:700'>OS Firewall Block: ON</span>"
    if detector.firewall_enforcement_enabled
    else "<span style='color:#94a3b8'>Policy Quarantine Mode</span>"
)
st.markdown(
    f"""
<div style='background:linear-gradient(135deg,#0f172a,#1e293b);
            border-radius:10px;padding:14px 22px;margin-bottom:14px;
            border-left:4px solid #2563eb'>
  <div style='font-size:20px;font-weight:800;color:#f1f5f9;letter-spacing:-0.3px'>
    Zero Trust Intrusion Detection &amp; Prevention System
  </div>
  <div style='font-size:11.5px;color:#94a3b8;margin-top:3px'>
    <span style='color:#3b82f6;font-weight:600'>Core Principle:</span>
    Never Trust, Always Verify &mdash; Layer 1 ZT Gate &rarr; Layer 2 Behavioral Analysis &rarr; Allow / Restrict / Block
    &nbsp;|&nbsp; {fw_badge}
  </div>
</div>
""",
    unsafe_allow_html=True,
)

# ── METRIC CARDS ─────────────────────────────────────────────
all_alerts = list(detector.alerts)
total = len(all_alerts)
zt_blocked = sum(1 for a in all_alerts if a["Layer"] == "ZT Gate")
behavioral = sum(1 for a in all_alerts if a["Layer"] == "Behavioral")
blocked_c = sum(1 for a in all_alerts if a["Action"] == "BLOCK")
restrict_c = sum(1 for a in all_alerts if a["Action"] == "RESTRICT")
quarantined_ips = [
    ip for ip, info in detector.trust_store.items() if info.get("status") == "BLOCKED"
]

c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total Alerts", total, "All events")
c2.metric("L1 Blocked", zt_blocked, "ZT Gate")
c3.metric("L2 Alerts", behavioral, "60s window")
c4.metric("Policy Block", blocked_c, "Score < 30")
c5.metric("Restricted", restrict_c, "Score 30-69")
if detector.firewall_enforcement_enabled:
    c6.metric("OS Blocked", len(detector.firewall_blocked), "Firewall")
else:
    c6.metric("Quarantined", len(quarantined_ips), "Blocked IPs")

st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)

# ── 3 PURPOSE-BUILT TABS ─────────────────────────────────────
tab_live, tab_firewall, tab_audit = st.tabs([
    "Live Monitor",
    "Firewall & Access Control",
    "Audit Logs (SQLite)",
])


# ═════════════════════════════════════════════════════════════
#   TAB 1: LIVE MONITOR
# ═════════════════════════════════════════════════════════════
with tab_live:
    st.markdown(
        """
        <div style='font-size:12px;font-weight:700;color:#64748b;
                    text-transform:uppercase;letter-spacing:0.06em;margin-bottom:6px'>
          Simulate Traffic &amp; Attacks
        </div>
        """,
        unsafe_allow_html=True,
    )

    b1, b2, b3, b4, b5, b6, b7 = st.columns(7)
    with b1:
        if st.button("ZT Block", width="stretch"):
            detector.simulate_event(
                "ZT Gate", "Zero Trust Violation",
                "ZT-POLICY: Unknown source — not in trusted whitelist",
                "SID:9001", "IP", "192.168.56.105", "—", "—", "MEDIUM",
            )
            st.rerun()
    with b2:
        if st.button("Normal Flow", width="stretch"):
            res = detector.simulate_normal_traffic("192.168.56.10")
            st.session_state["last_normal_check"] = res
            st.rerun()
    with b3:
        if st.button("Port Scan", width="stretch"):
            n = random.randint(12, 28)
            detector.simulate_event(
                "Behavioral", "Port Scan",
                f"ET SCAN: {n} unique ports probed in 60s — Nmap sweep",
                "SID:2001219", "TCP", "192.168.56.101",
                str(random.randint(40000, 65535)), "*", "HIGH", pkt_count=n,
            )
            st.rerun()
    with b4:
        if st.button("SSH Brute", width="stretch"):
            n = random.randint(6, 18)
            detector.simulate_event(
                "Behavioral", "SSH Brute Force",
                f"ET BRUTE: {n} SSH attempts in 60s — credential attack",
                "SID:2001220", "TCP", "192.168.56.102",
                str(random.randint(40000, 65535)), "22", "CRITICAL", pkt_count=n,
            )
            st.rerun()
    with b5:
        if st.button("ICMP Flood", width="stretch"):
            n = random.randint(25, 80)
            detector.simulate_event(
                "Behavioral", "ICMP Flood",
                f"ET DOS: {n} ICMP packets in 60s — ping flood",
                "SID:2100366", "ICMP", "192.168.56.101", "—", "—", "HIGH", pkt_count=n,
            )
            st.rerun()
    with b6:
        if st.button("SYN Flood", width="stretch"):
            n = random.randint(32, 95)
            detector.simulate_event(
                "Behavioral", "TCP SYN Flood",
                f"ET DOS: {n} TCP SYN packets to :80 in 60s — SYN flood",
                "SID:2100498", "TCP", "192.168.56.103",
                str(random.randint(40000, 65535)), "80", "HIGH", pkt_count=n,
            )
            st.rerun()
    with b7:
        if st.button("Clear", width="stretch"):
            detector.clear_session()
            st.session_state.pop("last_normal_check", None)
            st.rerun()

    if "last_normal_check" in st.session_state:
        nc = st.session_state["last_normal_check"]
        st.success(
            f"Normal Flow ({nc['Source IP']}) — Score: {nc['Trust Score']}/100 | Action: {nc['Action']}"
        )

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    col_trust, col_break = st.columns([3, 2])

    with col_trust:
        st.markdown(
            """
            <div style='font-size:15px;font-weight:700;color:#0f172a;margin-bottom:6px'>
              Trust Store
            </div>
            """,
            unsafe_allow_html=True,
        )

        ts = dict(detector.trust_store)
        if ts:
            rows = []
            for ip, info in ts.items():
                if ip in detector.firewall_blocked:
                    enf_state = "OS Blocked"
                elif info.get("status") == "BLOCKED":
                    enf_state = "Quarantined"
                elif info.get("status") == "SUSPICIOUS":
                    enf_state = "Restricted"
                else:
                    enf_state = "Allowed"
                rows.append({
                    "IP Address": ip,
                    "Score": info.get("score", 0),
                    "Status": info.get("status", "BLOCKED"),
                    "Policy": detector._policy_action(ip),
                    "Enforcement": enf_state,
                    "Viol.": info.get("violations", 0),
                    "Pkts": info.get("packets", 0),
                    "First Seen": info.get("first_seen", "—"),
                })
            df_trust = pd.DataFrame(rows).sort_values("Score")

            def colour_status(val):
                if val in ("TRUSTED", "ALLOW", "Allowed"):
                    return "color:#16a34a; font-weight:bold"
                if val in ("SUSPICIOUS", "RESTRICT", "Restricted"):
                    return "color:#d97706; font-weight:bold"
                if val in ("BLOCKED", "BLOCK", "OS Blocked", "Quarantined"):
                    return "color:#dc2626; font-weight:bold"
                return ""

            def colour_score(val):
                if isinstance(val, int):
                    if val >= 70:
                        return "color:#16a34a; font-weight:bold"
                    if val >= 30:
                        return "color:#d97706; font-weight:bold"
                    return "color:#dc2626; font-weight:bold"
                return ""

            styled_trust = (
                df_trust.style
                .map(colour_status, subset=["Status", "Policy", "Enforcement"])
                .map(colour_score, subset=["Score"])
            )
            st.dataframe(
                styled_trust,
                hide_index=True,
                width="stretch",
                column_config={
                    "IP Address": st.column_config.TextColumn("IP Address", width="medium"),
                    "Score": st.column_config.NumberColumn("Score", width="small"),
                    "Status": st.column_config.TextColumn("Status", width="medium"),
                    "Policy": st.column_config.TextColumn("Policy", width="small"),
                    "Enforcement": st.column_config.TextColumn("Enforcement", width="small"),
                    "Viol.": st.column_config.NumberColumn("Viol.", width="small"),
                    "Pkts": st.column_config.NumberColumn("Pkts", width="small"),
                    "First Seen": st.column_config.TextColumn("First Seen", width="small"),
                },
            )
        else:
            st.markdown(
                """
                <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                            padding:20px;text-align:center;color:#64748b;font-size:13px'>
                  No IPs tracked yet.
                </div>
                """,
                unsafe_allow_html=True,
            )

    with col_break:
        st.markdown(
            """
            <div style='font-size:15px;font-weight:700;color:#0f172a;margin-bottom:6px'>
              Detection Breakdown
            </div>
            """,
            unsafe_allow_html=True,
        )

        scan_c = sum(1 for a in all_alerts if "Port Scan" in a["Type"])
        flood_c = sum(1 for a in all_alerts if "ICMP" in a["Type"])
        syn_c = sum(1 for a in all_alerts if "SYN Flood" in a["Type"])
        brute_c = sum(1 for a in all_alerts if "SSH" in a["Type"])
        zt_c = sum(1 for a in all_alerts if "Zero Trust" in a["Type"])
        max_c = max(zt_c, brute_c, scan_c, flood_c, syn_c, 1)

        for label, count, layer_tag, bar_color, text_color in [
            ("ZT Gate Violation", zt_c, "L1", "#2563eb", "#60a5fa"),
            ("SSH Brute Force", brute_c, "L2", "#dc2626", "#fca5a5"),
            ("Port Scan", scan_c, "L2", "#ea580c", "#fdba74"),
            ("ICMP Flood", flood_c, "L2", "#16a34a", "#86efac"),
            ("TCP SYN Flood", syn_c, "L2", "#9333ea", "#d8b4fe"),
        ]:
            fill_pct = int((count / max_c) * 100) if max_c > 0 else 0
            st.markdown(
                f"""
                <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                            padding:10px 14px;margin-bottom:6px'>
                  <div style='display:flex;justify-content:space-between;
                              align-items:center;margin-bottom:5px'>
                    <div>
                      <span style='color:#e2e8f0;font-size:13px;font-weight:600'>{label}</span>
                      <span style='margin-left:8px;font-size:9px;font-weight:700;
                                   background:#1e293b;color:#94a3b8;padding:2px 7px;
                                   border-radius:10px'>{layer_tag}</span>
                    </div>
                    <span style='color:{text_color};font-size:20px;font-weight:800;
                                 font-family:"Courier New",monospace'>{count}</span>
                  </div>
                  <div style='background:#1e293b;border-radius:4px;height:6px'>
                    <div style='background:{bar_color};width:{fill_pct}%;height:6px;border-radius:4px'></div>
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        allow_c = len(detector.normal_checks) + sum(1 for a in all_alerts if a["Action"] == "ALLOW")
        st.markdown(
            f"""
            <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                        padding:10px 14px;margin-top:4px'>
              <div style='font-size:11px;font-weight:700;color:#64748b;
                          text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px'>
                Policy Decisions
              </div>
              <div style='display:flex;gap:6px'>
                <div style='flex:1;background:#1e293b;border-radius:6px;padding:7px;text-align:center'>
                  <div style='color:#16a34a;font-size:18px;font-weight:800;font-family:monospace'>{allow_c}</div>
                  <div style='color:#64748b;font-size:10px;font-weight:600'>ALLOW</div>
                </div>
                <div style='flex:1;background:#1e293b;border-radius:6px;padding:7px;text-align:center'>
                  <div style='color:#d97706;font-size:18px;font-weight:800;font-family:monospace'>{restrict_c}</div>
                  <div style='color:#64748b;font-size:10px;font-weight:600'>RESTRICT</div>
                </div>
                <div style='flex:1;background:#1e293b;border-radius:6px;padding:7px;text-align:center'>
                  <div style='color:#dc2626;font-size:18px;font-weight:800;font-family:monospace'>{blocked_c}</div>
                  <div style='color:#64748b;font-size:10px;font-weight:600'>BLOCK</div>
                </div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.divider()

    st.markdown(
        f"""
        <div style='display:flex;justify-content:space-between;align-items:center;margin-bottom:6px'>
          <div style='font-size:15px;font-weight:700;color:#0f172a'>Live Alert Log</div>
          <div style='font-size:11px;color:#e2e8f0;background:#1e293b;padding:3px 10px;
                      border-radius:10px;border:1px solid #334155'>{total} events</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if all_alerts:
        df_alerts = pd.DataFrame(list(reversed(all_alerts)))

        def style_row(row):
            colours = {
                "CRITICAL": "background-color:#fff0f0; color:#7f1d1d",
                "HIGH": "background-color:#fff7ed; color:#7c2d12",
                "MEDIUM": "background-color:#fefce8; color:#713f12",
            }
            c = colours.get(row["Severity"], "background-color:#f8fafc; color:#334155")
            return [c] * len(row)

        def colour_action(val):
            if val == "ALLOW":
                return "color:#16a34a; font-weight:700"
            if val == "RESTRICT":
                return "color:#d97706; font-weight:700"
            if val == "BLOCK":
                return "color:#dc2626; font-weight:700"
            return ""

        styled_df = df_alerts.style.apply(style_row, axis=1).map(colour_action, subset=["Action"])
        st.dataframe(styled_df, hide_index=True, width="stretch")
    else:
        st.markdown(
            """
            <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                        padding:20px;text-align:center;color:#64748b;font-size:13px'>
              Monitoring active. No alerts yet.
            </div>
            """,
            unsafe_allow_html=True,
        )


# ═════════════════════════════════════════════════════════════
#   TAB 2: FIREWALL & ACCESS CONTROL (BLOCK / UNBLOCK / ALLOW)
# ═════════════════════════════════════════════════════════════
with tab_firewall:
    fw_mode_txt = "Active (Windows Firewall)" if detector.firewall_enforcement_enabled else "Policy Quarantine"
    st.markdown(f"### Firewall & Access Control &nbsp; `{fw_mode_txt}`")

    col_ctrl, col_wl = st.columns(2)

    with col_ctrl:
        st.markdown("#### Blocked & Restricted IPs (Unblock / Block)")
        seen_ips = sorted(detector.trust_store.keys())
        if seen_ips:
            selected_ip = st.selectbox("Select Seen IP Address", seen_ips)
            info = detector.trust_store[selected_ip]
            cur_policy = detector._policy_action(selected_ip)
            if selected_ip in detector.firewall_blocked:
                enf_txt = "Active in Windows Firewall"
            elif detector.firewall_enforcement_enabled:
                enf_txt = "Not in OS Firewall"
            elif info["status"] == "BLOCKED":
                enf_txt = "Quarantined (Policy Block)"
            elif info["status"] == "SUSPICIOUS":
                enf_txt = "Restricted (Monitored)"
            else:
                enf_txt = "Permitted (Allowed)"

            st.markdown(
                f"""
                <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                            padding:12px 14px;margin-bottom:10px;font-size:13px;color:#e2e8f0'>
                  <b>IP:</b> {selected_ip} &nbsp;|&nbsp;
                  <b>Trust Score:</b> {info['score']}/100 &nbsp;|&nbsp;
                  <b>Policy:</b> {cur_policy}<br>
                  <span style='font-size:11px;color:#94a3b8'>Enforcement: {enf_txt}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            a1, a2 = st.columns(2)
            with a1:
                if st.button("Unblock & Allow", width="stretch"):
                    detector.trust_ip(selected_ip, reason="Unblocked and allowed via Access Control tab")
                    st.success(f"{selected_ip} is now UNBLOCKED and ALLOWED (Score 100).")
                    st.rerun()
            with a2:
                if st.button("Block IP Now", width="stretch"):
                    ok, msg = detector.quarantine_ip(
                        selected_ip,
                        enforce_os_fw=detector.firewall_enforcement_enabled,
                        reason="Manually blocked via Access Control tab",
                    )
                    if ok:
                        st.warning(msg)
                    else:
                        st.error(msg)
                    st.rerun()
        else:
            st.info("No IPs seen yet.")

        if detector.firewall_enforcement_enabled:
            st.markdown("**Active Windows Firewall Rules**")
            if detector.firewall_blocked:
                fw_rows = [
                    {"Blocked IP": ip, "Rule Name": f"{detector.RULE_PREFIX}{ip}"}
                    for ip in sorted(detector.firewall_blocked)
                ]
                st.dataframe(pd.DataFrame(fw_rows), hide_index=True, width="stretch")
                if st.button("Clean All Firewall Rules"):
                    detector.clear_all_firewall_rules()
                    st.success("All firewall rules removed.")
                    st.rerun()
            else:
                st.caption("None active.")
        else:
            st.markdown("**Quarantined IPs (Policy Block)**")
            if quarantined_ips:
                q_rows = [
                    {"Blocked IP": ip, "Score": detector.trust_store[ip]["score"], "Violations": detector.trust_store[ip]["violations"]}
                    for ip in sorted(quarantined_ips)
                ]
                st.dataframe(pd.DataFrame(q_rows), hide_index=True, width="stretch")
            else:
                st.caption("No quarantined IPs.")

    with col_wl:
        st.markdown("#### Layer 1 Trusted Whitelist (`TRUSTED_IPS`)")
        new_ip = st.text_input("Allow New IP Address", placeholder="e.g. 192.168.138.135")
        if st.button("Add IP to Whitelist"):
            candidate = new_ip.strip()
            try:
                ipaddress.ip_address(candidate)
                detector.trust_ip(candidate, reason="Whitelisted via Access Control tab")
                st.success(f"Added {candidate} to trusted whitelist (Score 100 / ALLOW).")
                st.rerun()
            except ValueError:
                st.error("Enter a valid IPv4 or IPv6 address (e.g. 192.168.138.135).")

        st.markdown("**Whitelisted Devices:**")
        wl_rows = []
        for ip in sorted(detector.TRUSTED_IPS):
            role = "Host Infrastructure (Protected)" if ip in detector.PROTECTED_SELF_IPS else "Trusted Device"
            wl_rows.append({"IP Address": ip, "Role": role})
        st.dataframe(pd.DataFrame(wl_rows), hide_index=True, width="stretch")


# ═════════════════════════════════════════════════════════════
#   TAB 3: AUDIT LOGS (SQLITE + LOG FILE)
# ═════════════════════════════════════════════════════════════
with tab_audit:
    st.markdown("### Audit Logs (`logs/zt_idps.db` & `logs/zt_idps.log`)")

    f1, f2, f3, f4 = st.columns([1, 1, 2, 1])
    with f1:
        sev_filter = st.selectbox("Filter Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM"])
    with f2:
        act_filter = st.selectbox("Filter Action", ["ALL", "ALLOW", "RESTRICT", "BLOCK"])
    with f3:
        ip_filter = st.text_input("Filter Source IP", placeholder="e.g. 192.168.138.135")
    with f4:
        st.markdown("<div style='height:26px'></div>", unsafe_allow_html=True)
        csv_data = logger_db.export_alerts_csv()
        st.download_button(
            "Download CSV",
            data=csv_data or "No logs available\n",
            file_name=f"zt_idps_audit_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            width="stretch",
            disabled=(not bool(csv_data)),
        )

    persisted_alerts = logger_db.get_recent_alerts(
        limit=300, severity=sev_filter, action=act_filter, src_ip=ip_filter
    )
    if persisted_alerts:
        st.dataframe(pd.DataFrame(persisted_alerts), hide_index=True, width="stretch")
    else:
        st.info("No matching alerts stored in SQLite yet.")

    col_th, col_raw = st.columns(2)
    with col_th:
        st.markdown("#### Policy & Trust Score History")
        th = logger_db.get_trust_history(limit=100)
        if th:
            st.dataframe(pd.DataFrame(th), hide_index=True, width="stretch")
        else:
            st.info("No policy or trust score events recorded yet.")

    with col_raw:
        st.markdown("#### Security Log Tail (`logs/zt_idps.log`)")
        raw_log = logger_db.read_raw_log(tail=30)
        st.code(raw_log or "[log file is currently empty]", language="text")

    if st.button("Reset Persistent Database & Log File"):
        logger_db.clear_all_logs()
        st.success("SQLite tables and zt_idps.log cleared.")
        st.rerun()


# ── AUTO REFRESH ─────────────────────────────────────────────
if auto_refresh:
    time.sleep(2)
    st.rerun()
