# ═══════════════════════════════════════════════════════════════
#   Zero Trust IDPS  |  app.py
#   Streamlit Dashboard
#
#   Run (demo):  streamlit run app.py
#   Run (live):  streamlit run app.py -- --live
# ═══════════════════════════════════════════════════════════════

import sys, threading, time, datetime, random
import streamlit as st
import pandas as pd
import detector

LIVE_MODE = "--live" in sys.argv

# ── PAGE CONFIG ─────────────────────────────────────────────
st.set_page_config(
    page_title="Zero Trust IDPS",
    page_icon=None,
    layout="wide",
)

# ── CSS ─────────────────────────────────────────────────────
st.markdown("""
<style>
  #MainMenu, footer, header { visibility: hidden; }
  .block-container { padding: 1rem 2rem 1rem; }

  /* Sidebar */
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

  /* Metric values */
  [data-testid="stMetricValue"] {
    font-size: 2rem !important;
    font-weight: 800 !important;
    font-family: 'Courier New', monospace !important;
  }
  [data-testid="stMetricLabel"] {
    font-size: 0.68rem !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.05em !important;
  }

  /* Simulate buttons on main page */
  div[data-testid="stHorizontalBlock"] .stButton > button {
    border-radius: 5px;
    font-size: 13px;
    font-weight: 600;
    padding: 6px 0;
    border: 1px solid #334155;
  }
</style>
""", unsafe_allow_html=True)


# ── START ENGINE ONCE ────────────────────────────────────────
if "started" not in st.session_state:
    st.session_state.started    = True
    st.session_state.start_time = datetime.datetime.now()
    threading.Thread(
        target=detector.start,
        kwargs={"demo": not LIVE_MODE},
        daemon=True
    ).start()


# ── HELPERS ──────────────────────────────────────────────────
def uptime():
    d = datetime.datetime.now() - st.session_state.start_time
    h, r = divmod(int(d.total_seconds()), 3600)
    m, s = divmod(r, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"

def inject(layer, atype, sig, sid, proto, ip, sp, dp, sev):
    if layer == "ZT Gate":
        detector._init_trust(ip)
        detector.trust_store[ip]["score"]      = 0
        detector.trust_store[ip]["status"]     = "BLOCKED"
        detector.trust_store[ip]["violations"] = detector.trust_store[ip].get("violations", 0) + 1
    elif layer == "Behavioral":
        detector._init_trust(ip)
        if detector.trust_store[ip]["score"] == 0:
            detector.trust_store[ip]["score"]  = 100
            detector.trust_store[ip]["status"] = "TRUSTED"
        detector._penalise(ip, {"Port Scan": 40, "SSH Brute Force": 60,
                                 "ICMP Flood": 30}.get(atype, 20), atype)
    detector.add_alert(layer, atype, sig, sid, proto, ip, sp, dp, sev)


# ═══════════════════════════════════════════════════════════════
#   SIDEBAR
# ═══════════════════════════════════════════════════════════════
with st.sidebar:
    st.markdown("## ZT-IDPS")
    st.caption("Zero Trust Intrusion Detection & Prevention System")
    st.divider()

    mode  = "LIVE CAPTURE" if LIVE_MODE else "DEMO MODE"
    scapy = "Active" if detector.REAL_MODE else "Inactive (install Npcap)"
    st.markdown(f"**Mode: {mode}**")
    st.caption(f"Uptime · `{uptime()}`")
    st.caption(f"Packet Capture · {scapy}")
    st.caption(f"Interface · `{detector.NETWORK_INTERFACE or 'auto'}`")
    st.divider()

    st.markdown("**Zero Trust Architecture**")
    st.markdown("""
    <div style='background:#1e293b;border-radius:8px;padding:10px 12px;
                border-left:3px solid #2563eb;font-size:11px;color:#94a3b8'>
      <b style='color:#e2e8f0'>Layer 1 — ZT Gate</b><br>
      Every packet verified.<br>
      Unknown IP? Blocked immediately.<br><br>
      <b style='color:#e2e8f0'>Layer 2 — Behavioral</b><br>
      Trusted IPs still monitored.<br>
      Bad behaviour causes trust score to drop.
    </div>
    """, unsafe_allow_html=True)
    st.divider()

    st.markdown("**Policy Engine**")
    st.markdown("""
    <div style='background:#1e293b;border-radius:8px;padding:10px 12px;
                border-left:3px solid #334155;font-size:11px;color:#94a3b8'>
      <span style='color:#16a34a;font-weight:700'>ALLOW</span>
      &nbsp;&mdash; Trust score &ge; 70<br>
      <span style='color:#d97706;font-weight:700'>RESTRICT</span>
      &nbsp;&mdash; Trust score 30&ndash;69<br>
      <span style='color:#dc2626;font-weight:700'>BLOCK</span>
      &nbsp;&mdash; Trust score &lt; 30
    </div>
    """, unsafe_allow_html=True)
    st.divider()

    st.markdown("**Active Detection Rules**")
    for name, where, rule in [
        ("Zero Trust Check", "Layer 1", "Unknown IP — BLOCK"),
        ("Port Scan",        "Layer 2", f">={detector.PORT_SCAN_THRESHOLD} ports/60s"),
        ("ICMP Flood",       "Layer 2", f">={detector.ICMP_FLOOD_THRESHOLD} pings/60s"),
        ("SSH Brute Force",  "Layer 2", f">={detector.SSH_BRUTE_THRESHOLD} attempts/60s"),
    ]:
        st.markdown(f"""
        <div style='background:#1e293b;border-radius:6px;padding:7px 10px;
                    margin-bottom:5px;border-left:3px solid #2563eb'>
          <div style='display:flex;justify-content:space-between'>
            <span style='color:#e2e8f0;font-size:12px;font-weight:600'>{name}</span>
            <span style='font-size:9px;background:#14532d;color:#86efac;
                         padding:1px 6px;border-radius:8px'>{where}</span>
          </div>
          <div style='color:#64748b;font-size:10px;margin-top:2px'>{rule}</div>
        </div>
        """, unsafe_allow_html=True)


# ═══════════════════════════════════════════════════════════════
#   MAIN DASHBOARD
# ═══════════════════════════════════════════════════════════════

# ── HEADER ──────────────────────────────────────────────────
st.markdown("""
<div style='background:linear-gradient(135deg,#0f172a,#1e293b);
            border-radius:10px;padding:14px 22px;margin-bottom:14px;
            border-left:4px solid #2563eb'>
  <div style='font-size:20px;font-weight:800;color:#f1f5f9;letter-spacing:-0.3px'>
    Zero Trust Intrusion Detection &amp; Prevention System
  </div>
  <div style='font-size:11.5px;color:#64748b;margin-top:3px'>
    <span style='color:#3b82f6;font-weight:600'>Core Principle:</span>
    Never Trust, Always Verify &mdash; every packet verified, every connection questioned
    &nbsp;&bull;&nbsp; Two-Layer Architecture: ZT Gate &rarr; Behavioral Analysis
    &nbsp;&bull;&nbsp; Policy Engine: Allow / Restrict / Block
  </div>
</div>
""", unsafe_allow_html=True)

# ── READ DATA ────────────────────────────────────────────────
all_alerts = detector.alerts
total      = len(all_alerts)
zt_blocked = sum(1 for a in all_alerts if a["Layer"] == "ZT Gate")
behavioral = sum(1 for a in all_alerts if a["Layer"] == "Behavioral")
critical   = sum(1 for a in all_alerts if a["Severity"] == "CRITICAL")
unique_ips = len(set(a["Source IP"] for a in all_alerts))
blocked_c  = sum(1 for a in all_alerts if a["Action"] == "BLOCK")
restrict_c = sum(1 for a in all_alerts if a["Action"] == "RESTRICT")

# ── METRIC CARDS ────────────────────────────────────────────
c1, c2, c3, c4, c5, c6 = st.columns(6)
c1.metric("Total Alerts",       total,      "All events")
c2.metric("ZT Gate (L1)",       zt_blocked, "Layer 1 stops")
c3.metric("Behavioral (L2)",    behavioral, "Layer 2 detections")
c4.metric("Critical",           critical,   "Immediate action")
c5.metric("Blocked",            blocked_c,  "Action: BLOCK")
c6.metric("Restricted",         restrict_c, "Action: RESTRICT")

st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)

# ── SIMULATE ATTACK BUTTONS ──────────────────────────────────
st.markdown("""
<div style='font-size:12px;font-weight:700;color:#64748b;
            text-transform:uppercase;letter-spacing:0.06em;margin-bottom:6px'>
  Simulate Attack
</div>
""", unsafe_allow_html=True)

b1, b2, b3, b4, b5 = st.columns(5)
with b1:
    if st.button("ZT Block", use_container_width=True):
        inject("ZT Gate", "Zero Trust Violation",
               "ZT-POLICY: Unknown source — not in trusted whitelist",
               "SID:9001", "IP", "192.168.56.105", "—", "—", "MEDIUM")
        st.rerun()
with b2:
    if st.button("Port Scan", use_container_width=True):
        n = random.randint(11, 28)
        inject("Behavioral", "Port Scan",
               f"ET SCAN: {n} ports probed — Nmap sweep",
               "SID:2001219", "TCP", "192.168.56.101",
               str(random.randint(40000, 65535)), "*", "HIGH")
        st.rerun()
with b3:
    if st.button("SSH Brute Force", use_container_width=True):
        n = random.randint(5, 18)
        inject("Behavioral", "SSH Brute Force",
               f"ET BRUTE: {n} SSH attempts — credential attack",
               "SID:2001220", "TCP", "192.168.56.102",
               str(random.randint(40000, 65535)), "22", "CRITICAL")
        st.rerun()
with b4:
    if st.button("ICMP Flood", use_container_width=True):
        n = random.randint(20, 80)
        inject("Behavioral", "ICMP Flood",
               f"ET DOS: {n} ICMP pkts/60s — ping flood",
               "SID:2100366", "ICMP", "192.168.56.101", "—", "—", "HIGH")
        st.rerun()
with b5:
    if st.button("Clear All", use_container_width=True):
        detector.alerts.clear()
        detector.trust_store.clear()
        st.rerun()

st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)

# ── TRUST STORE + DETECTION BREAKDOWN ───────────────────────
col_trust, col_break = st.columns([3, 2])

with col_trust:
    st.markdown("""
    <div style='font-size:14px;font-weight:700;color:#e2e8f0;margin-bottom:2px'>
      Trust Store &mdash; IP Verification Status
    </div>
    <div style='font-size:11px;color:#64748b;margin-bottom:8px'>
      Every source IP is tracked. Trust score drops on suspicious behaviour.
      Score drives the policy decision: Allow / Restrict / Block.
    </div>
    """, unsafe_allow_html=True)

    ts = detector.trust_store
    if ts:
        rows = []
        for ip, info in ts.items():
            score  = info.get("score", 0)
            status = info.get("status", "BLOCKED")
            rows.append({
                "IP Address":   ip,
                "Trust Score":  score,
                "Status":       status,
                "Violations":   info.get("violations", 0),
                "Packets Seen": info.get("packets", 0),
                "First Seen":   info.get("first_seen", "—"),
            })
        df_trust = pd.DataFrame(rows).sort_values("Trust Score")

        def colour_status(val):
            if val == "TRUSTED":    return "color:#16a34a; font-weight:bold"
            if val == "SUSPICIOUS": return "color:#d97706; font-weight:bold"
            if val == "BLOCKED":    return "color:#dc2626; font-weight:bold"
            return ""

        def colour_score(val):
            if isinstance(val, int):
                if val >= 70: return "color:#16a34a; font-weight:bold"
                if val >= 30: return "color:#d97706; font-weight:bold"
                return "color:#dc2626; font-weight:bold"
            return ""

        styled_trust = df_trust.style \
            .map(colour_status, subset=["Status"]) \
            .map(colour_score,  subset=["Trust Score"])

        st.dataframe(
            styled_trust,
            hide_index=True,
            width="stretch",
            column_config={
                "IP Address":   st.column_config.TextColumn("IP Address",   width="medium"),
                "Trust Score":  st.column_config.NumberColumn("Score /100", width="small"),
                "Status":       st.column_config.TextColumn("Status",       width="small"),
                "Violations":   st.column_config.NumberColumn("Violations", width="small"),
                "Packets Seen": st.column_config.NumberColumn("Packets",    width="small"),
                "First Seen":   st.column_config.TextColumn("First Seen",   width="small"),
            }
        )
    else:
        st.markdown("""
        <div style='background:#1e293b;border-radius:8px;padding:20px;
                    text-align:center;color:#475569;font-size:13px;border:1px solid #334155'>
          No IPs tracked yet.<br>
          <span style='font-size:11px'>Click a Simulate Attack button above to begin.</span>
        </div>
        """, unsafe_allow_html=True)

with col_break:
    st.markdown("""
    <div style='font-size:14px;font-weight:700;color:#e2e8f0;margin-bottom:2px'>
      Detection Breakdown
    </div>
    <div style='font-size:11px;color:#64748b;margin-bottom:8px'>
      Alert count by attack type. Layer 1 = Zero Trust Gate. Layer 2 = Behavioral Engine.
    </div>
    """, unsafe_allow_html=True)

    scan_c  = sum(1 for a in all_alerts if "Port Scan"  in a["Type"])
    flood_c = sum(1 for a in all_alerts if "ICMP"       in a["Type"])
    brute_c = sum(1 for a in all_alerts if "SSH"        in a["Type"])
    zt_c    = sum(1 for a in all_alerts if "Zero Trust" in a["Type"])
    max_c   = max(zt_c, brute_c, scan_c, flood_c, 1)

    for label, count, layer_tag, bar_color, text_color in [
        ("ZT Gate Violation", zt_c,    "L1",  "#2563eb", "#60a5fa"),
        ("SSH Brute Force",   brute_c, "L2",  "#dc2626", "#fca5a5"),
        ("Port Scan",         scan_c,  "L2",  "#ea580c", "#fdba74"),
        ("ICMP Flood",        flood_c, "L2",  "#16a34a", "#86efac"),
    ]:
        fill_pct = int((count / max_c) * 100) if max_c > 0 else 0
        st.markdown(f"""
        <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                    padding:11px 14px;margin-bottom:7px'>
          <div style='display:flex;justify-content:space-between;
                      align-items:center;margin-bottom:6px'>
            <div>
              <span style='color:#e2e8f0;font-size:13px;font-weight:600'>{label}</span>
              <span style='margin-left:8px;font-size:9px;font-weight:700;
                           background:#1e293b;color:#94a3b8;padding:2px 7px;
                           border-radius:10px;letter-spacing:0.05em'>{layer_tag}</span>
            </div>
            <span style='color:{text_color};font-size:22px;font-weight:800;
                         font-family:"Courier New",monospace'>{count}</span>
          </div>
          <div style='background:#1e293b;border-radius:4px;height:6px'>
            <div style='background:{bar_color};width:{fill_pct}%;height:6px;
                        border-radius:4px'></div>
          </div>
        </div>
        """, unsafe_allow_html=True)

    # Policy summary row
    st.markdown(f"""
    <div style='background:#0f172a;border:1px solid #1e293b;border-radius:8px;
                padding:11px 14px;margin-top:4px'>
      <div style='font-size:11px;font-weight:700;color:#64748b;
                  text-transform:uppercase;letter-spacing:0.05em;margin-bottom:8px'>
        Policy Decisions
      </div>
      <div style='display:flex;gap:6px'>
        <div style='flex:1;background:#1e293b;border-radius:6px;padding:8px;text-align:center'>
          <div style='color:#16a34a;font-size:18px;font-weight:800;font-family:monospace'>
            {sum(1 for a in all_alerts if a["Action"]=="ALLOW")}
          </div>
          <div style='color:#64748b;font-size:10px;font-weight:600;margin-top:2px'>ALLOW</div>
        </div>
        <div style='flex:1;background:#1e293b;border-radius:6px;padding:8px;text-align:center'>
          <div style='color:#d97706;font-size:18px;font-weight:800;font-family:monospace'>
            {sum(1 for a in all_alerts if a["Action"]=="RESTRICT")}
          </div>
          <div style='color:#64748b;font-size:10px;font-weight:600;margin-top:2px'>RESTRICT</div>
        </div>
        <div style='flex:1;background:#1e293b;border-radius:6px;padding:8px;text-align:center'>
          <div style='color:#dc2626;font-size:18px;font-weight:800;font-family:monospace'>
            {sum(1 for a in all_alerts if a["Action"]=="BLOCK")}
          </div>
          <div style='color:#64748b;font-size:10px;font-weight:600;margin-top:2px'>BLOCK</div>
        </div>
      </div>
    </div>
    """, unsafe_allow_html=True)

st.markdown("<div style='height:4px'></div>", unsafe_allow_html=True)
st.divider()

# ── ALERT TABLE ─────────────────────────────────────────────
st.markdown(f"""
<div style='display:flex;justify-content:space-between;align-items:center;margin-bottom:6px'>
  <div style='font-size:14px;font-weight:700;color:#e2e8f0'>Live Alert Log</div>
  <div style='font-size:11px;color:#475569;background:#1e293b;padding:3px 10px;
              border-radius:10px;border:1px solid #334155'>{total} events</div>
</div>
""", unsafe_allow_html=True)

if all_alerts:
    df = pd.DataFrame(list(reversed(all_alerts)))

    def style_row(row):
        colours = {
            "CRITICAL": "background-color:#fff0f0; color:#7f1d1d",
            "HIGH":     "background-color:#fff7ed; color:#7c2d12",
            "MEDIUM":   "background-color:#fefce8; color:#713f12",
        }
        c = colours.get(row["Severity"], "background-color:#f8fafc; color:#334155")
        return [c] * len(row)

    def colour_action(val):
        if val == "ALLOW":    return "color:#16a34a; font-weight:700"
        if val == "RESTRICT": return "color:#d97706; font-weight:700"
        if val == "BLOCK":    return "color:#dc2626; font-weight:700"
        return ""

    styled_df = df.style \
        .apply(style_row, axis=1) \
        .map(colour_action, subset=["Action"])

    st.dataframe(
        styled_df,
        hide_index=True,
        width="stretch",
        column_config={
            "Time":      st.column_config.TextColumn("Time",      width="small"),
            "Layer":     st.column_config.TextColumn("Layer",     width="small"),
            "Type":      st.column_config.TextColumn("Attack",    width="medium"),
            "Signature": st.column_config.TextColumn("Signature", width="large"),
            "SID":       st.column_config.TextColumn("SID",       width="small"),
            "Protocol":  st.column_config.TextColumn("Proto",     width="small"),
            "Source IP": st.column_config.TextColumn("Source IP", width="medium"),
            "Src Port":  st.column_config.TextColumn("Src Port",  width="small"),
            "Dst Port":  st.column_config.TextColumn("Dst Port",  width="small"),
            "Severity":  st.column_config.TextColumn("Severity",  width="small"),
            "Action":    st.column_config.TextColumn("Action",    width="small"),
            "Reason":    st.column_config.TextColumn("Reason — Why Flagged", width="large"),
        }
    )
else:
    st.markdown("""
    <div style='background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;
                padding:28px;text-align:center;color:#94a3b8;font-size:13px'>
      System is monitoring. No alerts yet.<br>
      <span style='font-size:11px'>
        Use the Simulate Attack buttons above to generate alerts.
      </span>
    </div>
    """, unsafe_allow_html=True)

# ── AUTO REFRESH ─────────────────────────────────────────────
time.sleep(2)
st.rerun()
