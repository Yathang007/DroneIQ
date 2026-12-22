"""DroneIQ 2.3: simulation-first security operations centre."""
import os
from html import escape
import json
import time
from datetime import datetime, date, time as clock_time
from dataclasses import asdict

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from config import PROPERTY_ZONES, LOW_BATTERY_THRESHOLD, MIN_SAFE_ALTITUDE
from pipeline import DroneIQPipeline
from llm_agent import HybridDroneIQAgent
from mission_extensions import (PolicyPipeline, SecurityPolicy, DEFAULT_ROWS, ACTIVITIES, validate_custom)
from config import OBJECT_TYPES

st.set_page_config(page_title="DroneIQ | Security Operations", layout="wide", initial_sidebar_state="expanded")
st.markdown('''<style>
.block-container{max-width:1700px;padding-top:1.8rem;padding-bottom:2rem}
[data-testid="stSidebar"]{background:#0b1726}
[data-testid="stMetric"]{background:#111e30;border:1px solid #273b51;border-radius:12px;padding:14px}
[data-testid="stMetricValue"]{font-size:27px;font-weight:700}
.stButton button{border-radius:8px;font-weight:600}
[data-testid="stVerticalBlockBorderWrapper"]{border-radius:12px}
</style>''', unsafe_allow_html=True)

SCENARIOS = {
    "custom_mission": "Custom Mission Builder",
    "normal_patrol": "Normal Daytime Patrol",
    "midnight_loitering": "Midnight Loitering",
    "repeated_vehicle": "Repeated Vehicle Entry",
    "restricted_intrusion": "Restricted Zone Intrusion",
    "emergency": "Multi-Incident Emergency",
}
BRIEFS = {
    "custom_mission": "Build a synthetic surveillance mission with your own observation intervals.",
    "normal_patrol": "Routine surveillance and access logging during business hours.",
    "midnight_loitering": "Investigate prolonged presence near the main gate after hours.",
    "repeated_vehicle": "Correlate multiple visits by the same simulated vehicle identity.",
    "restricted_intrusion": "Review a person observed inside an access-controlled zone.",
    "emergency": "Prioritize concurrent security incidents and drone safety conditions.",
}
QUESTIONS = {
    "custom_mission": ["Summarize this mission in exactly one sentence.", "Which objects were observed and where?", "What incidents were recorded under the configured policy?"],
    "normal_patrol": ["Summarize this mission in exactly one sentence.", "Which objects were observed and where?", "When did the truck enter the property?", "Were any security or safety incidents recorded?"],
    "midnight_loitering": ["Why was the nighttime loitering alert triggered?", "When was the person first observed and when did the alert trigger?", "What evidence supports the loitering incident?", "Does the cleared condition mean the incident is resolved?"],
    "repeated_vehicle": ["Did the same vehicle enter the property more than once?", "When did the truck enter and exit the property?", "What evidence supports the repeated-entry alert?", "Does repeated entry alone establish a threat?"],
    "restricted_intrusion": ["Who was observed inside the restricted zone, and when?", "Why was the restricted-zone alert generated?", "Which frames support the intrusion alert?", "What should the security operator verify?"],
    "emergency": ["Which security and safety conditions remain active?", "What should the operator prioritize and why?", "What evidence supports the nighttime and restricted-zone alerts?", "How do the battery and altitude readings relate to the safety alerts?"],
}
RULE_MARKS = {"NIGHT_LOITERING":"LOITERING", "RESTRICTED_ZONE":"ACCESS", "REPEATED_ENTRY":"REPEAT VISIT", "AFTER_HOURS_ENTRY":"AFTER HOURS", "BATTERY_LOW":"BATTERY", "LOW_ALTITUDE":"ALTITUDE", "TELEMETRY_GAP":"LINK GAP"}
COLORS = {"LOW":"#22c55e", "MEDIUM":"#eab308", "HIGH":"#f97316", "CRITICAL":"#ef4444", "NONE":"#94a3b8"}


def risk_card(score, label="Incident risk", has_alert=True):
    score = max(0, min(100, int(score)))
    level = ("CRITICAL" if score >= 80 else "HIGH" if score >= 60
             else "MEDIUM" if score >= 30 else "LOW") if has_alert else "NONE"
    color = COLORS[level]
    status = level if has_alert else "NO ACTIVE ALERT"
    st.markdown(f"""
    <div style="border:1px solid {color}66;border-left:5px solid {color};
         background:linear-gradient(115deg,{color}19,#111e30 80%);
         border-radius:12px;padding:15px;margin-bottom:10px">
      <div style="font-size:13px;color:#cbd5e1">{escape(label)}</div>
      <div style="font-size:13px;font-weight:700;color:{color};margin-top:5px">{status}</div>
      <div style="font-size:29px;font-weight:750;color:{color}">{score}/100</div>
      <div style="height:7px;background:#26384b;border-radius:5px;margin-top:8px;overflow:hidden">
        <div style="width:{score}%;height:100%;background:{color};border-radius:5px"></div>
      </div>
    </div>""", unsafe_allow_html=True)


def alert_strip(alert):
    color = COLORS.get(alert["severity"], COLORS["NONE"])
    title = escape(str(alert["title"]))
    severity = escape(str(alert["severity"]))
    st.markdown(f"""<div style="border-left:4px solid {color};background:{color}17;
      padding:10px 12px;border-radius:7px;margin:5px 0;color:#e2e8f0">
      <strong style="color:{color}">{severity}</strong> &nbsp; {title}
      </div>""", unsafe_allow_html=True)


def incident_notification(alert):
    """Tint the complete notification, including the recommended action."""
    level = str(alert.get("severity", "NONE")).upper()
    color = COLORS.get(level, COLORS["NONE"])
    score = max(0, min(100, int(alert["risk_score"])))
    def safe(value):
        return escape(str(value))
    status = safe(alert.get("status", "UNKNOWN")).replace("_", " ")
    st.markdown(f"""
    <section style="background:linear-gradient(125deg,{color}24,{color}0d 85%);
        border:1px solid {color}80;border-left:6px solid {color};
        border-radius:12px;padding:20px;color:#e2e8f0;">
      <div style="display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;align-items:flex-start">
        <div style="flex:1;min-width:180px">
          <div style="color:{color};font-weight:800;font-size:12px;letter-spacing:1.3px">&#9888; {safe(level)} SEVERITY</div>
          <div style="font-size:22px;font-weight:750;color:{color};margin:8px 0">{safe(alert['title'])}</div>
        </div>
        <div style="background:{color}20;border:1px solid {color}55;padding:10px 16px;border-radius:9px;min-width:130px">
          <div style="font-size:12px;color:#cbd5e1">Peak incident risk</div>
          <div style="font-size:28px;font-weight:800;color:{color}">{score}/100</div>
        </div>
      </div>
      <div style="height:7px;background:#26384b;border-radius:5px;margin:12px 0;overflow:hidden">
        <div style="width:{score}%;height:100%;background:{color};border-radius:5px"></div>
      </div>
      <div style="font-size:15px;line-height:1.6;margin:12px 0">{safe(alert['description'])}</div>
      <div style="font-size:12px;color:#b8c6d7;line-height:1.8">Triggered: {safe(clock(alert['timestamp']))} &bull; {safe(zone_name(alert['zone']))} &bull; {safe(alert['alert_id'])}<br>
        Last updated: {safe(clock(alert.get('last_updated') or alert['timestamp']))} &bull; {status}</div>
      <div style="margin-top:16px;padding:13px 15px;background:{color}20;border:1px solid {color}55;border-radius:8px;line-height:1.6">
        <div style="font-size:12px;font-weight:800;color:{color};letter-spacing:.7px;margin-bottom:5px">RECOMMENDED ACTION</div>
        <div style="color:#f1f5f9;font-size:15px">{safe(alert['recommendation'])}</div>
      </div>
    </section>""", unsafe_allow_html=True)


def zone_name(zone):
    return PROPERTY_ZONES.get(zone, {}).get("name", str(zone).replace("_", " ").title())


def clock(value):
    return str(value).replace("T", " ")


def decode(value):
    if isinstance(value, list):
        return value
    try:
        return json.loads(value or "[]")
    except (ValueError, TypeError):
        return []


def make_agent(pipeline):
    # Local .env is loaded by llm_agent; cloud secrets are read only here.
    key = os.getenv("GEMINI_API_KEY")
    model = os.getenv("GEMINI_MODEL")
    if not key or not model:
        try:
            key = key or st.secrets.get("GEMINI_API_KEY")
            model = model or st.secrets.get("GEMINI_MODEL")
        except (FileNotFoundError, KeyError):
            pass
    return HybridDroneIQAgent(pipeline, api_key=key, model=model)


def show_table(rows, columns=None):
    if not rows:
        st.info("No matching records.")
        return
    df = pd.DataFrame(rows)
    if columns:
        df = df[[c for c in columns if c in df.columns]]
    df.columns = [c.replace("_", " ").title() for c in df.columns]
    st.dataframe(df, width="stretch", hide_index=True)


def frame_packet(frame):
    return {"frame_id": frame.frame_id, "timestamp": frame.timestamp.isoformat(),
            "telemetry": frame.telemetry.to_dict(), "objects": [o.to_dict() for o in frame.objects]}


def active_at(alert, timestamp):
    # Alert lifecycle is half-open: trigger <= timestamp < cleared time.
    return alert["timestamp"] <= timestamp and (not alert.get("resolved_at") or timestamp < alert["resolved_at"])


def default_frame(frames, alerts):
    if not frames:
        return 0
    # Prefer an object-related security incident; then the highest-risk safety incident.
    if alerts:
        target = sorted(alerts, key=lambda a: (not bool(a.get("track_id")), -a["risk_score"], a["timestamp"]))[0]
        return next((i for i, f in enumerate(frames) if f["timestamp"] >= target["timestamp"]), len(frames)-1)
    return next((i for i, f in enumerate(frames) if f["objects"]), 0)


def position(zone):
    p = PROPERTY_ZONES.get(zone)
    return (float(p["x"]), float(p["y"])) if p else None


def property_map(packet=None, active_alerts=(), route=()):
    """Site schematic uses config coordinates as the single source of truth."""
    fig = go.Figure()
    def rect(x0,y0,x1,y1,fill,line="#405263",width=1,layer="below"):
        fig.add_shape(type="rect",x0=x0,y0=y0,x1=x1,y1=y1,fillcolor=fill,line=dict(color=line,width=width),layer=layer)
    def line(x0,y0,x1,y1,color,width=1,dash="solid"):
        fig.add_shape(type="line",x0=x0,y0=y0,x1=x1,y1=y1,line=dict(color=color,width=width,dash=dash),layer="below")
    def label(x,y,text,size=10,color="#e2e8f0",**kw):
        fig.add_annotation(x=x,y=y,text=text,showarrow=False,font=dict(size=size,color=color),**kw)
    rect(1,1,99,99,"#182b29","#53695c")
    rect(44,0,56,88,"#3a4652","#65717e")
    rect(5,45,95,55,"#3a4652","#65717e")
    line(50,0,50,85,"#b7b9a6",1,"dash")
    line(5,50,95,50,"#b7b9a6",1,"dash")
    # Buildings and their zone centers derive from the same configuration as telemetry.
    for zone in ("warehouse","garage"):
        x,y=position(zone)
        rect(x-14,y-10,x+14,y+10,"#26394a","#71869a",2)
        rect(x-12,y-8,x+12,y+8,"#344b5e","#52677a")
        for k in range(3):
            line(x-11,y-6+k*5,x+11,y-6+k*5,"#718395",1)
        for k in (-7,0,7):
            rect(x+k-2,y-10,x+k+2,y-7,"#142333","#8194a4")
        label(x,y+12,zone_name(zone),11)
    x,y=position("parking")
    rect(x-15,y-10,x+15,y+10,"#303e49","#64748b")
    for k in range(5):
        bx=x-13+k*5.3
        rect(bx,y+1,bx+4.7,y+8,"#303e49","#8b9aab")
        rect(bx,y-8,bx+4.7,y-1,"#303e49","#8b9aab")
    label(x,y+12,"Parking area",11)
    x,y=position("restricted_zone")
    rect(x-14,y-11,x+14,y+11,"#472b32","#f87171",2)
    for k in range(-10,12,5):
        line(x-12,y+k,x+12,y+k,"#68414a",1,"dot")
    label(x,y+13,"RESTRICTED • AUTHORIZED ONLY",10,"#fca5a5")
    label(x,y-7,"!  ACCESS CONTROL",10,"#fca5a5")
    x,y=position("dock")
    rect(x-8,y-5,x+8,y+5,"#164e63","#67e8f9",2)
    label(x,y,"H",18,"#a5f3fc")
    label(x,y+7,"Drone dock",10)
    x,y=position("main_gate")
    rect(x-9,y-3,x+9,y+3,"#455669","#a0aec0",1)
    for k in range(-8,9,4):
        line(x+k,y-3,x+k+2,y+3,"#d4b775",2)
    rect(x+10,y-4,x+17,y+4,"#526477","#91a4b5")
    label(x+13.5,y+6,"Guard",9)
    label(x,y-6,"Main gate",11)
    label(x-12,y+7,"!  AFTER-HOURS WATCH",9,"#fcd34d")
    # Perimeter fence and posts, with opening at the main gate.
    for a,b,c,d in [(3,3,43,3),(57,3,97,3),(3,3,3,97),(97,3,97,97),(3,97,97,97)]:
        line(a,b,c,d,"#94a3b8",2,"dash")
    posts=[(3,i) for i in range(3,98,9)]+[(97,i) for i in range(3,98,9)]+[(i,97) for i in range(3,98,9)]
    fig.add_trace(go.Scatter(x=[p[0] for p in posts],y=[p[1] for p in posts],mode="markers",marker=dict(size=3,color="#94a3b8"),hoverinfo="skip",showlegend=False))
    # Landscaping is illustrative only, not an observed object.
    fig.add_trace(go.Scatter(x=[7,7,93,93,8,92],y=[12,91,12,91,57,57],mode="markers",marker=dict(size=15,color="#37634d",line=dict(color="#679378",width=1)),hoverinfo="skip",showlegend=False))
    label(95,94,"N ↑",12,"#cbd5e1")
    route_points=[position(p["telemetry"]["zone"]) for p in route]
    if len(route_points)>1:
        fig.add_trace(go.Scatter(x=[p[0] if p else None for p in route_points],y=[p[1] if p else None for p in route_points],mode="lines",line=dict(color="#38bdf8",width=1.5,dash="dot"),opacity=.45,name="Observed zone history",hoverinfo="skip"))
    if packet:
        t=packet["telemetry"]
        xy=position(t["zone"])
        if xy:
            x,y=xy
            fig.add_shape(type="circle",x0=x-9,y0=y-9,x1=x+9,y1=y+9,fillcolor="rgba(56,189,248,.10)",line=dict(color="#38bdf8",width=2,dash="dot"),layer="below")
            fig.add_trace(go.Scatter(x=[x],y=[y],mode="markers+text",marker=dict(symbol="diamond",size=19,color="#38bdf8",line=dict(color="#e0f2fe",width=2)),text=["DRONE"],textposition="top center",textfont=dict(color="#bae6fd",size=10),name="Drone",hovertext=[f"{zone_name(t['zone'])} | {t['altitude']} m | {t['battery']}%"],hovertemplate="%{hovertext}<extra></extra>"))
        for i,obj in enumerate(packet["objects"]):
            p=position(obj["zone"])
            if not p:
                continue
            x,y=p
            x+=5 if i%2==0 else -5
            y+=(-4 if i<2 else 4)
            person=obj["object_type"]=="person"
            object_alerts=[a for a in active_alerts if a.get("track_id")==obj["track_id"]]
            object_color=COLORS[max(object_alerts,key=lambda a:a["risk_score"])["severity"]] if object_alerts else "#a3e635"
            fig.add_trace(go.Scatter(x=[x],y=[y],mode="markers+text",marker=dict(size=15,symbol="circle" if person else "square",color=object_color,line=dict(color="#f8fafc",width=1)),text=[obj["track_id"]],textposition="bottom center",textfont=dict(size=10,color="#e2e8f0"),name=obj["label"],hovertext=[f"{obj['label']} | {obj['activity']} | {zone_name(obj['zone'])}"],hovertemplate="%{hovertext}<extra></extra>"))
        # Warning symbols only for conditions active at the selected frame.
        grouped={}
        for a in active_alerts:
            z=a["zone"] if a.get("track_id") else t["zone"]
            grouped.setdefault(z,[]).append(a)
        for z,items in grouped.items():
            p=position(z)
            if not p: continue
            x,y=p
            fig.add_trace(go.Scatter(x=[min(x+9,96)],y=[min(y+8,96)],mode="markers",marker=dict(symbol="triangle-up",size=21,color=COLORS.get(max(items,key=lambda a:a["risk_score"])["severity"],"#fb923c"),line=dict(color="#fff",width=1)),name="Active warning",hovertext=["<br>".join(RULE_MARKS.get(a["rule_name"],a["title"]) for a in items)],hovertemplate="%{hovertext}<extra></extra>"))
    fig.update_layout(height=550,paper_bgcolor="#0b1624",plot_bgcolor="#0b1624",margin=dict(l=6,r=6,t=8,b=8),showlegend=False,xaxis=dict(range=[0,100],visible=False,fixedrange=True),yaxis=dict(range=[0,100],visible=False,scaleanchor="x",scaleratio=1,fixedrange=True),hoverlabel=dict(bgcolor="#111e30",font_color="#fff"))
    return fig


def run_mission(scenario,battery,altitude,live,speed,policy,custom_spec=None):
    p=st.session_state.pipeline
    st.session_state.ready=False
    st.session_state.messages=[]
    st.session_state.reviewed=set()
    p.set_policy(policy)
    packets=[]
    progress=st.progress(0.0,text="Processing simulated surveillance…")
    live_view=st.empty()
    live_status=st.empty()
    stream = p.stream_custom(**custom_spec) if custom_spec is not None else p.stream_mission(scenario,battery_override=battery,altitude_override=altitude)
    for result in stream:
        packet=frame_packet(result["frame"])
        packets.append(packet)
        if live:
            active=[a.to_dict() for a in p.security.get_active_alerts()]
            live_view.plotly_chart(property_map(packet,active,packets),width="stretch",key=f"live_{p.mission_id}_{packet['frame_id']}",config={"displayModeBar":False})
            live_status.info(f"{packet['frame_id']} • {clock(packet['timestamp'])} • {zone_name(packet['telemetry']['zone'])} • {len(active)} active conditions")
            time.sleep(1/speed)
    progress.progress(1.0,text="Mission indexed successfully")
    live_view.empty(); live_status.empty(); progress.empty()
    alerts=p.database.get_alerts(p.mission_id)
    st.session_state.packets=packets
    st.session_state.replay_index=default_frame(packets,alerts)
    st.session_state.agent=make_agent(p)
    st.session_state.ready=True
    st.session_state.nav="Mission Control"
    st.rerun()


def jump_to_alert(alert):
    packets=st.session_state.packets
    st.session_state.replay_index=next((i for i,f in enumerate(packets) if f["timestamp"]>=alert["timestamp"]),0)
    st.session_state[f"replay_slider_{st.session_state.pipeline.mission_id}"]=st.session_state.replay_index
    st.session_state.nav="Mission Control"


def sync_replay(key):
    st.session_state.replay_index=st.session_state[key]


def evaluation_suite():
    """Measured comparison against explicit naive counting and notification baselines."""
    expected={"normal_patrol":(21,2,0),"midnight_loitering":(15,1,1),"repeated_vehicle":(31,1,1),"restricted_intrusion":(13,1,1),"emergency":(15,2,4)}
    rows=[]
    for scenario,(ef,eo,ea) in expected.items():
        p=PolicyPipeline()
        notifications=0
        try:
            for result in p.stream_mission(scenario):
                # Each active rule on each frame is a naive notification.
                notifications+=sum(a.status=="ACTIVE" for a in result["alerts"])
            s=p.get_summary(); db=s["database"]; mem=s["memory"]
            rows.append({"scenario":SCENARIOS[scenario],"frames":db["frames"],"raw_object_observations":db["observations"],"unique_objects":mem["unique_objects"],"naive_notifications":notifications,"deduplicated_incidents":db["alerts"],"avg_frame_ms":s["performance"]["average_frame_ms"],"expected_match":(db["frames"],mem["unique_objects"],db["alerts"])==(ef,eo,ea)})
        finally:
            p.close()
    return rows


# Each browser session receives an independent in-memory database.
if "pipeline" not in st.session_state:
    st.session_state.pipeline=PolicyPipeline()
for key,value in {"ready":False,"messages":[],"reviewed":set(),"nav":"Mission Control","replay_index":0,"packets":[],"eval_results":[]}.items():
    if key not in st.session_state:
        st.session_state[key]=value
p=st.session_state.pipeline

with st.sidebar:
    st.title("DroneIQ")
    st.caption("SECURITY OPERATIONS CENTRE . v 1.0")
    st.divider()
    scenario=st.selectbox("Mission scenario",list(SCENARIOS),index=1,format_func=SCENARIOS.get)
    st.caption(BRIEFS[scenario])
    mode=st.radio("Execution mode",["Instant analysis","Live simulation"])
    speed=st.slider("Live playback frames/sec",1,10,5,disabled=mode!="Live simulation")
    custom=st.checkbox("Override drone telemetry")
    battery=altitude=None
    if custom:
        battery=st.slider("Initial battery (%)",0,100,95)
        altitude=st.slider("Patrol altitude (m)",0,120,35)
    with st.expander("Security policy configuration"):
        defaults = SecurityPolicy()
        def restore_policy():
            for name,value in asdict(SecurityPolicy()).items():
                st.session_state["policy_"+name]=value
        st.button("Restore default policies",on_click=restore_policy,width="stretch")
        loiter=st.slider("Loitering threshold (seconds)",30,600,defaults.loitering_seconds,30,key="policy_loitering_seconds")
        low=st.slider("Low battery threshold (%)",5,100,defaults.low_battery,1,key="policy_low_battery")
        critical=st.slider("Critical battery threshold (%)",0,99,defaults.critical_battery,1,key="policy_critical_battery")
        minimum=st.slider("Minimum patrol altitude (m)",0,120,defaults.min_altitude,1,key="policy_min_altitude")
        entries=st.slider("Repeated-entry threshold (visits)",2,10,defaults.repeated_entries,key="policy_repeated_entries")
        monitor=st.checkbox("Monitor restricted-zone access",value=True,key="policy_restricted_monitoring")
        st.caption("Applies to the next mission only. These are simulation policies, not certified flight limits.")
    policy=None
    try:
        policy=SecurityPolicy(loiter,low,critical,minimum,entries,monitor)
    except ValueError as exc:
        st.error(str(exc))
    start=st.button("Start new mission",type="primary",width="stretch",disabled=policy is None or scenario=="custom_mission")
    reset=st.button("Reset workspace",width="stretch")
    st.divider()
    if st.session_state.ready:
        st.caption(f"Loaded: {SCENARIOS[p.scenario_key]}")
        if policy is not None and policy != p.security.policy:
            st.warning("Policy changed. Start a new mission to apply it.")
        if scenario!=p.scenario_key:
            st.warning("Selection changed. Start a new mission to load it.")
    st.caption("Simulation only • no flight commands")
    st.caption("Developed by Yathang Tupe")

if reset:
    p.close()
    for key in ["pipeline","ready","agent","messages","reviewed","packets","replay_index","nav","eval_results"]:
        st.session_state.pop(key,None)
    for key in list(st.session_state):
        if key.startswith("policy_") or key.startswith("builder_"):
            st.session_state.pop(key,None)
    st.rerun()

st.title("DroneIQ | Security Operations")
st.caption("Surveillance intelligence • contextual memory • evidence-grounded response")
custom_spec=None
if scenario=="custom_mission":
    with st.expander("Custom Mission Builder",expanded=True):
        st.caption("Create synthetic observations in 30-second intervals. Use the same track ID for the same object; interval end is exclusive. No images or real identities are required.")
        a,b,c=st.columns(3)
        day=a.date_input("Mission date",value=date(2026,12,22),key="builder_date")
        start_clock=b.time_input("Start time",value=clock_time(0,0),key="builder_time")
        duration=c.slider("Duration (seconds)",30,1800,420,30,key="builder_duration")
        x,y=st.columns(2)
        initial=x.slider("Custom initial battery (%)",0,100,80,key="builder_battery")
        height=y.slider("Custom patrol altitude (m)",0,120,35,key="builder_altitude")
        st.caption("Custom mission uses these telemetry values; sidebar overrides apply to preset scenarios only.")
        edited=st.data_editor(pd.DataFrame(DEFAULT_ROWS),num_rows="dynamic",hide_index=True,width="stretch",key="builder_rows",column_config={
            "track_id":st.column_config.TextColumn("Track ID",required=True,max_chars=20),
            "object_type":st.column_config.SelectboxColumn("Object",options=list(OBJECT_TYPES),required=True),
            "label":st.column_config.TextColumn("Label",required=True,max_chars=80),
            "zone":st.column_config.SelectboxColumn("Zone",options=list(PROPERTY_ZONES),required=True),
            "activity":st.column_config.SelectboxColumn("Activity",options=list(ACTIVITIES),required=True),
            "start_seconds":st.column_config.NumberColumn("Start (s)",min_value=0,max_value=1800,step=30,required=True),
            "end_seconds":st.column_config.NumberColumn("End (s)",min_value=30,max_value=1800,step=30,required=True),
            "authorized":st.column_config.SelectboxColumn("Authorized",options=["yes","no","unknown"],required=True)})
        try:
            rows=validate_custom(edited.to_dict("records"),duration)
            custom_spec=dict(rows=rows,start=datetime.combine(day,start_clock),duration=duration,battery=initial,altitude=height)
        except ValueError as exc:
            st.error(str(exc))
        st.caption("For repeated visits: add entering, exiting and entering intervals at main_gate with the same track ID. For restricted access: use a person in restricted_zone with authorization 'no' or 'unknown'.")
        start=st.button("Run custom mission",type="primary",disabled=custom_spec is None or policy is None,width="stretch")
if start:
    try:
        run_mission(scenario,battery,altitude,mode=="Live simulation",speed,policy,custom_spec)
    except Exception as exc:
        st.error(f"Mission processing failed ({type(exc).__name__}). Check the local terminal and retry.")
        st.stop()

if not st.session_state.ready:
    st.info("1. Choose a scenario in the sidebar. 2. Start a mission. 3. Inspect incidents and ask the AI Analyst.")
    st.plotly_chart(property_map(),width="stretch",config={"displayModeBar":False})
    st.caption("Illustrative site schematic. No live drone or camera is connected.")
    st.stop()

mid=p.mission_id; db=p.database; summary=p.get_summary(); agent=st.session_state.agent
packets=st.session_state.packets
frames=db.search_frames(mid,limit=10000); obs=db.get_observations(mid); events=db.get_events(mid); alerts=db.get_alerts(mid); telemetry=db.get_telemetry(mid)

st.caption(f"LOADED MISSION: {SCENARIOS[p.scenario_key]}  |  {mid}  |  SIMULATED DATA")
with st.expander("Policy applied to this mission"):
    st.json(summary["security_policy"])
    st.caption("This snapshot describes the rules used to generate the recorded incidents.")
cols=st.columns(5)
for col,(name,value) in zip(cols,[("Indexed frames",len(frames)),("Unique objects",summary["memory"]["unique_objects"]),("Vehicle entries",summary["memory"]["vehicle_entries"]),("Total incidents",len(alerts)),("Active at mission end",summary["security"]["active_incidents"])]):
    col.metric(name,value)

pages=["Mission Control","Incidents","Frame Explorer","Object Intelligence","AI Analyst","Evaluation Lab"]
page=st.radio("Workspace",pages,key="nav",horizontal=True,label_visibility="collapsed")

if page=="Mission Control":
    st.subheader("Mission replay · property surveillance")
    st.caption("The initial replay position focuses on a recorded incident, rather than the last mission frame. Use the slider to inspect the actual simulated drone location at any time.")
    if alerts:
        choices=["Choose an incident…"]+[a["alert_id"] for a in alerts]
        lookup={a["alert_id"]:a for a in alerts}
        selected=st.selectbox("Jump to incident",choices,format_func=lambda k:k if k not in lookup else f"{lookup[k]['title']} — {clock(lookup[k]['timestamp'])}",key=f"jump_{mid}")
        st.button("Show incident frame",disabled=selected not in lookup,on_click=jump_to_alert if selected in lookup else None,args=(lookup[selected],) if selected in lookup else ())
    if len(packets)>1:
        slider_key=f"replay_slider_{mid}"
        if slider_key not in st.session_state: st.session_state[slider_key]=st.session_state.replay_index
        index=st.slider("Replay frame",0,len(packets)-1,key=slider_key,on_change=sync_replay,args=(slider_key,))
    else:
        index=0
    packet=packets[index]; t=packet["telemetry"]; current=[a for a in alerts if active_at(a,packet["timestamp"])]
    st.markdown(f"**{packet['frame_id']} · {clock(packet['timestamp'])} · {zone_name(t['zone'])}**")
    left,right=st.columns([2.4,1])
    with left:
        st.plotly_chart(property_map(packet,current,packets[:index+1]),width="stretch",config={"displayModeBar":False})
        st.caption("Legend: cyan diamond = drone; dotted circle = illustrative observation area; green square/circle = vehicle/person; coloured object = flagged observation; triangle = active condition (green low, yellow medium, orange high, red critical). Buildings and landscaping are schematic, not video detections.")
    with right:
        st.metric("Battery",f"{t['battery']:.1f}%")
        st.progress(max(0.,min(1.,t["battery"]/100)))
        st.metric("Altitude",f"{t['altitude']:.1f} m")
        risk_card(max((a["risk_score"] for a in current),default=0), "Active incident risk (stored peak)", bool(current))
        st.caption("Highest stored peak among incidents active at this replay time; not instantaneous risk or a probability.")
        st.write(f"**Zone:** {zone_name(t['zone'])}")
        st.write(f"**Status:** {t['status']}")
        st.caption(f"Simulated coordinates: {t['latitude']}, {t['longitude']}")
        if current:
            for a in sorted(current,key=lambda a:-a["risk_score"]): alert_strip(a)
        else: st.info("No recorded alert active at this replay time.")
    st.subheader("Observations at selected frame")
    show_table(packet["objects"],["track_id","label","object_type","activity","zone","authorized"])
    st.subheader("Mission timeline")
    if telemetry:
        df=pd.DataFrame(telemetry); df["timestamp"]=pd.to_datetime(df["timestamp"])
        fig=go.Figure()
        fig.add_trace(go.Scatter(x=df.timestamp,y=df.battery,name="Battery %",mode="lines+markers",line=dict(color="#38bdf8")))
        fig.add_trace(go.Scatter(x=df.timestamp,y=df.altitude,name="Altitude m",mode="lines+markers",yaxis="y2",line=dict(color="#a3e635")))
        fig.add_vline(x=packet["timestamp"],line_dash="dot",line_color="#fbbf24")
        fig.update_layout(height=300,margin=dict(l=15,r=15,t=15,b=15),yaxis=dict(title="Battery %",range=[0,100]),yaxis2=dict(title="Altitude m",overlaying="y",side="right",rangemode="tozero"),legend=dict(orientation="h"),paper_bgcolor="#0b1624",plot_bgcolor="#111e30")
        st.plotly_chart(fig,width="stretch")
    st.subheader("Mission summary")
    st.write(agent.summarize())
    st.caption("Deterministic overview. For an AI-generated summary, use the AI Analyst.")
    st.subheader("Activity log")
    show_table(events,["timestamp","event_type","description","zone","track_id"])
    c1,c2=st.columns(2); c1.metric("Backend latency",f"{summary['performance']['average_frame_ms']} ms/frame"); c2.metric("Synthetic throughput",f"{summary['performance']['frames_per_second']} FPS")
    st.caption("Text processing benchmark, not camera inference or actual flight speed.")

elif page=="Incidents":
    st.subheader("Incident investigation")
    st.caption("Operator review is separate from automatic condition status. Review markers are session-only.")
    c1,c2=st.columns(2)
    sev=c1.selectbox("Severity",["All","CRITICAL","HIGH","MEDIUM","LOW"])
    status=c2.selectbox("Condition status",["All","ACTIVE","CONDITION_CLEARED"])
    selected_alerts=[a for a in alerts if (sev=="All" or a["severity"]==sev) and (status=="All" or a["status"]==status)]
    if not selected_alerts: st.info("No incidents match these filters.")
    for a in sorted(selected_alerts,key=lambda x:(x["status"]!="ACTIVE",-x["risk_score"],x["timestamp"])):
        aid=a["alert_id"]
        color = COLORS.get(a["severity"], COLORS["NONE"])
        card_key = f"incident_{aid}"
        # Streamlit exposes a key-derived CSS class for keyed containers.
        # The HTML notification above remains tinted even if internal CSS changes.
        st.markdown(f"""<style>
        .st-key-{card_key} {{background:{color}0d;border:1px solid {color}66 !important;border-radius:12px;padding:12px;}}
        .st-key-{card_key} [data-testid="stExpander"] details {{border:1px solid {color}55;background:{color}0d;}}
        .st-key-{card_key} button {{border-color:{color}66;color:{color};}}
        </style>""", unsafe_allow_html=True)
        with st.container(border=True, key=card_key):
            incident_notification(a)
            ev=decode(a["evidence_frames"])
            with st.expander(f"Evidence and reasoning · {len(ev)} frames"):
                st.write("Risk factors: "+", ".join(decode(a["risk_factors"])))
                show_table([f for f in frames if f["frame_id"] in ev],["frame_id","timestamp","description"])
            c1,c2=st.columns(2)
            c1.button("Inspect trigger frame",key=f"inspect_{aid}",on_click=jump_to_alert,args=(a,),width="stretch")
            reviewed=aid in st.session_state.reviewed
            if c2.button("Reviewed" if reviewed else "Mark reviewed",key=f"review_{aid}",disabled=reviewed,width="stretch"):
                st.session_state.reviewed.add(aid); st.rerun()
    st.caption("Condition cleared means no longer observed; it does not establish human resolution. Risk scores are configurable heuristics.")

elif page=="Frame Explorer":
    st.subheader("Search mission evidence")
    a,b,c=st.columns(3)
    typ=a.selectbox("Object",["All"]+sorted({o["object_type"] for o in obs}))
    zone=b.selectbox("Observed zone",["All"]+sorted({o["zone"] for o in obs}),format_func=zone_name)
    track=c.selectbox("Track ID",["All"]+sorted({o["track_id"] for o in obs}))
    start_time=end_time=None
    if len(frames)>1:
        first=datetime.fromisoformat(frames[0]["timestamp"]); last=datetime.fromisoformat(frames[-1]["timestamp"])
        if first<last:
            start_time,end_time=st.slider("Time range",first,last,(first,last),format="HH:mm:ss",key=f"time_{mid}")
    found=db.search_frames(mid,object_type=None if typ=="All" else typ,zone=None if zone=="All" else zone,track_id=None if track=="All" else track,start_time=start_time,end_time=end_time,limit=10000)
    st.metric("Matching frames",len(found)); show_table(found,["frame_id","timestamp","source"])
    if found:
        fid=st.selectbox("Inspect frame",[f["frame_id"] for f in found])
        record=next(f for f in found if f["frame_id"]==fid)
        st.code(record["description"],language="json")
        show_table([o for o in obs if o["frame_id"]==fid],["track_id","label","zone","activity"])
        packet=next(f for f in packets if f["frame_id"]==fid)
        st.plotly_chart(property_map(packet,[a for a in alerts if active_at(a,packet["timestamp"])]),width="stretch",config={"displayModeBar":False})
        st.download_button("Export matching frames",pd.DataFrame(found).to_csv(index=False),file_name="droneiq_frames.csv",mime="text/csv")

elif page=="Object Intelligence":
    st.subheader("Tracked object memory")
    states=p.memory.get_all_objects()
    show_table([dict(track_id=o.track_id,label=o.label,observations=o.observation_count,entries=o.entry_count,exits=o.exit_count,last_observed_zone=zone_name(o.current_zone),visible_at_end=o.active) for o in states])
    if states:
        track=st.selectbox("Object history",[o.track_id for o in states],format_func=lambda k:f"{k} — {p.memory.get_object(k).label}")
        o=p.memory.get_object(track)
        st.write(f"**First seen:** {o.first_seen}  |  **Last seen:** {o.last_seen}")
        st.write("**Distinct visited zones:** "+" • ".join(zone_name(z) for z in o.visited_zones))
        show_table(db.get_object_history(mid,track),["timestamp","frame_id","zone","activity"])
        show_table([e for e in events if e["track_id"]==track],["timestamp","event_type","description","evidence_frames"])
    st.caption("Track identity is supplied by simulation; real vehicle re-identification is not implemented.")

elif page=="AI Analyst":
    st.subheader("Ask the mission intelligence agent")
    st.caption("Choose a suggested question or type your own. Gemini selects approved read-only tools and retrieves evidence from the loaded mission.")
    if agent.api_key: st.success(f"Agent configured")
    else: st.warning("Offline analyst available — no Gemini API key configured.")
    if agent.mode=="Offline fallback": st.warning("The previous LLM request failed; local analysis was used.")
    stats=agent.get_statistics()
    for col,(name,value) in zip(st.columns(4),[("LLM answers",stats["llm_answers"]),("Tool calls",stats["successful_tool_calls"]),("API requests",stats["api_requests"]),("Last response",f"{stats['last_latency_ms']/1000:.2f} s")]): col.metric(name,value)
    options=list(QUESTIONS[p.scenario_key])
    rules={a["rule_name"] for a in alerts}
    if p.scenario_key=="custom_mission":
        if "NIGHT_LOITERING" in rules: options.append("Why was the loitering alert triggered under this policy?")
        if "RESTRICTED_ZONE" in rules: options.append("Which frames support the restricted-zone incident?")
        if "REPEATED_ENTRY" in rules: options.append("Which vehicle returned and when?")
        if "AFTER_HOURS_ENTRY" in rules: options.append("When did the after-hours vehicle enter?")
    options.append("What security policy was applied to this mission?")
    if "BATTERY_LOW" in rules and p.scenario_key!="emergency": options.append("Why did the low battery safety alert trigger?")
    if "LOW_ALTITUDE" in rules and p.scenario_key!="emergency": options.append("Why was the drone altitude flagged?")
    if st.session_state.messages: options.append("What evidence supports your previous answer?")
    with st.form("suggested_question_form",clear_on_submit=False):
        suggested=st.selectbox("Relevant questions for this mission",options,key=f"questions_{mid}")
        submitted=st.form_submit_button("Ask selected question",type="primary")
    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("mode"): st.caption(f"{msg['mode']} · {msg['latency']/1000:.2f} s")
            if msg.get("tools"):
                with st.expander("Tool execution evidence"): st.json(msg["tools"])
    typed=st.chat_input("Type a question or a follow-up about this mission",max_chars=1500)
    question=suggested if submitted else typed
    if question:
        st.session_state.messages.append({"role":"user","content":question})
        with st.chat_message("user"): st.write(question)
        with st.chat_message("assistant"):
            with st.spinner("Retrieving mission evidence and generating an answer…"):
                answer=agent.ask(question)
            st.markdown(answer)
        st.session_state.messages.append({"role":"assistant","content":answer,"mode":agent.mode,"latency":agent.last_latency_ms,"tools":list(agent.tool_trace)})
        st.rerun()
    if st.button("Clear conversation"):
        st.session_state.messages=[]; st.session_state.agent=make_agent(p); st.rerun()
    st.caption("AI responses may contain errors. Verify claims using Frame Explorer. Synthetic mission records are sent to Gemini when enabled; do not enter confidential information.")

elif page=="Evaluation Lab":
    st.subheader("Experimental evaluation")
    st.caption("Run five independent synthetic scenarios using default policies through the same backend. No Gemini requests are required and the loaded mission is not modified.")
    if st.button("Run reproducible benchmark",type="primary"):
        with st.spinner("Running five scenarios…"): st.session_state.eval_results=evaluation_suite()
    rows=st.session_state.eval_results
    if rows:
        df=pd.DataFrame(rows)
        naive=int(df.naive_notifications.sum()); dedup=int(df.deduplicated_incidents.sum())
        c1,c2,c3=st.columns(3); c1.metric("Expected outcomes matched",f"{int(df.expected_match.sum())}/{len(df)}"); c2.metric("Naive notifications",naive); c3.metric("Deduplicated incidents",dedup)
        st.metric("Notification reduction",f"{(1-dedup/naive)*100:.1f}%" if naive else "N/A")
        show_table(rows)
        fig=go.Figure()
        for name,col in [("Per-frame notifications","naive_notifications"),("Contextual incidents","deduplicated_incidents")]: fig.add_bar(name=name,x=df.scenario,y=df[col])
        fig.update_layout(barmode="group",height=360,margin=dict(l=10,r=10,t=10,b=10)); st.plotly_chart(fig,width="stretch")
        st.caption("Baseline: emit one notification for every frame satisfying each rule, using the same temporal state and rules; only deduplication differs. Raw observation counts are not unique-object counts. Expected outcomes are defined synthetic checks, not real-world accuracy.")
        st.download_button("Export benchmark CSV",df.to_csv(index=False),file_name="droneiq_evaluation.csv",mime="text/csv")
    st.subheader("LLM trial statistics for loaded mission")
    st.json(agent.get_statistics())
    st.caption("These are session measurements, not an automated correctness score. Compare individual answers against database evidence.")

st.divider()
with st.expander("Export mission evidence"):
    payload={"summary":summary,"frames":frames,"observations":obs,"telemetry":telemetry,"events":events,"alerts":alerts,"operator_reviewed_ids":sorted(st.session_state.reviewed)}
    st.download_button("Download mission JSON",json.dumps(payload,default=str,indent=2),file_name=f"{mid}.json",mime="application/json")
st.caption("DroneIQ v2.3 • Simulated surveillance prototype • Human verification required • No real flight control")
