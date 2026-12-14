"""
app.py - Streamlit interface for the XAI Network Intrusion Detection System.

Run from your project folder (the one that contains the `outputs/` folder):
    streamlit run nids_app/app.py
"""
import io
import os
import tempfile

import numpy as np
import pandas as pd
import streamlit as st

from nids_core import NIDSModel, HERE
from flow_builder import pcap_to_rows, load_scapy

st.set_page_config(page_title="XAI Network Intrusion Detection", layout="wide")


# ----------------------------------------------------------------------------
# Load the model once (cached so it is not reloaded on every click)
# ----------------------------------------------------------------------------
@st.cache_resource(show_spinner="Loading model...")
def load_model(model_dir):
    return NIDSModel(model_dir)


st.title("Explainable AI Network Intrusion Detection")
st.caption("XGBoost classifier trained on CSE-CIC-IDS2018, with SHAP explanations for every decision.")

with st.sidebar:
    st.header("Settings")
    model_dir = st.text_input("Model folder", value="outputs",
                              help="Folder with xgb_nids.json, label_encoder.pkl and feature_names.pkl")
    low_conf = st.slider("Low-confidence warning below", 0.50, 0.95, 0.70, 0.05)
try:
    nids = load_model(model_dir)
except Exception as err:
    st.error(f"Could not load the model from '{model_dir}': {err}")
    st.stop()

with st.sidebar:
    st.success("Model loaded")
    st.write(f"**Classes:** {', '.join(nids.class_names)}")
    st.write(f"**Features:** {len(nids.feature_names)}")
    template = pd.DataFrame(columns=nids.feature_names)
    st.download_button("Download empty CSV template", template.to_csv(index=False),
                       "flow_template.csv", "text/csv")


# ----------------------------------------------------------------------------
# Shared result display
# ----------------------------------------------------------------------------
def show_single_explanation(x_row, key):
    """Prediction + SHAP explanation for one flow (x_row = 1-row DataFrame)."""
    e = nids.explain(x_row)
    if e["class_name"] == nids.benign_label:
        st.success(nids.summarize(e))
    else:
        st.error(nids.summarize(e))
    if e["confidence"] < low_conf:
        st.warning(f"Low confidence ({e['confidence']:.1%}). Treat this prediction with care.")

    c1, c2 = st.columns([3, 2])
    with c1:
        fig = nids.waterfall(e)
        st.pyplot(fig, clear_figure=True)
    with c2:
        st.markdown("**Class probabilities**")
        prob = pd.Series(e["probabilities"]).sort_values(ascending=False)
        st.bar_chart(prob)
        st.markdown("**Top contributing features**")
        top = e["contributions"].head(10).copy()
        top["unit"] = top["feature"].map(lambda f: nids.ranges[f]["unit"])
        st.dataframe(top, hide_index=True, width="stretch",
                     column_config={"shap": st.column_config.NumberColumn("SHAP", format="%.3f"),
                                    "value": st.column_config.NumberColumn("value", format="%.4g")})


META_SHOW = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "End Reason"]


def flow_label(row):
    """Readable one-line description of a flow for selection boxes."""
    if "Src IP" in row and pd.notna(row.get("Src IP")):
        return (f"{row['Src IP']}:{int(row['Src Port'])} -> {row['Dst IP']}:{int(row['Dst Port'])}  |  "
                f"{row['Prediction']} ({row['Confidence']:.0%})")
    return f"{row['Prediction']} ({row['Confidence']:.0%})"


def show_batch_results(raw_df):
    """Validate, predict and explain a table of flows."""
    raw_df = raw_df.rename(columns=lambda c: str(c).strip())
    try:
        X, info = nids.prepare(raw_df)
    except ValueError as err:
        st.error(str(err))
        return

    if info["extra_columns"]:
        st.info(f"Ignored {len(info['extra_columns'])} extra column(s): {info['extra_columns'][:8]}")
    if info["invalid_rows"]:
        st.warning(f"{len(info['invalid_rows'])} row(s) skipped (missing, text or infinite values): "
                   f"{info['invalid_rows'][:15]}")
    if len(info["out_of_range"]):
        oor = info["out_of_range"]
        with st.expander(f"{len(oor)} value(s) outside the range seen in training "
                         f"(rows: {oor['row'].nunique()}) - predictions may be less reliable"):
            st.dataframe(oor.head(300), hide_index=True)
    if X.empty:
        st.error("No valid rows to classify.")
        return

    preds = nids.predict(X)

    # ---- summary ----
    n_alert = int(preds["Alert"].sum())
    m1, m2, m3 = st.columns(3)
    m1.metric("Flows analysed", f"{len(preds):,}")
    m2.metric("Alerts (attacks)", f"{n_alert:,}")
    m3.metric("Normal", f"{len(preds) - n_alert:,}")
    st.markdown("**Predicted class counts**")
    st.bar_chart(preds["Prediction"].value_counts())

    # ---- table ----
    view = preds.copy()
    view.insert(0, "Status", np.where(view["Alert"], "ALERT", "normal"))
    view = view.drop(columns=["Alert"])
    meta_cols = [c for c in META_SHOW if c in raw_df.columns and c not in view.columns]
    if meta_cols:
        view = view.join(raw_df.loc[X.index, meta_cols])
    which = st.radio("Show", ["All flows", "Alerts only"], horizontal=True)
    if which == "Alerts only":
        view = view[view["Status"] == "ALERT"]
    shown = ["Status", "Prediction", "Confidence"] + meta_cols
    st.dataframe(view[shown].head(2000),
                 width="stretch",
                 column_config={"Confidence": st.column_config.ProgressColumn(
                     "Confidence", min_value=0.0, max_value=1.0, format="%.3f")})
    st.download_button("Download results (CSV)", view.to_csv(), "predictions.csv", "text/csv")

    # ---- explanation of one chosen flow ----
    st.divider()
    st.subheader("Explain a single flow")
    options = list(view.index[:500])
    if not options:
        st.info("No flows to explain with the current filter.")
        return
    row_id = st.selectbox("Choose a flow", options,
                          format_func=lambda i: f"row {i}: " + flow_label(view.loc[i]))
    show_single_explanation(X.loc[[row_id]], key="batch")


# ----------------------------------------------------------------------------
# Tabs
# ----------------------------------------------------------------------------
tab_file, tab_edit, tab_live = st.tabs(["Upload / paste flows", "Edit one flow", "Live capture"])

# ---------------- Tab 1: upload or paste ----------------
with tab_file:
    st.write("Provide flow records with the **47 training features** (extra columns such as `Label` are ignored).")
    mode = st.radio("Input method", ["Upload CSV file", "Paste CSV text"], horizontal=True)
    raw = None
    if mode == "Upload CSV file":
        up = st.file_uploader("CSV file", type=["csv"])
        if up is not None:
            raw = pd.read_csv(up)
    else:
        txt = st.text_area("Paste CSV text (header line + one or more rows)", height=150)
        if txt.strip():
            raw = pd.read_csv(io.StringIO(txt))
    if raw is None:
        st.caption("Tip: use the sample file `sample_flows.csv` next to this app, or copy rows from your dataset.")
    else:
        show_batch_results(raw)

# ---------------- Tab 2: edit one flow ----------------
with tab_edit:
    st.write("Start from a known flow, change any value, and see how the decision and its explanation change.")
    sample_path = os.path.join(HERE, "sample_flows.csv")
    samples = pd.read_csv(sample_path) if os.path.exists(sample_path) else None
    choices = ["Training-average flow"]
    if samples is not None:
        choices += [f"Sample flow {i + 1} (from dataset)" for i in range(len(samples))]
    start = st.selectbox("Starting point", choices)

    if start == "Training-average flow":
        start_vals = [nids.ranges[f]["mean"] for f in nids.feature_names]
    else:
        start_vals = samples.iloc[int(start.split()[2]) - 1][nids.feature_names].tolist()

    table = pd.DataFrame({
        "Feature": nids.feature_names,
        "Value": start_vals,
        "Unit": [nids.ranges[f]["unit"] for f in nids.feature_names],
        "Training min": [nids.ranges[f]["min"] for f in nids.feature_names],
        "Training max": [nids.ranges[f]["max"] for f in nids.feature_names],
    })
    edited = st.data_editor(table, hide_index=True, height=420, width="stretch",
                            disabled=["Feature", "Unit", "Training min", "Training max"],
                            key=f"editor_{start}")
    if st.button("Classify this flow", type="primary"):
        x = pd.DataFrame([edited["Value"].astype(float).values], columns=nids.feature_names)
        try:
            X1, info1 = nids.prepare(x)
        except ValueError as err:
            st.error(str(err))
        else:
            if X1.empty:
                st.error("Please enter a valid number for every feature.")
            else:
                if len(info1["out_of_range"]):
                    st.warning("Some values are outside the training range: "
                               + ", ".join(info1["out_of_range"]["feature"].tolist()))
                show_single_explanation(X1, key="edit")

# ---------------- Tab 3: live capture / pcap analysis ----------------
@st.cache_data(show_spinner=False, max_entries=3)
def pcap_to_df(file_bytes, max_packets, ipv6):
    """Convert an uploaded pcap into a flow table (cached so reruns are instant)."""
    load_scapy()
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp.write(file_bytes)
        path = tmp.name
    try:
        rows, gen = pcap_to_rows(path, allow_ipv6=ipv6, max_packets=max_packets or None)
    finally:
        os.unlink(path)
    return pd.DataFrame(rows), gen.n_packets


def live_feed(path):
    """Read new flows written by capture_cli.py, classify them, and show an alert feed."""
    ss = st.session_state
    if ss.get("live_path") != path:                       # new file chosen -> start fresh
        ss.update(live_path=path, live_raw=pd.DataFrame(), live_preds=pd.DataFrame(), live_seen=0, live_expl=None)
    if not os.path.exists(path):
        st.info(f"Waiting for `{path}` ... start the capture script (see the command above).")
        return
    try:
        raw = pd.read_csv(path)
    except Exception:                                      # file is being written; try again next refresh
        return
    raw.columns = [str(c).strip() for c in raw.columns]
    if len(raw) < ss.live_seen:                            # capture script was restarted
        ss.update(live_raw=pd.DataFrame(), live_preds=pd.DataFrame(), live_seen=0, live_expl=None)
    new = raw.iloc[ss.live_seen:]
    if len(new):
        X, info = nids.prepare(new)
        if not X.empty:
            ss.live_preds = pd.concat([ss.live_preds, nids.predict(X)[["Prediction", "Confidence", "Alert"]]])
        ss.live_seen = len(raw)
    ss.live_raw = raw
    preds = ss.live_preds
    if preds.empty:
        st.info("Capture file found, no completed flows yet. Flows appear when they end "
                "(connection closed, reset, or idle for a few seconds).")
        return

    n_alert = int(preds["Alert"].sum())
    c1, c2, c3 = st.columns(3)
    c1.metric("Flows classified", f"{len(preds):,}")
    c2.metric("Alerts", f"{n_alert:,}")
    c3.metric("Normal", f"{len(preds) - n_alert:,}")

    feed = raw.join(preds, how="inner")
    feed = feed.sort_values("Start Time", ascending=False) if "Start Time" in feed else feed.iloc[::-1]
    feed.insert(0, "Status", np.where(feed["Alert"], "ALERT", "normal"))
    if "Start Time" in feed:
        feed["Time"] = pd.to_datetime(feed["Start Time"], unit="s").dt.strftime("%H:%M:%S")
    only_alerts = st.checkbox("Show alerts only", value=False, key="live_only_alerts")
    if only_alerts:
        feed = feed[feed["Alert"]]
    cols = [c for c in ["Time", "Status", "Prediction", "Confidence", "Src IP", "Src Port", "Dst IP",
                        "Dst Port", "Protocol", "End Reason"] if c in feed.columns]
    st.dataframe(feed[cols].head(200), hide_index=True, width="stretch",
                 column_config={"Confidence": st.column_config.ProgressColumn(
                     "Confidence", min_value=0.0, max_value=1.0, format="%.2f")})
    st.bar_chart(preds["Prediction"].value_counts())

    st.divider()
    st.subheader("Explain a flow")
    recent = feed.head(200)
    if recent.empty:
        return
    pick = st.selectbox("Choose one of the latest flows", list(recent.index),
                        format_func=lambda i: (f"{recent.loc[i, 'Time']}  " if "Time" in recent else "")
                                              + flow_label(recent.loc[i]), key="live_pick")
    if ss.get("live_expl_id") != pick:                   # explain only when the choice changes
        Xp, _ = nids.prepare(raw.loc[[pick]])
        ss.live_expl, ss.live_expl_id = nids.explain(Xp), pick
    e = ss.live_expl
    (st.error if e["class_name"] != nids.benign_label else st.success)(nids.summarize(e))
    a, b = st.columns([3, 2])
    with a:
        st.pyplot(nids.waterfall(e), clear_figure=True)
    with b:
        top = e["contributions"].head(10).copy()
        top["unit"] = top["feature"].map(lambda f: nids.ranges[f]["unit"])
        st.dataframe(top, hide_index=True, width="stretch")


with tab_live:
    st.subheader("A. Analyse a recorded capture (.pcap / .pcapng)")
    st.caption("No admin rights needed. Flows are built with a Python port of CICFlowMeter, "
               "so the features match the training data.")
    pc1, pc2, pc3 = st.columns([3, 1, 1])
    pcap_file = pc1.file_uploader("pcap file", type=["pcap", "pcapng", "cap"], label_visibility="collapsed")
    max_pk = pc2.number_input("Max packets", 1000, 5_000_000, 300_000, step=50_000)
    use_v6 = pc3.checkbox("Include IPv6", value=False,
                          help="Training data is mostly IPv4; IPv6 flows may be classified less reliably.")
    if pcap_file is not None:
        with st.spinner("Building flows from packets ..."):
            flows_df, n_pk = pcap_to_df(pcap_file.getvalue(), int(max_pk), use_v6)
        st.write(f"Read **{n_pk:,}** packets, built **{len(flows_df):,}** flows.")
        if flows_df.empty:
            st.warning("No usable flows (need TCP/UDP flows with at least 2 packets and non-zero duration).")
        else:
            show_batch_results(flows_df)

    st.divider()
    st.subheader("B. Live feed from your network interface")
    st.markdown("Capturing needs administrator rights, so it runs in a **separate terminal**. "
                "This tab reads the flows it writes and classifies them as they arrive.")
    st.code("sudo python nids_app/capture_cli.py --iface en0 --out live_flows.csv", language="bash")
    st.caption("Mac Wi-Fi is usually `en0`. Use `python nids_app/capture_cli.py --list-ifaces` to see all interfaces. "
               "If you use a virtual environment, run it as `sudo <your-env>/bin/python ...`. "
               "Only monitor networks you own or are authorised to monitor.")
    lc1, lc2 = st.columns([3, 1])
    live_path = lc1.text_input("Flow file written by the capture script", "live_flows.csv")
    auto = lc2.toggle("Auto-refresh (3 s)", value=True)
    panel = st.fragment(run_every=3 if auto else None)(live_feed)
    panel(live_path)
