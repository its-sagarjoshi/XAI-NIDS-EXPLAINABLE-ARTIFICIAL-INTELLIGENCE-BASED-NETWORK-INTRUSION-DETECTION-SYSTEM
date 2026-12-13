"""
app.py - Streamlit interface for the XAI Network Intrusion Detection System.

Run from your project folder (the one that contains the `outputs/` folder):
    streamlit run nids_app/app.py
"""
import io
import os

import numpy as np
import pandas as pd
import streamlit as st

from nids_core import NIDSModel, HERE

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


def show_batch_results(raw_df):
    """Validate, predict and explain a table of flows."""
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
    which = st.radio("Show", ["All flows", "Alerts only"], horizontal=True)
    if which == "Alerts only":
        view = view[view["Status"] == "ALERT"]
    st.dataframe(view[["Status", "Prediction", "Confidence"]].head(2000),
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
    row_id = st.selectbox("Choose a flow (row number)", options,
                          format_func=lambda i: f"row {i} - {view.loc[i, 'Prediction']} "
                                                f"({view.loc[i, 'Confidence']:.0%})")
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

# ---------------- Tab 3: live capture (next step) ----------------
with tab_live:
    st.info("Live packet capture will be added in the next step. The model and explanation code "
            "above is shared, so live flows will appear here with the same explanations.")
