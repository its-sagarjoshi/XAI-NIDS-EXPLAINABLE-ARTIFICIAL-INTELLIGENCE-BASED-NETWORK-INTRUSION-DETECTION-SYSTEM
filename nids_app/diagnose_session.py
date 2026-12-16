"""
diagnose_session.py - find out WHY live traffic is classified as attacks.

Usage (from the project folder):
    .venv/bin/python3 nids_app/diagnose_session.py \
        --session sessions/2026-12-14_18-42-05_live \
        --train  your_clean_data.csv            # the cleaned CSV you trained on (has the Label column)

Run it on a session where you only browsed normally (so every flow should be Benign).

It prints and saves a report (diagnosis.txt inside the session folder) with:
  1. what the model predicted, by protocol and destination port
  2. feature drift: which live features fall outside the range of training BENIGN traffic
  3. sensitivity test: if one group of features is replaced by typical Benign values, how many flows
     become Benign?  A group that changes a lot is where the live data disagrees with the training data.
"""
import argparse
import os
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb

GROUPS = {
    "Destination port + protocol": ["Dst Port", "Protocol"],
    "TCP flag features": ["FIN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt", "URG Flag Cnt",
                          "Fwd PSH Flags", "Fwd URG Flags"],
    "TCP window sizes": ["Init Fwd Win Byts", "Init Bwd Win Byts"],
    "Active / idle timing": ["Active Mean", "Active Min", "Active Std", "Idle Std"],
    "Header lengths + segment size": ["Fwd Header Len", "Bwd Header Len", "Fwd Seg Size Min", "Fwd Act Data Pkts"],
    "Packet-length statistics": ["Pkt Len Mean", "Pkt Len Var", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean",
                                 "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean",
                                 "Bwd Pkt Len Std", "TotLen Fwd Pkts", "TotLen Bwd Pkts"],
    "Inter-arrival times": ["Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Fwd IAT Std", "Bwd IAT Tot", "Bwd IAT Mean",
                            "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Flow Duration"],
    "Rates + ratio": ["Flow Byts/s", "Flow Pkts/s", "Bwd Pkts/s", "Down/Up Ratio"],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", required=True, help="session folder (or its flows.csv)")
    ap.add_argument("--train", required=True, help="cleaned training CSV (features + label)")
    ap.add_argument("--label", default="Label")
    ap.add_argument("--benign", default="Benign")
    ap.add_argument("--model-dir", default="outputs")
    args = ap.parse_args()

    sess = Path(args.session)
    flows_path = sess if sess.suffix == ".csv" else sess / "flows.csv"
    out_dir = flows_path.parent
    feats = list(joblib.load(Path(args.model_dir) / "feature_names.pkl"))
    le = joblib.load(Path(args.model_dir) / "label_encoder.pkl")
    classes = list(le.classes_)
    model = xgb.XGBClassifier()
    model.load_model(str(Path(args.model_dir) / "xgb_nids.json"))

    live = pd.read_csv(flows_path)
    live.columns = [c.strip() for c in live.columns]
    X = live[feats].astype(float)
    print(f"Loading training data ({args.train}) ...")
    tr = pd.read_csv(args.train, usecols=feats + [args.label])
    tr.columns = [c.strip() for c in tr.columns]
    ben = tr[tr[args.label] == args.benign][feats]
    if ben.empty:
        sys.exit(f"No rows with {args.label} == {args.benign} in the training file.")

    lines = []
    P = lambda s="": (print(s), lines.append(s))

    pred = model.predict_proba(X)
    pred_cls = np.array(classes)[pred.argmax(1)]
    conf = pred.max(1)
    is_benign = pred_cls == args.benign
    P(f"SESSION: {flows_path}")
    P(f"Flows: {len(live)}   predicted Benign: {is_benign.mean():.1%}   predicted attack: {(~is_benign).mean():.1%}")
    P("Predicted classes: " + ", ".join(f"{k}={v}" for k, v in pd.Series(pred_cls).value_counts().items()))
    P(f"Mean confidence: Benign-predicted {conf[is_benign].mean() if is_benign.any() else 0:.2f} | "
      f"attack-predicted {conf[~is_benign].mean() if (~is_benign).any() else 0:.2f}")

    # ---------------- 1. protocol / port breakdown
    P("\n=== 1. What kind of flows are being flagged? (top destination ports) ===")
    d = pd.DataFrame({"proto": X["Protocol"].map({6: "TCP", 17: "UDP"}).fillna("other"), "port": X["Dst Port"].astype(int),
                      "attack": ~is_benign, "conf": conf, "cls": pred_cls})
    g = d.groupby(["proto", "port"]).agg(flows=("attack", "size"), attack_pct=("attack", "mean"), mean_conf=("conf", "mean"),
                                         top_class=("cls", lambda s: s.value_counts().index[0])).reset_index()
    g["attack_pct"] = (g["attack_pct"] * 100).round(0).astype(int).astype(str) + "%"
    g["mean_conf"] = g["mean_conf"].round(2)
    P(g.sort_values("flows", ascending=False).head(12).to_string(index=False))
    tiny = ((X["Tot Fwd Pkts"] + X["Tot Bwd Pkts"]) <= 3).mean()
    P(f"\nFlows with 3 packets or fewer: {tiny:.0%}   |   UDP flows: {(X['Protocol'] == 17).mean():.0%}   |   "
      f"no reply packets: {(X['Tot Bwd Pkts'] == 0).mean():.0%}")

    # ---------------- 2. feature drift vs training Benign
    P("\n=== 2. Feature drift: live flows vs the range of training BENIGN flows ===")
    q = ben.quantile([0.01, 0.5, 0.99])
    iqr = (ben.quantile(0.75) - ben.quantile(0.25)).replace(0, np.nan)
    rows = []
    for f in feats:
        lo, med, hi = q.loc[0.01, f], q.loc[0.5, f], q.loc[0.99, f]
        outside = float(((X[f] < lo) | (X[f] > hi)).mean())
        shift = float((X[f].median() - med) / iqr[f]) if pd.notna(iqr[f]) else float("nan")
        rows.append((f, med, X[f].median(), outside, shift))
    dr = pd.DataFrame(rows, columns=["feature", "train_benign_median", "live_median", "pct_outside_train_1_99", "shift_in_IQRs"])
    dr["pct_outside_train_1_99"] = (dr["pct_outside_train_1_99"] * 100).round(0)
    dr = dr.sort_values("pct_outside_train_1_99", ascending=False)
    P(dr.head(15).round(3).to_string(index=False))
    P("(pct_outside = share of live flows beyond the 1st-99th percentile of training Benign flows)")
    dr.to_csv(out_dir / "feature_drift.csv", index=False)

    # ---------------- 3. sensitivity test
    P("\n=== 3. Which feature group causes the false alarms? ===")
    P("Each group is replaced by typical (median) training-Benign values, then the live flows are classified again.")
    base = float(is_benign.mean())
    med = ben.median()
    res = []
    for name, cols in GROUPS.items():
        cols = [c for c in cols if c in feats]
        X2 = X.copy()
        for c in cols:
            X2[c] = med[c]
        ben2 = float((np.array(classes)[model.predict_proba(X2).argmax(1)] == args.benign).mean())
        res.append((name, ben2, ben2 - base))
    res = pd.DataFrame(res, columns=["group neutralised", "predicted Benign after", "change"]).sort_values("change", ascending=False)
    res["predicted Benign after"] = (res["predicted Benign after"] * 100).round(1).astype(str) + "%"
    res["change"] = (res["change"] * 100).round(1).astype(str) + " pts"
    P(f"Baseline predicted Benign: {base:.1%}")
    P(res.to_string(index=False))

    P("\nHOW TO READ THIS")
    P("- A group whose change is large (e.g. +30 pts) is where live traffic disagrees with the training data.")
    P("  Flags / windows / active-idle => the feature extractor differs from the tool that built the dataset.")
    P("  Port + protocol => the model relies on ports that do not match modern traffic (e.g. 443/UDP QUIC).")
    P("- If no single group helps much, the whole traffic style differs (2018 lab vs today): retrain on local data.")
    (out_dir / "diagnosis.txt").write_text("\n".join(lines))
    print(f"\nSaved: {out_dir / 'diagnosis.txt'} and {out_dir / 'feature_drift.csv'}")


if __name__ == "__main__":
    main()
