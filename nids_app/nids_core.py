"""
nids_core.py - core logic of the XAI Network Intrusion Detection demo.

This file has NO Streamlit code, so it can be tested on its own and reused later
by the live-capture module. It does four jobs:

    1. load the trained model + label encoder + feature list
    2. validate / clean incoming flow records (same 47 features as training)
    3. predict the class of each flow
    4. explain a prediction with SHAP
"""
import json
import os

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
import xgboost as xgb

HERE = os.path.dirname(os.path.abspath(__file__))


def fmt_num(v):
    """Short, readable number formatting for explanations."""
    return f"{v:,.4g}"


class NIDSModel:
    def __init__(self, model_dir="outputs"):
        # ---- 1. Load the artefacts saved by the training notebook ----
        self.model = xgb.XGBClassifier()
        self.model.load_model(os.path.join(model_dir, "xgb_nids.json"))
        self.label_encoder = joblib.load(os.path.join(model_dir, "label_encoder.pkl"))
        self.feature_names = list(joblib.load(os.path.join(model_dir, "feature_names.pkl")))
        self.class_names = list(self.label_encoder.classes_)
        self.benign_label = next((c for c in self.class_names if c.lower() == "benign"), None)

        # Training-data min / mean / max per feature (used to spot unusual inputs)
        with open(os.path.join(HERE, "feature_ranges.json")) as f:
            self.ranges = json.load(f)

        # SHAP explainer (exact and fast for tree models)
        self.explainer = shap.TreeExplainer(self.model)

    # ------------------------------------------------------------------
    # 2. Validation and cleaning
    # ------------------------------------------------------------------
    def prepare(self, df):
        """
        Turn a raw DataFrame into a clean model-ready matrix.

        Returns (X, info):
          X    - DataFrame with exactly the training features, in training order
          info - dict describing problems found (extra columns, invalid rows, out-of-range values)
        Raises ValueError if required feature columns are missing.
        """
        df = df.copy()
        df.columns = [str(c).strip() for c in df.columns]      # CIC files often have stray spaces

        missing = [f for f in self.feature_names if f not in df.columns]
        if missing:
            raise ValueError(f"{len(missing)} required column(s) missing: {missing}")

        info = {"extra_columns": [c for c in df.columns if c not in self.feature_names]}

        # Force numbers; text / inf become NaN and those rows are rejected
        X = df[self.feature_names].apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan)
        bad = X.isna().any(axis=1)
        info["invalid_rows"] = list(X.index[bad])
        X = X.loc[~bad].astype(float)

        # Compare with the range seen during training
        lo = pd.Series({f: self.ranges[f]["min"] for f in self.feature_names})
        hi = pd.Series({f: self.ranges[f]["max"] for f in self.feature_names})
        outside = X.lt(lo, axis=1) | X.gt(hi, axis=1)
        rows = []
        for r, f in zip(*np.where(outside.values)):
            rows.append({"row": X.index[r], "feature": self.feature_names[f],
                         "value": X.iloc[r, f],
                         "training_min": lo.iloc[f], "training_max": hi.iloc[f]})
        info["out_of_range"] = pd.DataFrame(rows)
        return X, info

    # ------------------------------------------------------------------
    # 3. Prediction
    # ------------------------------------------------------------------
    def predict(self, X):
        """Predicted class, confidence and per-class probabilities for every row of X."""
        proba = self.model.predict_proba(X)
        idx = proba.argmax(axis=1)
        out = pd.DataFrame({
            "Prediction": [self.class_names[i] for i in idx],
            "Confidence": proba.max(axis=1),
        }, index=X.index)
        out["Alert"] = out["Prediction"] != self.benign_label
        for k, c in enumerate(self.class_names):
            out[f"P({c})"] = proba[:, k]
        return out

    # ------------------------------------------------------------------
    # 4. Explanation
    # ------------------------------------------------------------------
    def explain(self, x):
        """
        Explain the prediction for ONE flow (DataFrame with 1 row).
        Returns a dict with the predicted class, probabilities and SHAP contributions.
        """
        x = x[self.feature_names]
        proba = self.model.predict_proba(x)[0]
        c = int(proba.argmax())

        sv = self.explainer.shap_values(x)
        # SHAP versions differ: list of arrays vs one 3-D array
        s = sv[c][0] if isinstance(sv, list) else sv[0, :, c]
        base = np.atleast_1d(self.explainer.expected_value)
        base = float(base[c] if len(base) > 1 else base[0])

        contrib = pd.DataFrame({"feature": self.feature_names,
                                "value": x.iloc[0].values,
                                "shap": s})
        contrib = contrib.reindex(contrib["shap"].abs().sort_values(ascending=False).index)
        return {"class_index": c, "class_name": self.class_names[c],
                "confidence": float(proba[c]),
                "probabilities": dict(zip(self.class_names, proba)),
                "shap": s, "base": base, "x": x.iloc[0],
                "contributions": contrib.reset_index(drop=True)}

    def summarize(self, e, top=3):
        """Plain-English explanation of one prediction."""
        c = e["contributions"]
        support = c[c["shap"] > 0].head(top)
        against = c[c["shap"] < 0].head(2)
        name = e["class_name"]
        verdict = "Normal traffic" if name == self.benign_label else "ALERT"
        text = f"**{verdict}: classified as {name}** with {e['confidence']:.1%} confidence."
        if len(support):
            text += " Main evidence for this class: " + "; ".join(
                f"`{r.feature}` = {fmt_num(r.value)} (+{r.shap:.2f})" for r in support.itertuples()) + "."
        if len(against):
            text += " Evidence against: " + "; ".join(
                f"`{r.feature}` = {fmt_num(r.value)} ({r.shap:.2f})" for r in against.itertuples()) + "."
        probs = sorted(e["probabilities"].items(), key=lambda kv: -kv[1])
        if len(probs) > 1 and probs[1][1] > 0.05:
            text += f" Second most likely class: {probs[1][0]} ({probs[1][1]:.1%})."
        return text

    def waterfall(self, e, max_display=12):
        """SHAP waterfall figure for one explained flow."""
        exp = shap.Explanation(values=e["shap"], base_values=e["base"],
                               data=e["x"].values, feature_names=self.feature_names)
        plt.figure()
        shap.plots.waterfall(exp, max_display=max_display, show=False)
        plt.title(f"Why '{e['class_name']}'?  (SHAP, log-odds scale)", fontweight="bold")
        fig = plt.gcf()
        fig.set_size_inches(8, 5.5)
        return fig
