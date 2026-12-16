"""
data_adapter.py - turn EXISTING data (many formats / column naming styles) into the exact 47-feature
table the model was trained on.

Pipeline applied to every file (same cleaning as the training data):
  1. read      CSV / TSV / TXT (delimiter detected), JSON, JSON-lines, XLSX*, Parquet*  (* only if the library is installed)
               and .gz-compressed versions of text formats. Large files are read in chunks.
  2. rename    column names of other tools are mapped to the model's names, e.g.
               "Total Fwd Packets" (CIC-IDS2017) -> "Tot Fwd Pkts", "Init_Win_bytes_forward" -> "Init Fwd Win Byts"
  3. numbers   text -> numbers; +-Infinity / NaN -> row dropped (the training data had none)
  4. units     optional conversion of time columns from ms / s to microseconds (training unit)
  5. negatives rows with negative values in columns that were never negative in training are dropped
               (only the TCP window columns may be -1)
  6. labels    an optional label column is mapped onto the model's class names (e.g. "DoS attacks-Hulk" -> "DoS")
  7. meta      source/destination IP, source port, flow id and timestamp are kept for display

No dependency beyond pandas/numpy is required.
"""
import csv
import gzip
import json
import os
import re
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

DATA_EXTS = {".csv", ".tsv", ".txt", ".json", ".jsonl", ".ndjson", ".xlsx", ".parquet", ".gz"}
MAX_JSON_BYTES = 100 * 1024 * 1024
MAX_XLSX_BYTES = 50 * 1024 * 1024

# Time-valued features (training unit: microseconds)
TIME_FEATURES = ["Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Fwd IAT Std", "Bwd IAT Tot",
                 "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "Active Mean", "Active Min",
                 "Active Std", "Idle Std"]
TIME_FACTORS = {"us": 1.0, "ms": 1_000.0, "s": 1_000_000.0}

# Neutral values used when "fill missing features" is chosen with the "neutral" option
NEUTRAL_FILL = {"Protocol": 6, "Init Fwd Win Byts": -1, "Init Bwd Win Byts": -1}

# Other names under which the same feature is known (CIC-IDS2017 / CICFlowMeter-V3, other exporters).
# Case, spaces, underscores and punctuation are ignored when matching, so "tot_fwd_pkts" == "Tot Fwd Pkts".
ALIASES = {
    "Fwd Act Data Pkts": ["act_data_pkt_fwd", "Fwd Act Data Packets", "Fwd Active Data Packets"],
    "Fwd Seg Size Min": ["min_seg_size_forward", "Fwd Segment Size Min", "Min Segment Size Forward"],
    "Bwd Pkt Len Std": ["Bwd Packet Length Std", "Backward Packet Length Std"],
    "RST Flag Cnt": ["RST Flag Count", "RST Flags Count"],
    "Fwd Header Len": ["Fwd Header Length"],
    "Bwd Pkt Len Mean": ["Bwd Packet Length Mean", "Backward Packet Length Mean"],
    "Dst Port": ["Destination Port", "Dest Port", "dport"],
    "PSH Flag Cnt": ["PSH Flag Count"],
    "Tot Bwd Pkts": ["Total Backward Packets", "Total Bwd Packets", "Total Bwd Pkts"],
    "Bwd Pkts/s": ["Bwd Packets/s", "Backward Packets/s"],
    "Pkt Len Var": ["Packet Length Variance", "Pkt Length Variance"],
    "TotLen Fwd Pkts": ["Total Length of Fwd Packets", "Total Length Fwd Packets", "TotLen Fwd Packets",
                        "Total Fwd Packet Length"],
    "Protocol": ["Proto", "IP Protocol"],
    "Bwd Header Len": ["Bwd Header Length"],
    "Fwd Pkt Len Max": ["Fwd Packet Length Max"],
    "Tot Fwd Pkts": ["Total Fwd Packets", "Total Fwd Pkts"],
    "Init Bwd Win Byts": ["Init_Win_bytes_backward", "Init Win Bytes Backward", "Init Bwd Win Bytes"],
    "TotLen Bwd Pkts": ["Total Length of Bwd Packets", "Total Length Bwd Packets", "TotLen Bwd Packets"],
    "Pkt Len Mean": ["Packet Length Mean"],
    "Init Fwd Win Byts": ["Init_Win_bytes_forward", "Init Win Bytes Forward", "Init Fwd Win Bytes"],
    "URG Flag Cnt": ["URG Flag Count"],
    "Fwd Pkt Len Min": ["Fwd Packet Length Min"],
    "ACK Flag Cnt": ["ACK Flag Count"],
    "Flow Byts/s": ["Flow Bytes/s"],
    "Bwd Pkt Len Max": ["Bwd Packet Length Max"],
    "Bwd IAT Tot": ["Bwd IAT Total"],
    "FIN Flag Cnt": ["FIN Flag Count"],
    "Fwd Pkt Len Std": ["Fwd Packet Length Std"],
    "Fwd Pkt Len Mean": ["Fwd Packet Length Mean"],
    "Flow Pkts/s": ["Flow Packets/s"],
    "Bwd Pkt Len Min": ["Bwd Packet Length Min"],
}

LABEL_KEYS = ["label", "class", "attack", "attackcat", "attacktype", "category", "traffictype", "target", "truelabel"]
META_KEYS = {
    "Src IP": ["srcip", "sourceip", "srcaddr", "sourceaddress", "ipsrc", "src"],
    "Dst IP": ["dstip", "destinationip", "destip", "dstaddr", "destinationaddress", "ipdst", "dst"],
    "Src Port": ["srcport", "sourceport", "sport"],
    "Flow ID": ["flowid"],
    "Timestamp": ["timestamp", "starttime", "flowstart", "ts", "time"],
}


def norm(name):
    """Name -> comparison key (lower case, letters and digits only)."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def alias_index(features):
    idx = {}
    for f in features:
        for a in [f] + ALIASES.get(f, []):
            idx.setdefault(norm(a), f)
    return idx


def map_label(raw, classes):
    """Map a label from any dataset onto the model's class names; None if it cannot be mapped."""
    s = norm(raw)
    if not s or s in ("nan", "none", "null"):
        return None
    by = {norm(c): c for c in classes}
    if s in by:
        return by[s]
    if "benign" in s or s in ("normal", "legitimate", "background"):
        return by.get("benign")
    if "infil" in s:
        return by.get("infiltration")
    if "ddos" in s:
        return by.get("ddos")
    if "dos" in s:
        return by.get("dos")
    if "bot" in s:
        return by.get("bot")
    if "brute" in s or "patator" in s:
        return by.get("bruteforce")
    return None


# ------------------------------------------------------------------------------------------------
# Reading files
# ------------------------------------------------------------------------------------------------
def detect_format(path):
    p = Path(path)
    suffixes = [s.lower() for s in p.suffixes]
    inner = [s for s in suffixes if s != ".gz"]
    ext = inner[-1] if inner else ""
    gz = suffixes[-1:] == [".gz"]
    fmt = {".csv": "csv", ".tsv": "tsv", ".txt": "csv", ".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl",
           ".xlsx": "xlsx", ".parquet": "parquet"}.get(ext)
    if fmt is None and gz:
        fmt = "csv"                                  # plain "something.gz": assume compressed CSV
    return fmt, gz


FORMAT_NAMES = {"csv": "CSV / delimited text", "tsv": "TSV (tab-separated)", "json": "JSON", "jsonl": "JSON lines",
                "xlsx": "Excel workbook", "parquet": "Parquet"}


def _open_text(path, gz):
    return gzip.open(path, "rt", encoding="utf-8", errors="replace") if gz else open(path, "r", encoding="utf-8", errors="replace")


def sniff_delimiter(path, gz):
    try:
        with _open_text(path, gz) as f:
            sample = f.read(16384)
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except Exception:
        return ","


def iter_chunks(path, chunksize=20000, nrows=None):
    """Yield DataFrames of at most `chunksize` rows. `nrows` limits the total rows read (used for previews)."""
    fmt, gz = detect_format(path)
    size = os.path.getsize(path)
    if fmt in ("csv", "tsv"):
        sep = "\t" if fmt == "tsv" else sniff_delimiter(path, gz)
        reader = pd.read_csv(path, sep=sep, chunksize=chunksize, nrows=nrows, low_memory=False,
                             encoding_errors="replace", on_bad_lines="skip")
        for ch in reader:
            yield ch
    elif fmt == "jsonl":
        buf, total = [], 0
        with _open_text(path, gz) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    buf.append(json.loads(line))
                except ValueError:
                    continue
                total += 1
                if len(buf) >= chunksize or (nrows and total >= nrows):
                    yield pd.json_normalize(buf)
                    buf = []
                if nrows and total >= nrows:
                    return
        if buf:
            yield pd.json_normalize(buf)
    elif fmt == "json":
        if size > MAX_JSON_BYTES:
            raise ValueError("JSON files larger than 100 MB are not supported: use JSON-lines or CSV instead")
        with _open_text(path, gz) as f:
            data = json.load(f)
        if isinstance(data, dict):
            lists = [v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
            data = lists[0] if lists else [data]
        df = pd.json_normalize(data) if data and isinstance(data[0], dict) else pd.DataFrame(data)
        if nrows:
            df = df.head(nrows)
        for i in range(0, len(df), chunksize):
            yield df.iloc[i:i + chunksize]
    elif fmt == "xlsx":
        try:
            import openpyxl  # noqa: F401
        except ImportError:
            raise ValueError("Excel files need the optional 'openpyxl' package (pip install openpyxl). "
                             "Save the sheet as CSV instead, or install openpyxl.")
        if size > MAX_XLSX_BYTES:
            raise ValueError("Excel files larger than 50 MB are not supported: save as CSV instead")
        df = pd.read_excel(path, nrows=nrows)
        for i in range(0, len(df), chunksize):
            yield df.iloc[i:i + chunksize]
    elif fmt == "parquet":
        try:
            df = pd.read_parquet(path)
        except ImportError:
            raise ValueError("Parquet files need the optional 'pyarrow' package (pip install pyarrow). "
                             "Save as CSV instead, or install pyarrow.")
        if nrows:
            df = df.head(nrows)
        for i in range(0, len(df), chunksize):
            yield df.iloc[i:i + chunksize]
    else:
        raise ValueError("Unsupported file type. Use CSV, TSV, TXT, JSON, JSON-lines, XLSX, Parquet or .gz of these.")


def count_rows(path):
    """Cheap row estimate for uncompressed delimited text; None when unknown."""
    fmt, gz = detect_format(path)
    if gz or fmt not in ("csv", "tsv", "jsonl"):
        return None
    n = 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            n += block.count(b"\n")
    return max(0, n - (1 if fmt != "jsonl" else 0))


# ------------------------------------------------------------------------------------------------
# Plan: how the columns of THIS file map onto the model
# ------------------------------------------------------------------------------------------------
class Plan:
    def __init__(self, columns, features, classes, label_override=None):
        idx = alias_index(features)
        self.columns = [str(c) for c in columns]
        self.mapping = {}                       # source column -> model feature
        taken = set()
        for c in self.columns:
            f = idx.get(norm(c))
            if f and f not in taken:
                self.mapping[c] = f
                taken.add(f)
        self.features = list(features)
        self.missing = [f for f in features if f not in taken]
        self.renamed = [(c, f) for c, f in self.mapping.items() if c.strip() != f]
        # label
        self.label_col = None
        if label_override and label_override in self.columns:
            self.label_col = label_override
        else:
            for k in LABEL_KEYS:
                hit = next((c for c in self.columns if norm(c) == k and c not in self.mapping), None)
                if hit:
                    self.label_col = hit
                    break
        # meta columns
        self.meta = {}
        for out, keys in META_KEYS.items():
            hit = next((c for c in self.columns if norm(c) in keys and c not in self.mapping and c != self.label_col), None)
            if hit:
                self.meta[out] = hit
        used = set(self.mapping) | set(self.meta.values()) | ({self.label_col} if self.label_col else set())
        self.ignored = [c for c in self.columns if c not in used and not str(c).startswith("Unnamed")]


def parse_epoch(series):
    """Timestamps (text or numbers) -> seconds since 1970 (float), NaN where unreadable."""
    num = pd.to_numeric(series, errors="coerce")
    if len(series) and num.notna().mean() > 0.9:
        v = num.astype(float)
        v = v.where(v <= 1e14, v / 1e6)
        v = v.where((v <= 1e11) | (v > 1e14), v / 1e3)
        return v
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        dt = pd.to_datetime(series, errors="coerce", dayfirst=True)
    return (dt - pd.Timestamp("1970-01-01")) / pd.Timedelta(seconds=1)


class Prep:
    """Applies the plan + cleaning to chunks of data and keeps statistics for the report."""

    def __init__(self, plan, ranges, classes, time_unit="us", fill="none"):
        self.plan, self.ranges, self.classes = plan, ranges, classes
        self.factor = TIME_FACTORS.get(time_unit, 1.0)
        self.time_unit, self.fill = time_unit, fill
        self.nonneg = [f for f in plan.features if ranges[f]["min"] >= 0]
        self.label_map = {}
        self.stats = {"rows_read": 0, "rows_kept": 0, "dropped_missing_or_inf": 0, "dropped_negative": 0}

    def report(self):
        p = self.plan
        return {**self.stats,
                "features_mapped": len(p.features) - len(p.missing), "features_total": len(p.features),
                "features_missing": list(p.missing), "features_filled": list(p.missing) if self.fill != "none" else [],
                "columns_renamed": len(p.renamed), "columns_ignored": len(p.ignored),
                "label_column": p.label_col, "time_unit": self.time_unit, "fill": self.fill,
                "label_map": dict(list(self.label_map.items())[:25])}

    def transform(self, df):
        """Return (X, meta, labels). X has exactly the model features, as floats, only valid rows."""
        p = self.plan
        self.stats["rows_read"] += len(df)
        X = pd.DataFrame(index=df.index)
        for src, f in p.mapping.items():
            X[f] = pd.to_numeric(df[src], errors="coerce")
        for f in p.missing:
            if self.fill == "zero":
                X[f] = float(NEUTRAL_FILL.get(f, 0))
            elif self.fill == "mean":
                X[f] = float(self.ranges[f]["mean"])
            else:
                X[f] = np.nan
        X = X[p.features].astype(float).replace([np.inf, -np.inf], np.nan)
        if self.factor != 1.0:
            cols = [f for f in TIME_FEATURES if f in X.columns]
            X[cols] = X[cols] * self.factor
        bad_nan = X.isna().any(axis=1)
        bad_neg = (X[self.nonneg] < 0).any(axis=1) & ~bad_nan
        keep = ~(bad_nan | bad_neg)
        self.stats["dropped_missing_or_inf"] += int(bad_nan.sum())
        self.stats["dropped_negative"] += int(bad_neg.sum())
        self.stats["rows_kept"] += int(keep.sum())

        meta = pd.DataFrame(index=df.index)
        for out, col in p.meta.items():
            meta[out] = parse_epoch(df[col]) if out == "Timestamp" else df[col]
        labels = None
        if p.label_col:
            raw = df[p.label_col].astype(str).str.strip()
            for v in raw[keep].unique():
                if v not in self.label_map:
                    self.label_map[v] = map_label(v, self.classes) or v
            labels = raw.map(self.label_map)
        return X[keep], meta[keep], (labels[keep] if labels is not None else None)


# ------------------------------------------------------------------------------------------------
# Preview of a file (what will happen if you import it)
# ------------------------------------------------------------------------------------------------
def inspect_file(path, features, ranges, classes, time_unit="us", fill="none", label_col=None, sample_rows=5000):
    fmt, gz = detect_format(path)
    out = {"kind": "data", "format": FORMAT_NAMES.get(fmt, "unknown"), "size": os.path.getsize(path),
           "warnings": [], "blocking": None}
    try:
        head = next(iter_chunks(path, chunksize=sample_rows, nrows=sample_rows), None)
    except ValueError as e:
        out["blocking"] = str(e)
        out["can_import"] = False
        return out
    except Exception as e:
        out["blocking"] = f"Could not read the file: {type(e).__name__}: {e}"
        out["can_import"] = False
        return out
    if head is None or head.empty or len(head.columns) < 2:
        out["blocking"] = "The file has no readable rows or columns."
        out["can_import"] = False
        return out

    rows = count_rows(path)
    out["rows_estimate"] = rows if rows is not None else (len(head) if len(head) < sample_rows else None)
    plan = Plan(head.columns, features, classes, label_override=label_col)
    prep = Prep(plan, ranges, classes, time_unit=time_unit, fill=fill)
    out.update({
        "columns": len(plan.columns), "mapped": len(features) - len(plan.missing), "total_features": len(features),
        "missing": plan.missing, "renamed": [[a, b] for a, b in plan.renamed[:60]], "renamed_count": len(plan.renamed),
        "ignored": plan.ignored[:40], "ignored_count": len(plan.ignored),
        "all_columns": plan.columns[:300], "label_column": plan.label_col,
        "meta": {k: v for k, v in plan.meta.items()},
    })

    # time-unit hint from the raw Flow Duration column
    fd_col = next((c for c, f in plan.mapping.items() if f == "Flow Duration"), None)
    if fd_col is not None:
        fd = pd.to_numeric(head[fd_col], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        fd = fd[fd > 0]
        if len(fd):
            p50, p99 = float(fd.median()), float(fd.quantile(0.99))
            out["duration_stats"] = {"median": p50, "p99": p99, "max": float(fd.max())}
            if p99 <= 130 and (fd % 1 != 0).any() and time_unit == "us":
                out["time_unit_suggestion"] = "s"
                out["warnings"].append(f"Flow Duration values (median {p50:g}, max {fd.max():g}) look like SECONDS, but the "
                                       "model expects microseconds. Set 'Time unit in file' to seconds.")
            elif p50 < 1000 and time_unit == "us":
                out["warnings"].append(f"Flow Duration is small (median {p50:g}). The model expects microseconds "
                                       "(typical flows are 10,000 to 10,000,000). Check the time unit.")

    # missing features
    if plan.missing and fill == "none":
        out["blocking"] = (f"{len(plan.missing)} of {len(features)} features are missing from this file. "
                           "Choose 'Fill missing features' to continue (less reliable), or use data that contains them.")
    elif plan.missing:
        out["warnings"].append(f"{len(plan.missing)} missing feature(s) will be filled with "
                               f"{'neutral values' if fill == 'zero' else 'the training average'}: predictions are less reliable.")
    if len(plan.missing) > len(features) // 2:
        out["blocking"] = (out["blocking"] or "") + " More than half of the features are missing, so results would not be meaningful."
        if fill != "none":
            out["blocking"] = f"{len(plan.missing)} of {len(features)} features are missing: results would not be meaningful."

    # cleaning statistics + normalised sample on the first rows
    X, meta, labels = prep.transform(head)
    out["sample_rows_read"] = len(head)
    out["cleaning"] = {k: prep.stats[k] for k in ("rows_read", "rows_kept", "dropped_missing_or_inf", "dropped_negative")}
    if prep.stats["rows_kept"] == 0 and not out["blocking"]:
        out["blocking"] = "No usable rows in the first rows of the file (all contain missing, infinite or negative values)."
    dropped = prep.stats["rows_read"] - prep.stats["rows_kept"]
    if dropped and prep.stats["rows_read"]:
        out["warnings"].append(f"{dropped / prep.stats['rows_read']:.0%} of the sampled rows will be dropped "
                               f"({prep.stats['dropped_missing_or_inf']} missing/infinite, {prep.stats['dropped_negative']} negative values), "
                               "as in the training data cleaning.")
    out["sample_norm"] = [{f: float(v) for f, v in row.items()} for row in X.head(3).to_dict("records")]

    if len(X):
        lo = pd.Series({f: ranges[f]["min"] for f in features})
        hi = pd.Series({f: ranges[f]["max"] for f in features})
        outside = X.lt(lo, axis=1) | X.gt(hi, axis=1)
        row_pct = float(outside.any(axis=1).mean())
        out["out_of_range_rows_pct"] = round(row_pct * 100, 1)
        if row_pct > 0.05:
            worst = outside.mean().sort_values(ascending=False).head(4)
            out["warnings"].append(f"{row_pct:.0%} of sampled rows have values beyond the training range "
                                   f"(mainly {', '.join(worst.index[:3])}). Check units and the data source.")

    # labels
    if plan.label_col:
        vc = head[plan.label_col].astype(str).str.strip().value_counts().head(15)
        out["label_values"] = [{"value": v, "count": int(n), "mapped": map_label(v, classes)} for v, n in vc.items()]
        unmapped = [x["value"] for x in out["label_values"] if x["mapped"] is None]
        if unmapped:
            out["warnings"].append("Labels not recognised as one of the model's classes (kept as-is, will count as "
                                   f"mismatches): {', '.join(unmapped[:5])}")
    else:
        out["warnings"].append("No label column found: predictions will be shown without an accuracy comparison.")

    ok_ts = "Timestamp" in plan.meta
    out["has_timestamps"] = ok_ts
    out["can_import"] = out["blocking"] is None
    return out
