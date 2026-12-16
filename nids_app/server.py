"""
server.py - web backend for the XAI-NIDS dashboard.

Start (from your project folder, the one that contains `outputs/`):
    sudo .venv/bin/python3 nids_app/server.py            # live capture needs admin rights
    .venv/bin/python3 nids_app/server.py                 # replay demos work without sudo
Then open  http://127.0.0.1:8000

Every time you press "Start", a NEW folder is created:
    sessions/<date>_<time>_<mode>/flows.csv      all flows + predictions (+ true labels in dataset replay)
    sessions/<date>_<time>_<mode>/session.json   interface, start/end time, counts

Modes
    live  - capture packets from a network interface (needs sudo)
    pcap  - replay a recorded .pcap/.pcapng file as if it were live
    csv   - replay flow records (e.g. held-out test flows exported from the notebook) as if they were live
    import- analyse EXISTING data (CSV/TSV/JSON/JSON-lines/XLSX/Parquet, other tools' column names) after it has
            been converted into the 47 model features by data_adapter.py

By default, the server binds to 0.0.0.0 and reads PORT from the environment (default 8000),
rejects untrusted Host headers via TrustedHostMiddleware, and requires X-NIDS: 1 on
state-changing requests.
"""
import argparse
import csv
import json
import os
import queue
import random
import re
import shutil
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import flow_builder as fb                      # noqa: E402
from nids_core import NIDSModel                # noqa: E402
import data_adapter as da                      # noqa: E402

SAFE_ID = re.compile(r"^[A-Za-z0-9_\-]+$")
SAFE_FILE = re.compile(r"^[A-Za-z0-9_\-. ]+$")
MAX_UPLOAD = 500 * 1024 * 1024                 # 500 MB
MEM_FEATURE_ROWS = 50_000                      # keep raw features in RAM for the latest N flows
CSV_SPEED = {"slow": 0.5, "normal": 0.15, "fast": 0.03, "max": 0.0}       # seconds between flows
PCAP_SPEED = {"1x": 1.0, "10x": 10.0, "50x": 50.0, "max": 0.0}
IMPORT_QUEUE_LIMIT = 2000                      # back-pressure: never hold more than this many unclassified rows in RAM
# Upper limit of flows per import. Each flow costs roughly 1 KB of RAM while a session is open, so the default
# suits small (512 MB) servers; raise it with the IMPORT_MAX_FLOWS environment variable on bigger instances.
IMPORT_MAX_FLOWS = int(os.environ.get("IMPORT_MAX_FLOWS", 100_000))


def give_to_user(path):
    """Files created under sudo are handed back to the normal user so they can open/delete them."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            os.chown(path, int(uid), int(gid))
        except OSError:
            pass


def unit_of(ranges, f):
    return ranges.get(f, {}).get("unit", "")


class Engine:
    """Owns the model and the currently running (or last finished) session."""

    def __init__(self, model_dir, data_dir):
        self.nids = NIDSModel(model_dir)
        self.features = self.nids.feature_names
        self.classes = self.nids.class_names
        self.benign = self.nids.benign_label
        self.data_dir = Path(data_dir)
        self.sessions_dir = self.data_dir / "sessions"
        self.demo_dir = self.data_dir / "demo"
        self.pcap_dir = self.data_dir / "pcaps"
        self.import_dir = self.data_dir / "imports"
        for d in (self.sessions_dir, self.demo_dir, self.pcap_dir, self.import_dir):
            d.mkdir(parents=True, exist_ok=True)
            give_to_user(d)
        self.csv_cols = (["Time", "Flow ID", "Src IP", "Src Port", "Dst IP", "Start Time", "End Reason"]
                         + self.features + ["Prediction", "Confidence"]
                         + [f"P({c})" for c in self.classes] + ["True Label"])
        self.lock = threading.RLock()
        self.running = False
        self.session_id = None
        self.reset_runtime()

    def reset_runtime(self):
        self.mode = None
        self.source = None
        self.started = None
        self.ended = None
        self.flows = []                  # light dicts for the UI
        self.feats = []                  # raw feature vectors (tuples), None once dropped
        self.packets = 0
        self.open_flows = 0
        self.skipped = 0
        self.error = None
        self.session_dir = None
        self.csv_file = None
        self.csv_writer = None
        self.q = queue.Queue()
        self.stop_event = threading.Event()
        self.producers_done = threading.Event()
        self.worker = None
        self.supervisor = None
        self.sniffer = None
        self.progress = None             # {"done": n, "total": m} for imports
        self.prep_report = None          # data-preparation statistics for imports
        self.extra = {}

    # ------------------------------------------------------------------ sessions
    def _begin_session(self, mode, source, extra=None):
        with self.lock:
            if self.running:
                raise HTTPException(409, "A session is already running. Stop it first.")
            self.reset_runtime()
            sid = datetime.now().strftime("%Y-%m-%d_%H-%M-%S") + "_" + mode
            n = 1
            while (self.sessions_dir / sid).exists():
                n += 1
                sid = f"{sid.rsplit('_', 1)[0]}_{mode}{n}"
            d = self.sessions_dir / sid
            d.mkdir(parents=True)
            give_to_user(d)
            self.session_id, self.session_dir = sid, d
            self.mode, self.source = mode, source
            self.started = time.time()
            self.csv_file = open(d / "flows.csv", "w", newline="")
            self.csv_writer = csv.DictWriter(self.csv_file, fieldnames=self.csv_cols, extrasaction="ignore",
                                             restval="")
            self.csv_writer.writeheader()
            self.csv_file.flush()
            give_to_user(d / "flows.csv")
            self.running = True
            self.extra = extra or {}
            self._write_info("running")
            self.worker = threading.Thread(target=self._worker_loop, daemon=True)
            self.worker.start()
            return sid

    def _write_info(self, status):
        counts = {}
        for f in self.flows:
            counts[f["pred"]] = counts.get(f["pred"], 0) + 1
        info = {"id": self.session_id, "mode": self.mode, "source": self.source, "status": status,
                "started": self.started, "ended": self.ended,
                "duration": round((self.ended or time.time()) - self.started, 1) if self.started else 0,
                "flows": len(self.flows), "packets": self.packets, "skipped": self.skipped,
                "counts": counts, "error": self.error, **getattr(self, "extra", {})}
        p = self.session_dir / "session.json"
        p.write_text(json.dumps(info, indent=1))
        give_to_user(p)

    def _finish(self):
        with self.lock:
            self.ended = time.time()
            try:
                if self.csv_file:
                    self.csv_file.flush()
                    self.csv_file.close()
            finally:
                self.csv_file = None
            self.running = False
            self._write_info("finished" if not self.error else "error")
            for p in self.session_dir.iterdir():
                give_to_user(p)

    def _supervise(self, producer):
        try:
            producer()
        except Exception as e:                      # keep the server alive whatever happens
            self.error = f"{type(e).__name__}: {e}"
        finally:
            self.producers_done.set()
            if self.worker:
                self.worker.join(timeout=120)
            self._finish()

    def stop(self):
        sup = None
        with self.lock:
            if not self.running:
                return
            self.stop_event.set()
            sup = self.supervisor
        if sup:
            sup.join(timeout=60)

    # ------------------------------------------------------------------ classification worker
    def _worker_loop(self):
        while True:
            try:
                first = self.q.get(timeout=0.3)
            except queue.Empty:
                if self.producers_done.is_set() and self.q.empty():
                    break
                continue
            batch = [first]
            while len(batch) < 128:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            try:
                self._classify(batch)
            except Exception as e:
                self.error = f"classification error: {e}"

    def _classify(self, batch):
        feats = self.features
        X = pd.DataFrame([[r.get(f, np.nan) for f in feats] for r in batch], columns=feats)
        X = X.apply(pd.to_numeric, errors="coerce")
        ok = np.isfinite(X.values).all(axis=1)
        self.skipped += int((~ok).sum())
        if not ok.any():
            return
        Xv = X[ok].astype(float)
        proba = self.nids.model.predict_proba(Xv)
        rows = [r for r, g in zip(batch, ok) if g]
        now = time.time()
        with self.lock:
            for r, p, vec in zip(rows, proba, Xv.values):
                t_src = r.get("_t")
                t_row = float(t_src) if t_src is not None and np.isfinite(t_src) else now
                k = int(p.argmax())
                seq = len(self.flows)
                full = {c: r.get(c, "") for c in ("Flow ID", "Src IP", "Src Port", "Dst IP", "Start Time", "End Reason")}
                full.update({f: float(v) for f, v in zip(feats, vec)})
                full.update({"Time": round(t_row, 3), "Prediction": self.classes[k], "Confidence": round(float(p[k]), 5),
                             "True Label": r.get("True Label", "")})
                full.update({f"P({c})": round(float(pp), 5) for c, pp in zip(self.classes, p)})
                if self.csv_writer:
                    self.csv_writer.writerow(full)
                self.flows.append(self.light(seq, full))
                self.feats.append(tuple(float(v) for v in vec))
                drop = seq - MEM_FEATURE_ROWS
                if drop >= 0:
                    self.feats[drop] = None
            if self.csv_file:
                self.csv_file.flush()

    def light(self, seq, full):
        """Compact record sent to the browser."""
        def num(key, cast=int, default=0):
            try:
                return cast(float(full.get(key, default)))
            except (TypeError, ValueError):
                return default
        sp = full.get("Src Port", "")
        return {
            "seq": seq, "t": float(full.get("Time") or 0),
            "si": full.get("Src IP") or None, "sp": int(float(sp)) if str(sp) not in ("", "nan") else None,
            "di": full.get("Dst IP") or None, "dp": num("Dst Port"), "pr": num("Protocol"),
            "end": full.get("End Reason") or None,
            "pred": full["Prediction"], "conf": float(full["Confidence"]),
            "probs": {c: float(full.get(f"P({c})") or 0) for c in self.classes},
            "tl": (full.get("True Label") or None),
            "fp": num("Tot Fwd Pkts"), "bp": num("Tot Bwd Pkts"),
            "fb": num("TotLen Fwd Pkts"), "bb": num("TotLen Bwd Pkts"), "dur": num("Flow Duration"),
        }

    # ------------------------------------------------------------------ producers
    def start_live(self, iface, idle, ipv6):
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise HTTPException(400, "Live capture needs administrator rights. Stop the server and restart it "
                                     "with:  sudo .venv/bin/python3 nids_app/server.py")
        fb.load_scapy()
        from scapy.all import AsyncSniffer
        gen = fb.FlowGenerator(lambda row: self.q.put(row))

        def on_packet(sp):
            p = fb.scapy_to_pkt(sp, ipv6)
            if p is not None:
                gen.add_packet(p, wall_time=time.time())

        sniffer = AsyncSniffer(iface=iface, prn=on_packet, store=False)
        try:
            sniffer.start()
        except Exception as e:
            raise HTTPException(400, f"Could not start capture on '{iface}': {e}")
        time.sleep(0.7)
        exc = getattr(sniffer, "exception", None)
        if exc is not None or not getattr(sniffer, "running", True):
            try:
                sniffer.stop()
            except Exception:
                pass
            raise HTTPException(400, f"Could not capture on '{iface}'. Check the interface name and that the "
                                     f"server runs with sudo. Details: {exc}")

        sid = self._begin_session("live", iface, {"idle_seconds": idle, "ipv6": ipv6})
        self.sniffer = sniffer

        def producer():
            try:
                while not self.stop_event.is_set():
                    time.sleep(1.0)
                    if getattr(sniffer, "exception", None) is not None:
                        self.error = f"capture stopped: {sniffer.exception}"
                        break
                    gen.flush_idle(time.time(), idle)
                    self.packets, self.open_flows = gen.n_packets, len(gen.current)
            finally:
                try:
                    sniffer.stop()
                except Exception:
                    pass
                gen.flush_all()
                self.packets, self.open_flows = gen.n_packets, 0

        self._launch(producer)
        return sid

    def start_pcap(self, name, speed, idle, ipv6):
        path = self.pcap_dir / name
        if not SAFE_FILE.match(name) or not path.is_file():
            raise HTTPException(404, "pcap file not found in the pcaps folder")
        factor = PCAP_SPEED.get(speed, 10.0)
        sid = self._begin_session("pcap", name, {"speed": speed, "ipv6": ipv6})

        def producer():
            fb.load_scapy()
            from scapy.utils import PcapReader
            gen = fb.FlowGenerator(lambda row: self.q.put(row))
            prev, n = None, 0
            with PcapReader(str(path)) as rd:
                for sp in rd:
                    if self.stop_event.is_set():
                        break
                    p = fb.scapy_to_pkt(sp, ipv6)
                    if p is None:
                        continue
                    if factor and prev is not None and p.ts > prev:
                        time.sleep(min((p.ts - prev) / 1e6 / factor, 0.5))
                    prev = p.ts
                    gen.add_packet(p)
                    n += 1
                    if n % 100 == 0:
                        gen.flush_idle_pcap(p.ts, idle * 1e6)
                        self.packets, self.open_flows = gen.n_packets, len(gen.current)
                    if n >= 2_000_000:
                        break
            gen.flush_all()
            self.packets, self.open_flows = gen.n_packets, 0

        self._launch(producer)
        return sid

    def start_csv(self, name, speed, shuffle, limit):
        path = self.demo_dir / name
        if not SAFE_FILE.match(name) or not path.is_file():
            raise HTTPException(404, "CSV file not found in the demo folder")
        df = pd.read_csv(path)
        df.columns = [str(c).strip() for c in df.columns]
        missing = [f for f in self.features if f not in df.columns]
        if missing:
            raise HTTPException(400, f"The CSV is missing {len(missing)} feature column(s), e.g. {missing[:4]}")
        label_col = next((c for c in ("Label", "True Label") if c in df.columns), None)
        idx = list(range(len(df)))
        if shuffle:
            random.Random(42).shuffle(idx)
        if limit:
            idx = idx[:limit]
        delay = CSV_SPEED.get(speed, 0.15)
        sid = self._begin_session("csv", name, {"speed": speed, "shuffle": shuffle, "rows": len(idx)})

        def producer():
            for i in idx:
                if self.stop_event.is_set():
                    break
                r = df.iloc[i]
                row = {f: r[f] for f in self.features}
                for m in ("Flow ID", "Src IP", "Src Port", "Dst IP", "End Reason"):
                    if m in df.columns:
                        row[m] = r[m]
                if label_col:
                    row["True Label"] = str(r[label_col])
                self.q.put(row)
                self.packets += 1
                if delay:
                    time.sleep(delay)

        self._launch(producer)
        return sid

    def start_import(self, name, speed, limit, time_unit, fill, label_col):
        """Analyse an existing data file: convert it to the 47 model features, then classify every row."""
        path = self.import_dir / name
        if not SAFE_FILE.match(name) or Path(name).name != name or not path.is_file():
            raise HTTPException(404, "file not found in the imports folder")
        if time_unit not in da.TIME_FACTORS or fill not in ("none", "zero", "mean"):
            raise HTTPException(400, "bad time unit or fill option")
        report = da.inspect_file(str(path), self.features, self.nids.ranges, self.classes,
                                 time_unit=time_unit, fill=fill, label_col=label_col or None)
        if not report.get("can_import"):
            raise HTTPException(400, report.get("blocking") or "This file cannot be imported.")
        columns = next(da.iter_chunks(str(path), chunksize=10, nrows=10)).columns
        plan = da.Plan(columns, self.features, self.classes, label_override=label_col or None)
        prep = da.Prep(plan, self.nids.ranges, self.classes, time_unit=time_unit, fill=fill)
        est = report.get("rows_estimate")
        total = min(limit, est) if est else limit
        delay = CSV_SPEED.get(speed, 0.0)
        sid = self._begin_session("import", name, {"speed": speed, "time_unit": time_unit, "fill": fill,
                                                   "limit": limit, "format": report.get("format")})
        self.progress = {"done": 0, "total": int(total)}
        self.prep_report = prep.report()

        def producer():
            done = 0
            for chunk in da.iter_chunks(str(path), chunksize=5000):
                if self.stop_event.is_set() or done >= limit:
                    break
                X, meta, labels = prep.transform(chunk)
                recs = X.to_dict("records")
                metas = meta.to_dict("records") if len(meta.columns) else [{}] * len(recs)
                labs = labels.tolist() if labels is not None else [None] * len(recs)
                for rec, m, lab in zip(recs, metas, labs):
                    if self.stop_event.is_set() or done >= limit:
                        break
                    row = dict(rec)
                    for k in ("Src IP", "Dst IP", "Src Port", "Flow ID"):
                        if k in m and pd.notna(m[k]):
                            row[k] = m[k]
                    ts = m.get("Timestamp")
                    if ts is not None and pd.notna(ts):
                        row["_t"], row["Start Time"] = float(ts), float(ts)
                    if lab is not None:
                        row["True Label"] = lab
                    while self.q.qsize() > IMPORT_QUEUE_LIMIT and not self.stop_event.is_set():
                        time.sleep(0.01)             # wait for the classifier: keeps memory flat on small servers
                    self.q.put(row)
                    done += 1
                    if delay:
                        self.progress["done"] = done
                        time.sleep(delay)
                self.progress["done"] = done
                self.packets = done
                self.prep_report = prep.report()
            self.progress["done"] = done
            self.progress["total"] = done if not self.stop_event.is_set() else self.progress["total"]
            self.prep_report = prep.report()
            self.extra["prep"] = self.prep_report

        self._launch(producer)
        return sid

    def _launch(self, producer):
        t = threading.Thread(target=self._supervise, args=(producer,), daemon=True)
        self.supervisor = t
        t.start()

    # ------------------------------------------------------------------ queries
    def status(self):
        with self.lock:
            return {"running": self.running, "mode": self.mode, "source": self.source,
                    "session_id": self.session_id, "started": self.started, "ended": self.ended,
                    "flows": len(self.flows), "packets": self.packets, "open_flows": self.open_flows,
                    "skipped": self.skipped, "queued": self.q.qsize(), "error": self.error,
                    "progress": self.progress, "prep": self.prep_report}

    def flows_since(self, since, limit=0):
        with self.lock:
            start = max(0, since)
            end = start + limit if limit and limit > 0 else None
            return self.flows[start:end], len(self.flows)

    def feature_vector(self, sid, seq):
        """Raw features of one flow: from memory for the current session, otherwise from its CSV."""
        with self.lock:
            if sid == self.session_id and 0 <= seq < len(self.feats) and self.feats[seq] is not None:
                return list(self.feats[seq]), (self.flows[seq] if seq < len(self.flows) else None)
        if not SAFE_ID.match(sid):
            raise HTTPException(400, "bad session id")
        path = self.sessions_dir / sid / "flows.csv"
        if not path.is_file():
            raise HTTPException(404, "session not found")
        row = pd.read_csv(path, skiprows=range(1, seq + 1), nrows=1)
        if row.empty:
            raise HTTPException(404, "flow not found")
        return [float(row.iloc[0][f]) for f in self.features], None

    def explain(self, sid, seq):
        vec, light = self.feature_vector(sid, seq)
        X = pd.DataFrame([vec], columns=self.features)
        e = self.nids.explain(X)
        c = e["contributions"]
        top = c.head(12)
        rest = c.iloc[12:]
        contribs = [{"feature": r.feature, "value": float(r.value), "shap": float(r.shap),
                     "unit": unit_of(self.nids.ranges, r.feature)} for r in top.itertuples()]
        return {"class": e["class_name"], "confidence": e["confidence"],
                "probabilities": {k: float(v) for k, v in e["probabilities"].items()},
                "base": float(e["base"]), "contributions": contribs,
                "others": float(rest["shap"].sum()), "n_others": int(len(rest)),
                "summary": self.nids.summarize(e), "flow": light}

    # ------------------------------------------------------------------ session history
    def list_sessions(self):
        out = []
        for d in sorted(self.sessions_dir.iterdir(), reverse=True):
            p = d / "session.json"
            if not (d.is_dir() and p.is_file()):
                continue
            try:
                info = json.loads(p.read_text())
            except Exception:
                continue
            if info.get("status") == "running" and info["id"] != self.session_id:
                info["status"] = "interrupted"
                try:
                    info["flows"] = max(0, sum(1 for _ in open(d / "flows.csv")) - 1)
                except OSError:
                    pass
            out.append(info)
        return out

    def session_flows(self, sid):
        if not SAFE_ID.match(sid):
            raise HTTPException(400, "bad session id")
        path = self.sessions_dir / sid / "flows.csv"
        if not path.is_file():
            raise HTTPException(404, "session not found")
        df = pd.read_csv(path).fillna("")
        return [self.light(i, r) for i, r in enumerate(df.to_dict("records"))]

    def delete_session(self, sid):
        if not SAFE_ID.match(sid):
            raise HTTPException(400, "bad session id")
        if self.running and sid == self.session_id:
            raise HTTPException(409, "Stop the running session before deleting it.")
        d = self.sessions_dir / sid
        if not d.is_dir() or d.resolve().parent != self.sessions_dir.resolve():
            raise HTTPException(404, "session not found")
        shutil.rmtree(d)


# ----------------------------------------------------------------------------------------------
# HTTP layer
# ----------------------------------------------------------------------------------------------
class StartReq(BaseModel):
    mode: str                         # live | pcap | csv
    iface: str | None = None
    file: str | None = None
    speed: str | None = None
    idle: float = 10.0
    ipv6: bool = False
    shuffle: bool = True
    limit: int = 500
    time_unit: str = "us"            # import mode: unit of the time columns in the file (us | ms | s)
    fill: str = "none"               # import mode: none | zero | mean  (what to do with missing features)
    label_col: str | None = None     # import mode: label column override (auto-detected when empty)


def interface_list():
    """Network interfaces with a friendly hint (Mac: en0 = Wi-Fi, vmnet* = VMware)."""
    names = []
    try:
        fb.load_scapy()
        from scapy.all import conf, get_if_list
        try:
            names = [(i.name, getattr(i, "ip", "") or "") for i in conf.ifaces.values()]
        except Exception:
            names = [(n, "") for n in get_if_list()]
    except Exception:
        pass

    def hint(n):
        if n.startswith("en"):
            return "Wi-Fi / Ethernet" if n == "en0" else "Ethernet / adapter"
        if n.startswith("vmnet"):
            return "VMware virtual network"
        if n.startswith(("bridge", "vboxnet")):
            return "VM bridge"
        if n.startswith("lo"):
            return "loopback (this computer only)"
        return ""

    rank = lambda n: (0 if n == "en0" else 1 if n.startswith(("vmnet", "bridge")) else 2 if n.startswith("en") else 3, n)
    seen, out = set(), []
    for n, ip in sorted(names, key=lambda x: rank(x[0])):
        if n in seen or n.startswith(("utun", "awdl", "llw", "ap", "anpi", "gif", "stf")):
            continue
        seen.add(n)
        out.append({"name": n, "ip": ip, "hint": hint(n)})
    return out


def parse_allowed_hosts():
    raw = os.environ.get("ALLOWED_HOSTS", "127.0.0.1,localhost,testserver,.onrender.com")
    hosts = [h.strip() for h in raw.split(",") if h.strip()]
    return hosts or ["127.0.0.1", "localhost", "testserver", ".onrender.com"]


def create_app(model_dir="outputs", data_dir="."):
    engine = Engine(model_dir, data_dir)
    app = FastAPI(title="XAI-NIDS", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=parse_allowed_hosts())

    @app.middleware("http")
    async def csrf_guard(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-nids") != "1":
            return JSONResponse({"detail": "missing X-NIDS header"}, status_code=403)
        response = await call_next(request)
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    @app.get("/")
    def index():
        return FileResponse(HERE / "static" / "index.html", headers={"Cache-Control": "no-store"})

    @app.get("/api/model")
    def model_info():
        return {"classes": engine.classes, "benign": engine.benign, "n_features": len(engine.features),
                "root": (hasattr(os, "geteuid") and os.geteuid() == 0), "data_dir": str(engine.data_dir.resolve()),
                "import_max": IMPORT_MAX_FLOWS}

    @app.get("/api/interfaces")
    def interfaces():
        return interface_list()

    @app.get("/api/sources")
    def sources():
        def listing(folder, exts):
            return [{"name": p.name, "size": p.stat().st_size} for p in sorted(folder.iterdir())
                    if p.is_file() and p.suffix.lower() in exts]
        return {"csv": listing(engine.demo_dir, {".csv"}), "pcap": listing(engine.pcap_dir, {".pcap", ".pcapng", ".cap"}),
                "data": listing(engine.import_dir, da.DATA_EXTS)}

    @app.post("/api/upload")
    async def upload(request: Request, kind: str, name: str):
        if kind not in ("csv", "pcap", "data") or not SAFE_FILE.match(name) or name.startswith("."):
            raise HTTPException(400, "bad file name or kind")
        ok_ext = {"csv": {".csv"}, "pcap": {".pcap", ".pcapng", ".cap"}, "data": da.DATA_EXTS}[kind]
        if Path(name).suffix.lower() not in ok_ext:
            raise HTTPException(400, f"{kind} files must end with {', '.join(sorted(ok_ext))}")
        dest = {"csv": engine.demo_dir, "pcap": engine.pcap_dir, "data": engine.import_dir}[kind] / name
        size = 0
        with open(dest, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_UPLOAD:
                    f.close()
                    dest.unlink(missing_ok=True)
                    raise HTTPException(413, "file too large (limit 500 MB)")
                f.write(chunk)
        give_to_user(dest)
        return {"name": name, "size": size}

    @app.delete("/api/files")
    def delete_file(kind: str, name: str):
        folder = {"csv": engine.demo_dir, "pcap": engine.pcap_dir, "data": engine.import_dir}.get(kind)
        if folder is None or not SAFE_FILE.match(name) or Path(name).name != name or name.startswith("."):
            raise HTTPException(400, "bad file name or kind")
        target = folder / name
        if not target.is_file():
            raise HTTPException(404, "file not found")
        if engine.running and engine.source == name:
            raise HTTPException(409, "This file is in use by the running session.")
        target.unlink()
        return {"deleted": name}

    @app.get("/api/import/preview")
    def import_preview(file: str, time_unit: str = "us", fill: str = "none", label_col: str | None = None):
        path = engine.import_dir / file
        if not SAFE_FILE.match(file) or Path(file).name != file or not path.is_file():
            raise HTTPException(404, "file not found in the imports folder")
        if time_unit not in da.TIME_FACTORS or fill not in ("none", "zero", "mean"):
            raise HTTPException(400, "bad time unit or fill option")
        return da.inspect_file(str(path), engine.features, engine.nids.ranges, engine.classes,
                               time_unit=time_unit, fill=fill, label_col=label_col or None)

    @app.post("/api/start")
    def start(req: StartReq):
        if req.mode == "live":
            if not req.iface:
                raise HTTPException(400, "choose a network interface")
            sid = engine.start_live(req.iface, max(2.0, min(req.idle, 120.0)), req.ipv6)
        elif req.mode == "pcap":
            sid = engine.start_pcap(req.file or "", req.speed or "10x", max(2.0, min(req.idle, 120.0)), req.ipv6)
        elif req.mode == "csv":
            sid = engine.start_csv(req.file or "", req.speed or "normal", req.shuffle, max(1, min(req.limit, 100000)))
        elif req.mode == "import":
            sid = engine.start_import(req.file or "", req.speed or "max", max(1, min(req.limit, IMPORT_MAX_FLOWS)),
                                      req.time_unit, req.fill, req.label_col)
        else:
            raise HTTPException(400, "unknown mode")
        return {"session_id": sid}

    @app.post("/api/stop")
    def stop():
        engine.stop()
        return engine.status()

    @app.get("/api/status")
    def status():
        return engine.status()

    @app.get("/api/live")
    def live(since: int = 0, limit: int = 0):
        flows, total = engine.flows_since(since, limit)
        return {"status": engine.status(), "flows": flows, "total": total}

    @app.get("/api/explain")
    def explain(session: str, seq: int):
        return engine.explain(session, seq)

    @app.get("/api/sessions")
    def sessions():
        return engine.list_sessions()

    @app.get("/api/sessions/{sid}/flows")
    def session_flows(sid: str):
        return engine.session_flows(sid)

    @app.get("/api/sessions/{sid}/download")
    def session_download(sid: str):
        if not SAFE_ID.match(sid):
            raise HTTPException(400, "bad session id")
        p = engine.sessions_dir / sid / "flows.csv"
        if not p.is_file():
            raise HTTPException(404, "session not found")
        return FileResponse(p, filename=f"{sid}.csv", media_type="text/csv")

    @app.delete("/api/sessions/{sid}")
    def session_delete(sid: str):
        engine.delete_session(sid)
        return {"deleted": sid}

    app.state.engine = engine
    return app


def main():
    default_port = int(os.environ.get("PORT", 8000))
    default_host = os.environ.get("HOST", "0.0.0.0")
    ap = argparse.ArgumentParser(description="XAI-NIDS web dashboard")
    ap.add_argument("--model-dir", default="outputs", help="folder with xgb_nids.json, label_encoder.pkl, feature_names.pkl")
    ap.add_argument("--data-dir", default=".", help="folder where sessions/, demo/ and pcaps/ are kept")
    ap.add_argument("--host", default=default_host, help="bind host (default: 0.0.0.0 or $HOST)")
    ap.add_argument("--port", type=int, default=default_port, help="bind port (default: $PORT or 8000)")
    args = ap.parse_args()

    import uvicorn
    app = create_app(args.model_dir, args.data_dir)
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    print("\n  XAI-NIDS dashboard:  http://127.0.0.1:%d" % args.port)
    print("  Live capture:        %s" % ("enabled (running as administrator)" if root else
                                        "DISABLED - restart with sudo to capture packets (replay demos still work)"))
    print("  Sessions are saved in: %s\n" % (Path(args.data_dir).resolve() / "sessions"))
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
