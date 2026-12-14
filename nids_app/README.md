# XAI-NIDS - Explainable Network Intrusion Detection

## Web dashboard (main app)
    pip install -r nids_app/requirements.txt
    sudo .venv/bin/python3 nids_app/server.py        # sudo = live capture enabled
    .venv/bin/python3 nids_app/server.py             # no sudo = replay demos only
Open http://127.0.0.1:8000

Run from the project folder (the one containing `outputs/` with xgb_nids.json, label_encoder.pkl, feature_names.pkl).
Each "Start" creates `sessions/<date>_<time>_<mode>/` with flows.csv and session.json.

Folders created next to `outputs/`:
- sessions/  saved capture sessions
- demo/      CSV files of flows to replay (put demo_flows.csv here, or use the Upload button)
- pcaps/     packet recordings to replay (.pcap / .pcapng)

Modes
- Live capture: choose an interface (Wi-Fi = en0; VMware networks = vmnet1 / vmnet8).
- Replay demo: stream a flow CSV or a pcap as if it were live (no sudo needed).

Alert logic: Benign = Normal. Attack with confidence >= threshold = ALERT. Attack below threshold = Uncertain.
The threshold (default 80%) is in Settings. Click any flow for its SHAP explanation.

## Other tools
- streamlit run nids_app/app.py      earlier Streamlit version
- python nids_app/capture_cli.py     capture / pcap -> flow CSV from the terminal

Files: server.py (backend), static/ (page), nids_core.py (model + SHAP), flow_builder.py (packets -> 47 features),
feature_ranges.json, sample_flows.csv, sample_capture.pcap (synthetic, pipeline test only).

Only monitor networks you own or are authorised to monitor.
