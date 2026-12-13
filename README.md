# XAI-NIDS-EXPLAINABLE-ARTIFICIAL-INTELLIGENCE-BASED-NETWORK-INTRUSION-DETECTION-SYSTEM



# Explainable AI-Based Network Intrusion Detection System (XAI-NIDS)

An interactive Network Intrusion Detection System powered by **XGBoost** and **SHAP** (SHapley Additive exPlanations), built with **Streamlit** to classify network traffic flows trained on the **CSE-CIC-IDS2018** dataset and explain every prediction in real time.

---

## Features

- **Multi-Mode Flow Analysis:**
  - **Upload / Paste Flows:** Batch-classify network traffic records from CSV files or pasted flow data.
  - **Edit One Flow:** Start from a known or training-average flow, tweak individual network features (e.g., packet counts, flag counts, segment sizes, destination ports), and observe how the model's prediction and SHAP explanation respond immediately.
  - **Live Capture:** Monitor and evaluate network traffic flows in real time when running locally.
- **Explainable AI (XAI):** Uses SHAP values to show which features pushed a flow toward benign traffic or a specific intrusion class.
- **Model Training & Evaluation Notebook:** Includes the end-to-end machine learning workflow comparing Decision Tree, Random Forest, and XGBoost classifiers alongside SHAP and LIME interpretability analyses.

---

## Project Structure

```text
XAI-NIDS/
├── nids_app/
│   ├── app.py                 # Main Streamlit application
│   └── requirements.txt       # App dependencies
├── xgb_nids.json              # Trained XGBoost model
├── label_encoder.pkl          # Saved target label encoder
├── feature_names.pkl          # Ordered feature list used during training
├── *.ipynb                    # Model training, evaluation & XAI notebook
└── README.md
