#!/usr/bin/env bash
# PhishGuard Lab: AI-Powered Phishing Simulation and Detection Lab
# Author: Krish Khanna, B.Tech.

set -e

echo "====================================================================="
echo " PhishGuard Lab: AI-Powered Phishing Simulation and Detection Suite"
echo " Author: Krish Khanna, B.Tech."
echo "====================================================================="
echo ""

# 1. Create venv if missing
if [ ! -d ".venv" ]; then
    echo "[*] Creating virtual environment (.venv)..."
    python3 -m venv .venv
fi

# 2. Activate venv
echo "[*] Activating virtual environment..."
source .venv/bin/activate

# 3. Install dependencies
echo "[*] Verifying and installing requirements..."
pip install -r requirements.txt --quiet

# 4. Generate dataset if missing
if [ ! -f "data/dataset.csv" ]; then
    echo "[*] Dataset missing. Generating 2,600 balanced Indian threat samples..."
    python3 data/generate_dataset.py
fi

# 5. Train model if missing
if [ ! -f "models/best_model.joblib" ]; then
    echo "[*] ML model missing. Training TF-IDF and Classifiers..."
    python3 -c "from core.ml_model import train_models; train_models()"
fi

# 6. Launch Streamlit
echo ""
echo "====================================================================="
echo " Launching PhishGuard Lab on local browser..."
echo " Press Ctrl+C in this terminal to stop the server."
echo "====================================================================="
echo ""

streamlit run app.py
