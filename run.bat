@echo off
setlocal enabledelayedexpansion

echo =====================================================================
echo  PhishGuard Lab: AI-Powered Phishing Simulation and Detection Suite
echo  Author: Krish Khanna, B.Tech.
echo =====================================================================
echo.

:: 1. Check or create virtual environment
if not exist ".venv" (
    echo [*] Creating virtual environment (.venv)...
    python -m venv .venv
    if errorlevel 1 (
        echo [!] Error creating virtual environment. Ensure Python 3.10+ is installed.
        pause
        exit /b 1
    )
)

:: 2. Activate virtual environment
echo [*] Activating virtual environment...
call .venv\Scripts\activate.bat

:: 3. Install dependencies
echo [*] Verifying and installing requirements...
pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo [!] Error installing dependencies.
    pause
    exit /b 1
)

:: 4. Check if dataset exists; generate if missing
if not exist "data\dataset.csv" (
    echo [*] Dataset missing. Generating 2,600 balanced Indian threat samples...
    python data\generate_dataset.py
)

:: 5. Check if model exists; train if missing
if not exist "models\best_model.joblib" (
    echo [*] Trained ML models missing. Training TF-IDF and Classifiers...
    python -c "from core.ml_model import train_models; train_models()"
)

:: 6. Launch Streamlit Application
echo.
echo =====================================================================
echo  Launching PhishGuard Lab on local browser...
echo  Press Ctrl+C in this terminal window to stop the server.
echo =====================================================================
echo.

streamlit run app.py
