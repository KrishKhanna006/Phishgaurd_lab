"""
Exercise and verify all pages and workflows across PhishGuard Lab.
"""

import io
import json
import sys
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from core.preprocessing import parse_email, clean_text
from core.url_extractor import extract_urls, analyze_url
from core.keyword_detector import detect_keywords
from core.sender_analyzer import analyze_sender
from core.risk_engine import analyze_email
from core.explainer import explain
from core.ml_model import load_metrics, predict_proba, top_words, train_models
from core.database import init_db, save_scan, get_history, clear_history, save_campaign, get_campaigns
from core.report import make_pdf_report, make_csv
from simulation.templates import TEMPLATES
from simulation.generator import generate_emails, generate_safe_emails
from simulation.campaign import run_campaign
from simulation.quiz import build_quiz, score_quiz



print("=" * 60)
print("1. VERIFYING SAMPLE EMAILS & SCORE BOUNDS")
print("=" * 60)
sample_dir = PROJECT_ROOT / "sample_emails"

safe_files = sorted(list(sample_dir.glob("safe_*.txt")))
phish_files = sorted(list(sample_dir.glob("phish_*.txt")))

print(f"Testing {len(safe_files)} safe emails (must score <= 30)...")
for f in safe_files:
    raw = f.read_text(encoding="utf-8")
    res = analyze_email(raw)
    score = res["score"]
    verdict = res["verdict"]
    print(f"  [SAFE] {f.name:30} -> Score: {score:2d}/100 | Verdict: {verdict}")
    assert score <= 30, f"FAILED: Safe email {f.name} scored {score} (> 30)"
    assert verdict == "SAFE", f"FAILED: Verdict was {verdict}"
    # Test PDF generation
    pdf = make_pdf_report(res, raw)
    assert pdf.startswith(b"%PDF"), f"PDF generation failed for {f.name}"

print(f"\nTesting {len(phish_files)} phishing emails (must score >= 61)...")
for f in phish_files:
    raw = f.read_text(encoding="utf-8")
    res = analyze_email(raw)
    score = res["score"]
    verdict = res["verdict"]
    print(f"  [PHISH] {f.name:30} -> Score: {score:2d}/100 | Verdict: {verdict}")
    assert score >= 61, f"FAILED: Phishing email {f.name} scored {score} (< 61)"
    assert verdict == "PHISHING", f"FAILED: Verdict was {verdict}"
    # Test PDF generation
    pdf = make_pdf_report(res, raw)
    assert pdf.startswith(b"%PDF"), f"PDF generation failed for {f.name}"

print("\n" + "=" * 60)
print("2. EXERCISING BULK SCANNER WORKFLOW")
print("=" * 60)
bulk_test_data = [
    {"text": safe_files[0].read_text(encoding="utf-8")},
    {"text": phish_files[0].read_text(encoding="utf-8")},
    {"text": safe_files[1].read_text(encoding="utf-8")},
    {"text": phish_files[1].read_text(encoding="utf-8")},
]
df_bulk = pd.DataFrame(bulk_test_data)
results = []
for i, row in df_bulk.iterrows():
    r = analyze_email(str(row["text"]))
    results.append({
        "Index": i + 1,
        "Score": r["score"],
        "Verdict": r["verdict"],
        "ML_Prob": f"{r['ml_probability']:.1%}",
    })
df_bulk_res = pd.DataFrame(results)
csv_bytes = make_csv(df_bulk_res)
assert b"Score,Verdict" in csv_bytes
print(f"Bulk scanner processed {len(results)} rows successfully.")
print(df_bulk_res)

print("\n" + "=" * 60)
print("3. EXERCISING SIMULATION LAB")
print("=" * 60)
for tmpl in TEMPLATES:
    for diff in ["easy", "medium", "hard"]:
        sims = generate_emails(tmpl, diff, n=2)
        assert len(sims) == 2
        for s in sims:
            raw = f"From: {s['sender']}\nSubject: {s['subject']}\n\n{s['body']}"
            r = analyze_email(raw)
            assert r["score"] >= 0
print("Simulation generator verified across all 7 templates and 3 difficulties.")

# Campaign test
camp = run_campaign(n_employees=120, departments=["IT", "HR", "Finance"], difficulty="medium", seed=42)
assert camp["total_employees"] == 120
stats = camp["overall_stats"]
assert stats["clicked"] + stats["reported"] + stats["ignored"] == 120
print(f"Campaign run successful: Clicked={stats['clicked']}, Reported={stats['reported']}, Ignored={stats['ignored']}")

print("\n" + "=" * 60)
print("4. EXERCISING AWARENESS QUIZ")
print("=" * 60)
quiz = build_quiz(10)
assert len(quiz) == 10
# Score perfect
answers_perfect = [{"user_choice": q["label"], "expected": q["label"]} for q in quiz]
summary_perf = score_quiz(answers_perfect)
assert summary_perf["score"] == 10
assert summary_perf["percentage"] == 100.0
# Score mixed
answers_mixed = [{"user_choice": "Safe", "expected": q["label"]} for q in quiz]
summary_mixed = score_quiz(answers_mixed)
assert 0 <= summary_mixed["score"] <= 10
print(f"Quiz verified: Perfect score={summary_perf['percentage']}%, Mixed score={summary_mixed['percentage']}%")

print("\n" + "=" * 60)
print("5. EXERCISING DATABASE & SCAN HISTORY")
print("=" * 60)
init_db()
df_hist = get_history(10)
assert isinstance(df_hist, pd.DataFrame)
df_camps = get_campaigns(10)
assert isinstance(df_camps, pd.DataFrame)
print(f"History retrieved {len(df_hist)} scans, {len(df_camps)} campaigns.")

print("\n" + "=" * 60)
print("6. EXERCISING MODEL PERFORMANCE & METRICS")
print("=" * 60)
metrics = load_metrics()
assert "best_model" in metrics
assert "logistic_regression" in metrics
assert "random_forest" in metrics
print(f"Best model: {metrics['best_model']}")
print(f"Logistic Regression Accuracy: {metrics['logistic_regression']['accuracy']:.1%}")
print(f"Random Forest Accuracy:       {metrics['random_forest']['accuracy']:.1%}")
print(f"Top 5 Phishing Words:         {top_words('Account suspended verify now')}")

print("\n" + "=" * 60)
print("ALL WORKFLOWS AND SCORE BOUNDS VERIFIED 100% OPERATIONAL!")
print("=" * 60)
