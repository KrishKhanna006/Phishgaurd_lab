"""
core/ml_model.py
Machine learning model for phishing email classification.
Author: Krish Khanna
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score, roc_curve,
)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.pipeline import Pipeline

# Project paths
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DATA_PATH = _PROJECT_ROOT / "data" / "dataset.csv"
_MODEL_PATH = _PROJECT_ROOT / "models" / "best_model.joblib"
_METRICS_PATH = _PROJECT_ROOT / "models" / "metrics.json"

_pipeline_cache: Optional[Pipeline] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_lr_pipeline() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=20_000,
            sublinear_tf=True,
            strip_accents="unicode",
            analyzer="word",
            min_df=2,
        )),
        ("clf", LogisticRegression(
            max_iter=500,
            class_weight="balanced",
            solver="lbfgs",
            C=1.0,
        )),
    ])


def _build_rf_pipeline() -> Pipeline:
    return Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=10_000,
            sublinear_tf=True,
            strip_accents="unicode",
            analyzer="word",
            min_df=2,
        )),
        ("clf", RandomForestClassifier(
            n_estimators=200,
            class_weight="balanced",
            max_depth=20,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
        )),
    ])


def _load_data() -> pd.DataFrame:
    """Load the dataset CSV, auto-generating it if missing."""
    if not _DATA_PATH.exists():
        # Try to generate it
        gen_path = _PROJECT_ROOT / "data" / "generate_dataset.py"
        if gen_path.exists():
            import importlib.util
            spec = importlib.util.spec_from_file_location("generate_dataset", gen_path)
            module = importlib.util.module_from_spec(spec)  # type: ignore
            spec.loader.exec_module(module)  # type: ignore
        else:
            raise FileNotFoundError(f"Dataset not found at {_DATA_PATH}")
    return pd.read_csv(_DATA_PATH)


def _eval_pipeline(pipe: Pipeline, X_test, y_test) -> Dict:
    """Evaluate a fitted pipeline and return metrics dict."""
    y_pred = pipe.predict(X_test)
    y_prob = pipe.predict_proba(X_test)[:, 1]

    fpr, tpr, _ = roc_curve(y_test, y_prob)
    cm = confusion_matrix(y_test, y_pred).tolist()

    return {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1": float(f1_score(y_test, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, y_prob)),
        "confusion_matrix": cm,
        "roc_curve": {"fpr": fpr.tolist(), "tpr": tpr.tolist()},
    }


def _get_top_phishing_words(pipe: Pipeline, n: int = 20) -> List[str]:
    """Extract top phishing-predictive words from a LogisticRegression pipeline."""
    try:
        vectorizer: TfidfVectorizer = pipe.named_steps["tfidf"]
        clf = pipe.named_steps["clf"]
        feature_names = np.array(vectorizer.get_feature_names_out())

        if hasattr(clf, "coef_"):
            # LR: coef_ shape (1, n_features) or (n_classes, n_features)
            coef = clf.coef_
            if coef.ndim == 2:
                coef = coef[0]
            top_idx = np.argsort(coef)[::-1][:n]
            return feature_names[top_idx].tolist()
        elif hasattr(clf, "feature_importances_"):
            # RF
            importances = clf.feature_importances_
            top_idx = np.argsort(importances)[::-1][:n]
            return feature_names[top_idx].tolist()
    except Exception:
        pass
    return []


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def train_models() -> dict:
    """Train LR and RF models, save the best to disk.

    Returns
    -------
    dict
        Combined metrics for both models plus comparison.
    """
    global _pipeline_cache

    df = _load_data()
    df = df.dropna(subset=["text", "label"])
    df["label"] = df["label"].astype(int)

    X = df["text"].astype(str).values
    y = df["label"].values

    # Stratified 80/20 split
    sss = StratifiedShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(sss.split(X, y))
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    # --- Logistic Regression ---
    lr_pipe = _build_lr_pipeline()
    lr_pipe.fit(X_train, y_train)
    lr_metrics = _eval_pipeline(lr_pipe, X_test, y_test)
    lr_metrics["top_phishing_words"] = _get_top_phishing_words(lr_pipe)

    # --- Random Forest ---
    rf_pipe = _build_rf_pipeline()
    rf_pipe.fit(X_train, y_train)
    rf_metrics = _eval_pipeline(rf_pipe, X_test, y_test)
    rf_metrics["top_phishing_words"] = _get_top_phishing_words(rf_pipe)

    # Choose best model by ROC-AUC
    if lr_metrics["roc_auc"] >= rf_metrics["roc_auc"]:
        best_pipe = lr_pipe
        best_name = "LogisticRegression"
    else:
        best_pipe = rf_pipe
        best_name = "RandomForest"

    # Save model
    _MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_pipe, _MODEL_PATH)
    _pipeline_cache = best_pipe

    # Compile metrics
    all_metrics = {
        "best_model": best_name,
        "logistic_regression": lr_metrics,
        "random_forest": rf_metrics,
        "comparison": {
            "lr_roc_auc": lr_metrics["roc_auc"],
            "rf_roc_auc": rf_metrics["roc_auc"],
            "lr_f1": lr_metrics["f1"],
            "rf_f1": rf_metrics["f1"],
        },
        "top_phishing_words": lr_metrics["top_phishing_words"],  # from LR
        "train_size": int(len(train_idx)),
        "test_size": int(len(test_idx)),
    }

    with open(_METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(all_metrics, f, indent=2)

    return all_metrics


def _load_pipeline() -> Pipeline:
    """Load the saved model, training if necessary."""
    global _pipeline_cache
    if _pipeline_cache is not None:
        return _pipeline_cache
    if _MODEL_PATH.exists():
        _pipeline_cache = joblib.load(_MODEL_PATH)
        return _pipeline_cache
    # Auto-train
    train_models()
    return _pipeline_cache  # type: ignore


def predict_proba(text: str) -> float:
    """Predict the probability that text is phishing.

    Parameters
    ----------
    text : str
        Email body / full email text.

    Returns
    -------
    float
        Probability in [0.0, 1.0]; higher = more likely phishing.
    """
    pipe = _load_pipeline()
    prob = pipe.predict_proba([text])[0][1]
    return float(prob)


def top_words(text: str, n: int = 5) -> List[str]:
    """Return the top-n phishing-predictive words found in the given text.

    Parameters
    ----------
    text : str
        Input text.
    n : int
        Number of top words to return.

    Returns
    -------
    list[str]
        Top phishing words present in the text.
    """
    pipe = _load_pipeline()
    try:
        vectorizer: TfidfVectorizer = pipe.named_steps["tfidf"]
        clf = pipe.named_steps["clf"]
        feature_names = np.array(vectorizer.get_feature_names_out())

        if hasattr(clf, "coef_"):
            coef = clf.coef_[0] if clf.coef_.ndim == 2 else clf.coef_
        elif hasattr(clf, "feature_importances_"):
            coef = clf.feature_importances_
        else:
            return []

        # Transform the text
        tfidf_matrix = vectorizer.transform([text])
        word_scores = tfidf_matrix.multiply(coef).toarray()[0]
        top_idx = np.argsort(word_scores)[::-1][:n]
        return [feature_names[i] for i in top_idx if word_scores[i] > 0]
    except Exception:
        return []


def load_metrics() -> dict:
    """Load the saved training metrics from disk.

    Returns
    -------
    dict
        Metrics dict, or empty dict if not found.
    """
    if _METRICS_PATH.exists():
        with open(_METRICS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}
