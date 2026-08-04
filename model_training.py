"""
model_training.py
Trains a Random Forest classifier on APK feature vectors.
Generates a synthetic training dataset (representative feature distributions
based on published Android malware research) when no real dataset is available.
"""

import os
import json
import pickle
import numpy as np
import pandas as pd
from typing import Tuple, Dict, Any

# ── Feature column list (must match apk_analyzer.py _extract_ml_features) ─────
FEATURE_COLUMNS = [
    "num_permissions",
    "num_dangerous_permissions",
    "num_high_permissions",
    "num_medium_permissions",
    "num_suspicious_apis",
    "num_high_apis",
    "has_internet",
    "has_sms_read",
    "has_sms_send",
    "has_sms_receive",
    "has_camera",
    "has_record_audio",
    "has_location_fine",
    "has_read_contacts",
    "has_read_phone_state",
    "has_call_phone",
    "has_boot_completed",
    "has_install_packages",
    "has_device_admin",
    "has_accessibility",
    "has_read_logs",
    "has_write_settings",
    "has_system_alert_window",
    "has_disable_keyguard",
]

MODEL_PATH   = os.path.join(os.path.dirname(__file__), "dataset", "rf_model.pkl")
METRICS_PATH = os.path.join(os.path.dirname(__file__), "dataset", "model_metrics.json")
DATASET_PATH = os.path.join(os.path.dirname(__file__), "dataset", "apk_dataset.csv")

os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
def _generate_synthetic_dataset(n_benign: int = 600, n_malware: int = 600) -> pd.DataFrame:
    """
    Generate a synthetic dataset with feature distributions informed by
    published Android malware research (Drebin, MaMaDroid, Andro-AutoPsy).
    This is intentionally representative — for production use, replace with
    a real labelled dataset such as Drebin or AndroZoo.
    """
    rng = np.random.default_rng(42)

    def rand_bool(p: float, n: int) -> np.ndarray:
        return rng.binomial(1, p, n).astype(int)

    # ── Benign samples ──────────────────────────────────────────────────────
    b = {}
    b["num_permissions"]           = rng.integers(3, 15,  n_benign)
    b["num_dangerous_permissions"] = rng.integers(0, 6,   n_benign)
    b["num_high_permissions"]      = rng.integers(0, 3,   n_benign)
    b["num_medium_permissions"]    = rng.integers(0, 4,   n_benign)
    b["num_suspicious_apis"]       = rng.integers(0, 5,   n_benign)
    b["num_high_apis"]             = rng.integers(0, 2,   n_benign)
    b["has_internet"]              = rand_bool(0.85, n_benign)
    b["has_sms_read"]              = rand_bool(0.05, n_benign)
    b["has_sms_send"]              = rand_bool(0.08, n_benign)
    b["has_sms_receive"]           = rand_bool(0.06, n_benign)
    b["has_camera"]                = rand_bool(0.30, n_benign)
    b["has_record_audio"]          = rand_bool(0.20, n_benign)
    b["has_location_fine"]         = rand_bool(0.35, n_benign)
    b["has_read_contacts"]         = rand_bool(0.25, n_benign)
    b["has_read_phone_state"]      = rand_bool(0.40, n_benign)
    b["has_call_phone"]            = rand_bool(0.10, n_benign)
    b["has_boot_completed"]        = rand_bool(0.15, n_benign)
    b["has_install_packages"]      = rand_bool(0.05, n_benign)
    b["has_device_admin"]          = rand_bool(0.02, n_benign)
    b["has_accessibility"]         = rand_bool(0.03, n_benign)
    b["has_read_logs"]             = rand_bool(0.02, n_benign)
    b["has_write_settings"]        = rand_bool(0.10, n_benign)
    b["has_system_alert_window"]   = rand_bool(0.08, n_benign)
    b["has_disable_keyguard"]      = rand_bool(0.02, n_benign)
    b["label"] = np.zeros(n_benign, dtype=int)

    # ── Malware samples ─────────────────────────────────────────────────────
    m = {}
    m["num_permissions"]           = rng.integers(8, 28,  n_malware)
    m["num_dangerous_permissions"] = rng.integers(4, 20,  n_malware)
    m["num_high_permissions"]      = rng.integers(3, 12,  n_malware)
    m["num_medium_permissions"]    = rng.integers(2, 10,  n_malware)
    m["num_suspicious_apis"]       = rng.integers(3, 15,  n_malware)
    m["num_high_apis"]             = rng.integers(2, 10,  n_malware)
    m["has_internet"]              = rand_bool(0.95, n_malware)
    m["has_sms_read"]              = rand_bool(0.55, n_malware)
    m["has_sms_send"]              = rand_bool(0.60, n_malware)
    m["has_sms_receive"]           = rand_bool(0.65, n_malware)
    m["has_camera"]                = rand_bool(0.45, n_malware)
    m["has_record_audio"]          = rand_bool(0.50, n_malware)
    m["has_location_fine"]         = rand_bool(0.55, n_malware)
    m["has_read_contacts"]         = rand_bool(0.60, n_malware)
    m["has_read_phone_state"]      = rand_bool(0.80, n_malware)
    m["has_call_phone"]            = rand_bool(0.50, n_malware)
    m["has_boot_completed"]        = rand_bool(0.75, n_malware)
    m["has_install_packages"]      = rand_bool(0.55, n_malware)
    m["has_device_admin"]          = rand_bool(0.40, n_malware)
    m["has_accessibility"]         = rand_bool(0.45, n_malware)
    m["has_read_logs"]             = rand_bool(0.35, n_malware)
    m["has_write_settings"]        = rand_bool(0.50, n_malware)
    m["has_system_alert_window"]   = rand_bool(0.45, n_malware)
    m["has_disable_keyguard"]      = rand_bool(0.30, n_malware)
    m["label"] = np.ones(n_malware, dtype=int)

    df_b = pd.DataFrame(b)
    df_m = pd.DataFrame(m)
    df   = pd.concat([df_b, df_m], ignore_index=True)
    df   = df.sample(frac=1, random_state=42).reset_index(drop=True)
    return df


def load_or_generate_dataset() -> pd.DataFrame:
    if os.path.exists(DATASET_PATH):
        try:
            df = pd.read_csv(DATASET_PATH)
            # Validate required columns exist
            required = set(FEATURE_COLUMNS) | {"label"}
            if required.issubset(set(df.columns)):
                return df
        except Exception:
            pass
    df = _generate_synthetic_dataset()
    df.to_csv(DATASET_PATH, index=False)
    return df


# ─────────────────────────────────────────────────────────────────────────────
def train_model(force_retrain: bool = False) -> Tuple[Any, Dict]:
    """
    Train (or load) the Random Forest classifier.
    Returns (model, metrics_dict).
    """
    if not force_retrain and os.path.exists(MODEL_PATH) and os.path.exists(METRICS_PATH):
        try:
            with open(MODEL_PATH, "rb") as f:
                model = pickle.load(f)
            with open(METRICS_PATH, "r") as f:
                metrics = json.load(f)
            return model, metrics
        except Exception:
            pass

    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split, cross_val_score
    from sklearn.metrics import (
        accuracy_score, precision_score, recall_score,
        f1_score, confusion_matrix, roc_auc_score
    )

    df = load_or_generate_dataset()

    X = df[FEATURE_COLUMNS].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    y_pred      = model.predict(X_test)
    y_prob      = model.predict_proba(X_test)[:, 1]
    cv_scores   = cross_val_score(model, X, y, cv=5, scoring="f1")

    fi = dict(zip(FEATURE_COLUMNS, model.feature_importances_.tolist()))
    top_features = sorted(fi.items(), key=lambda x: x[1], reverse=True)[:10]

    cm = confusion_matrix(y_test, y_pred).tolist()

    metrics = {
        "accuracy":          round(accuracy_score(y_test, y_pred),  4),
        "precision":         round(precision_score(y_test, y_pred), 4),
        "recall":            round(recall_score(y_test, y_pred),    4),
        "f1_score":          round(f1_score(y_test, y_pred),        4),
        "roc_auc":           round(roc_auc_score(y_test, y_prob),   4),
        "cv_f1_mean":        round(cv_scores.mean(), 4),
        "cv_f1_std":         round(cv_scores.std(),  4),
        "confusion_matrix":  cm,
        "top_features":      top_features,
        "train_samples":     int(len(X_train)),
        "test_samples":      int(len(X_test)),
    }

    # Persist
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    return model, metrics


def predict(model, features: Dict[str, int]) -> Tuple[str, float, float]:
    """
    Predict benign / malware for a single APK feature dict.
    Returns (label, malware_probability, benign_probability).
    """
    row = np.array([[features.get(col, 0) for col in FEATURE_COLUMNS]])
    proba    = model.predict_proba(row)[0]
    pred_idx = int(np.argmax(proba))
    label    = "Malware" if pred_idx == 1 else "Benign"
    return label, float(proba[1]), float(proba[0])
