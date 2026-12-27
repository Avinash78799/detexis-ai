"""Optional model loading; any failure leaves rule detection available."""
import json
import hashlib
from io import BytesIO
import logging
import os
import math
from functools import lru_cache
from pathlib import Path

from detexis_shield.features import FEATURE_SCHEMA_VERSION

from . import advisory
from .ml_features import BASE as FEATURE_NAMES, URL, URL_V1, upper_fpr, vector

log = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def load_model(path):
    root = Path(path)
    metadata = json.loads((root / "metadata.json").read_text())
    if metadata["schema_version"] != FEATURE_SCHEMA_VERSION or metadata["feature_names"] not in (FEATURE_NAMES, URL, URL_V1):
        raise ValueError("model schema mismatch")
    if not 0 <= metadata["threshold"] <= 1 or metadata.get("evaluation_status") != "validated":
        raise ValueError("model has no validated operating threshold")
    if metadata.get("model_kind") not in ("logistic", "xgboost", "paired", "frozen_url"):
        raise ValueError("Unsupported model kind")
    if metadata["model_kind"] == "logistic" and metadata.get("evaluation_mode") != "single_request":
        raise ValueError("Reevaluate logistic model with single-request scoring")
    if metadata.get("model_kind") == "paired" and (
            metadata["feature_names"] != URL or metadata["threshold"] < .5):
        raise ValueError("Invalid paired model settings")
    target = metadata["target_fpr"]
    splits = ("calibration", "temporal_test", "cross_dataset")
    bounds = ("fpr_upper_95", "session_fpr_upper_95")
    if not 0 < target < 1 or any(not 0 <= metadata["metrics"][split][bound] <= target
                                 for split in splits for bound in bounds):
        raise ValueError("model lacks validated request and session false-positive bounds")
    min_recall = metadata["min_recall"]
    if not 0 <= min_recall <= 1 or any(not min_recall <= metadata["metrics"][split]["recall"] <= 1
                                        for split in splits):
        raise ValueError("model lacks validated recall")
    if target > .01 or min_recall < .10:
        raise ValueError("Model release criteria cannot be relaxed")
    for split in splits:
        result = metadata["metrics"][split]
        tp, fn, fp, tn, bad, total = (result[k] for k in (
            "tp", "fn", "fp", "tn", "false_positive_sessions", "benign_sessions"))
        if (any(type(x) is not int or x < 0 for x in (tp, fn, fp, tn, bad, total))
                or not bad <= total <= fp + tn or bad > fp or tp + fn == 0
                or (bad == 0) != (fp == 0) or total - bad > tn):
            raise ValueError("Inconsistent request and session counts")
        observed = (upper_fpr(fp, fp + tn), upper_fpr(bad, total), tp / (tp + fn))
        if (max(observed[:2]) > target or observed[2] < min_recall or
                any(not math.isclose(result[key], value)
                    for key, value in zip((*bounds, "recall"), observed))):
            raise ValueError("Evaluation counts fail release criteria")
    expected_digest = metadata["model_sha256"]
    if metadata["model_kind"] == "frozen_url":
        # No deserialization or adjustable threshold for the embedded JSON model.
        model = advisory.load()
        audit = metadata["audit"]
        if (expected_digest != advisory.DIGEST or metadata["model_version"] != model["version"]
                or metadata["threshold"] != model["threshold"] or metadata["feature_names"] != URL_V1
                or metadata.get("evaluation_mode") != "reviewed_application_sessions"
                or audit["reviewed_sites"] < 2 or audit["reviewed_events"] !=
                sum(sum(metadata["metrics"][s][k] for k in ("tp", "tn", "fp", "fn"))
                    for s in splits) + audit["purged_session_rows"] + metadata["reserved_rows"]):
            raise ValueError("Incompatible frozen URL evaluation")
        return model, metadata
    model_bytes = (root / "model.joblib").read_bytes()
    if hashlib.sha256(model_bytes).hexdigest() != expected_digest:
        raise ValueError("model file differs from evaluated artifact")
    import joblib  # Only deserialize trusted, locally trained artifacts.
    return joblib.load(BytesIO(model_bytes)), metadata


@lru_cache(maxsize=1)
def warn_unavailable(path):
    log.warning("ML unavailable; using rules", exc_info=False)


def classify(features, *, path_value=None, query=None):
    path = os.getenv("SHIELD_MODEL_DIR")
    if not path:
        return None
    try:
        model, metadata = load_model(path)
        names = metadata["feature_names"]
        values_in = vector(features, names, path_value, query)
        if metadata.get("model_kind") == "frozen_url":
            value = advisory.score(model, values_in[len(FEATURE_NAMES):])
            result = {"decision_index": value}
        elif metadata.get("model_kind") == "paired":
            value, component = model.decision(values_in)
            model = model.models[component]
            result = {"decision_index": value, "component": component}
        else:
            value = float(model.predict_proba([values_in])[0][1])
            result = {"probability": value}
        if not math.isfinite(value) or not 0 <= value <= 1:
            raise ValueError("invalid model score")
        result.update(alert=value > metadata["threshold"], model_version=metadata["model_version"], reasons=[])
        if result["alert"] and metadata.get("model_kind") in ("xgboost", "paired"):
            try:
                import shap
                import numpy as np
                values = shap.TreeExplainer(model).shap_values(np.asarray([values_in]))[0]
                result["reasons"] = [{"feature": names[i], "contribution": float(values[i])}
                                     for i in sorted(range(len(values)), key=lambda i: abs(values[i]), reverse=True)[:3]]
            except Exception:
                result["explanation_status"] = "unavailable"
        return result
    except Exception:
        warn_unavailable(path)
        return None
