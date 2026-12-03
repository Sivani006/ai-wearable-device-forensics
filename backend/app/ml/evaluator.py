"""Model evaluation metrics: Precision, Recall, F1, Accuracy, FPR, ROC-AUC."""

from typing import Dict, List
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_predictions(
    y_true: List[int],
    y_pred: List[int],
    y_scores: List[float] | None = None,
) -> Dict[str, float | int]:
    """Compute forensic anomaly classification metrics against ground truth."""
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)

    tn, fp, fn, tp = confusion_matrix(yt, yp, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    roc_auc = None
    if y_scores is not None and len(set(yt.tolist())) > 1:
        try:
            roc_auc = round(float(roc_auc_score(yt, y_scores)), 4)
        except Exception:
            roc_auc = None

    return {
        "samples": int(len(yt)),
        "accuracy": round(float(accuracy_score(yt, yp)), 4),
        "precision": round(float(precision_score(yt, yp, zero_division=0)), 4),
        "recall": round(float(recall_score(yt, yp, zero_division=0)), 4),
        "f1_score": round(float(f1_score(yt, yp, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "roc_auc": roc_auc if roc_auc is not None else 0.0,
        "true_positives": int(tp),
        "false_positives": int(fp),
        "true_negatives": int(tn),
        "false_negatives": int(fn),
    }
