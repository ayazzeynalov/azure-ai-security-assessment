"""ML prioritizer for the scan.xlsx produced by the Azure Security Assessment Tool.

Usage:
    python ml/prioritizer.py scan.xlsx            -> prints the ranked list, writes scan_prioritized.csv

The original tool writes one sheet per service with the columns
    (Part) | IDs | Rules | Descriptions | Status | Comments | Risk Level | References
Status "No" means the check failed; Comments lists the failing resources (one per line).
Every failing check is turned into a feature vector and scored by the model trained with
ml/train.py, which predicts a remediation priority: P1 (fix now) / P2 (soon) / P3 (later).
"""
import os
import sys

import joblib
import numpy as np
import pandas as pd
from openpyxl import load_workbook

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(HERE, "model.joblib")

SERVICES = ["Compute", "Databases", "Storage", "Logging", "Security", "Network", "Management"]
RISK_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
PRIORITIES = ["P3 - later", "P2 - soon", "P1 - fix now"]

# keyword groups searched in the rule title + description
KEYWORDS = {
    "kw_exposure": ["public", "internet", "unrestricted", "anonymous", "inbound", "0.0.0.0", "open"],
    "kw_auth": ["password", "authentication", "credential", "mfa", "ssh", "rdp", "admin"],
    "kw_encryption": ["encrypt", "tls", "https", "ssl", "byok", "customer managed key"],
    "kw_logging": ["log", "alert", "monitor", "diagnostic", "audit"],
    "kw_availability": ["backup", "failover", "redundan", "zone", "scale", "repair"],
}
PROD_HINTS = ("prod", "prd", "live")
DEV_HINTS = ("dev", "test", "tst", "qa", "sandbox")

FEATURES = (["risk_rank", "n_affected", "log_affected", "frac_prod", "frac_dev"]
            + list(KEYWORDS) + [f"svc_{s}" for s in SERVICES])


def read_scan(path):
    """Read the original tool's workbook -> DataFrame with one row per check."""
    wb = load_workbook(path, read_only=True)
    rows = []
    for ws in wb.worksheets:
        service = ws.title
        part = None
        for r in ws.iter_rows(min_row=2, values_only=True):
            if r is None or len(r) < 7 or r[2] is None:
                continue
            part = r[0] or part          # column A is a merged cell in the original report
            rows.append({"service": service, "part": part, "id": r[1], "title": str(r[2]).strip(),
                         "description": str(r[3] or "").strip(), "status": r[4], "comments": str(r[5] or ""),
                         "risk_level": str(r[6] or "Medium").strip(), "reference": r[7] if len(r) > 7 else ""})
    return pd.DataFrame(rows)


def features(df):
    """Feature vector for every check (works for passing and failing checks)."""
    out = pd.DataFrame(index=df.index)
    out["risk_rank"] = df["risk_level"].map(RISK_RANK).fillna(1)
    resources = df["comments"].fillna("").map(lambda c: [x for x in c.splitlines() if x.strip()])
    out["n_affected"] = resources.map(len)
    out["log_affected"] = np.log1p(out["n_affected"])
    lower = resources.map(lambda rs: [x.lower() for x in rs])
    out["frac_prod"] = lower.map(lambda rs: np.mean([any(h in x for h in PROD_HINTS) for x in rs]) if rs else 0.0)
    out["frac_dev"] = lower.map(lambda rs: np.mean([any(h in x for h in DEV_HINTS) for x in rs]) if rs else 0.0)
    text = (df["title"].fillna("") + " " + df["description"].fillna("")).str.lower()
    for name, words in KEYWORDS.items():
        out[name] = text.map(lambda t: int(any(w in t for w in words)))
    for s in SERVICES:
        out[f"svc_{s}"] = (df["service"] == s).astype(int)
    return out[FEATURES].astype(float)


def prioritize(df, model):
    failing = df[df["status"] == "No"].copy()
    if failing.empty:
        return failing
    X = features(failing)
    proba = model.predict_proba(X)
    failing["ml_priority"] = [PRIORITIES[i] for i in model.predict(X)]
    failing["ml_score"] = proba @ np.arange(proba.shape[1])      # expected priority, used for ranking
    failing["n_affected"] = X["n_affected"].astype(int)
    return failing.sort_values(["ml_score", "n_affected"], ascending=False)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 1
    model = joblib.load(MODEL_PATH)   # trained locally by ml/train.py (only load model files you created)
    ranked = prioritize(read_scan(sys.argv[1]), model)
    if ranked.empty:
        print("No failing checks in this scan.")
        return 0
    pd.set_option("display.width", 160)
    print(ranked[["ml_priority", "risk_level", "service", "title", "n_affected"]].to_string(index=False))
    out = os.path.splitext(sys.argv[1])[0] + "_prioritized.csv"
    ranked.drop(columns=["description"]).to_csv(out, index=False)
    print(f"\n{len(ranked)} failing checks ranked -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
