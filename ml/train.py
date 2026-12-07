"""Train the scan-result prioritizer (run from the repository root: python ml/train.py).

There are no labelled real scans, so training data is simulated from the REAL rule catalogue
(files/*.json): each synthetic scan lets random rules fail on random resources whose names
carry (or not) an environment hint, exactly in the format of the tool's Comments column.
The label is the priority an analyst would give, from a fixed scoring rubric (see
`analyst_priority`) plus noise. Models only see the features from prioritizer.py.

Outputs (in ml/): model.joblib, results.txt, figures/*.png, demo_scan.xlsx
"""
import json
import os
import random

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from openpyxl import Workbook  # noqa: E402
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.inspection import permutation_importance  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import ConfusionMatrixDisplay, accuracy_score, classification_report, f1_score  # noqa: E402
from sklearn.model_selection import GroupKFold, GroupShuffleSplit, cross_val_score  # noqa: E402
from sklearn.naive_bayes import GaussianNB  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402

from prioritizer import FEATURES, HERE, MODEL_PATH, PRIORITIES, RISK_RANK, SERVICES, features

SEED = 42
ROOT = os.path.dirname(HERE)
FIG = os.path.join(HERE, "figures")
os.makedirs(FIG, exist_ok=True)
log_lines = []


def log(s=""):
    print(s)
    log_lines.append(str(s))


def load_rules():
    rules = []
    for s in SERVICES:
        with open(os.path.join(ROOT, "files", f"{s}.json")) as f:
            for r in json.load(f).values():
                rules.append({"service": s, "part": r["Part"], "title": r["Title"].strip(),
                              "description": r["Descrip"].strip(), "risk_level": r["Risk_Level"],
                              "reference": r.get("Reference", "")})
    return rules


def resource_name(rng, env_prod_ratio, part, i):
    r = rng.random()
    if r < 0.35:
        env = "prod" if rng.random() < env_prod_ratio else rng.choice(["dev", "test"])
    elif r < 0.6:
        env = rng.choice(["prd", "dev", "qa"]) if rng.random() > env_prod_ratio else "prd"
    else:
        env = rng.choice(["app", "core", "svc"])        # no environment hint
    kind = part.lower().replace(" ", "")[:8]
    name = f"{env}-{kind}-{i:02d}"
    return f"Name:{name} / Resource Group:rg-{env}" if rng.random() < 0.5 else f"/subscriptions/x/resourceGroups/rg-{env}/{name}"


def simulate_scans(rules, n_scans=400, seed=SEED):
    rng = random.Random(seed)
    rows = []
    for scan in range(n_scans):
        prod_ratio = rng.random()
        fail_p = rng.uniform(0.05, 0.3)
        for r in rules:
            failed = rng.random() < fail_p
            comments = ""
            if failed:
                n = 1 + int(np.random.default_rng(rng.randrange(1 << 30)).poisson(1.5))
                comments = "\n".join(resource_name(rng, prod_ratio, r["part"], i) for i in range(n))
            rows.append({**r, "scan": scan, "status": "No" if failed else "Yes", "comments": comments})
    return pd.DataFrame(rows)


def analyst_priority(X, rng):
    """Labelling rubric (the 'analyst'): severity, exposure, production impact, blast radius."""
    s = (1.4 * X.risk_rank + 1.8 * X.kw_exposure + 0.9 * X.kw_auth + 0.4 * X.kw_encryption
         - 0.6 * X.kw_availability - 0.4 * X.kw_logging + 0.9 * X.log_affected
         + 1.8 * X.frac_prod - 0.9 * X.frac_dev
         + 1.2 * X.kw_exposure * (X.frac_prod > 0.5)                 # exposed production = urgent
         + rng.normal(0, 0.6, len(X)))
    return np.digitize(s, [2.6, 4.2])                                 # 0 = P3, 1 = P2, 2 = P1


def write_demo_scan(df, path):
    """One synthetic scan written in the same layout as the original tool's scan.xlsx."""
    wb = Workbook()
    wb.remove(wb.active)
    for s in SERVICES:
        ws = wb.create_sheet(s)
        ws.append(["", "IDs", "Rules", "Descriptions", "Status", "Comments", "Risk Level", "References"])
        for i, r in enumerate(df[df.service == s].itertuples(), 1):
            ws.append([r.part, f"{r.part[:2].upper()}{i}", r.title, r.description, r.status, r.comments,
                       r.risk_level, r.reference])
    wb.save(path)


def main():
    rules = load_rules()
    data = simulate_scans(rules)
    fail = data[data.status == "No"].reset_index(drop=True)
    X = features(fail)
    y = analyst_priority(X, np.random.default_rng(SEED))
    groups = fail["scan"].to_numpy()
    log(f"Rules: {len(rules)}  synthetic scans: {data.scan.nunique()}  failing checks (samples): {len(fail)}")
    log("Priority distribution: " + ", ".join(f"{PRIORITIES[c]}={n}" for c, n in zip(*np.unique(y, return_counts=True))))

    # split by scan so the same scan never appears in train and test
    tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED).split(X, y, groups))
    Xtr, Xte, ytr, yte = X.iloc[tr], X.iloc[te], y[tr], y[te]

    # baseline: what the original report offers - sort by Risk Level only
    # Low -> P3, Medium -> P2, High/Critical -> P1
    base = np.select([X.risk_rank <= 0, X.risk_rank == 1], [0, 1], default=2)
    models = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
        "Gaussian NB": GaussianNB(),
        "Decision Tree": DecisionTreeClassifier(max_depth=6, random_state=SEED),
        "Random Forest": RandomForestClassifier(n_estimators=300, min_samples_leaf=3, random_state=SEED, n_jobs=-1),
        "Gradient Boosting": GradientBoostingClassifier(random_state=SEED),
    }
    log("\n5-fold GroupKFold CV on the training scans (macro F1):")
    cv = {}
    for name, m in models.items():
        sc = cross_val_score(m, Xtr, ytr, groups=groups[tr], cv=GroupKFold(5), scoring="f1_macro")
        cv[name] = (sc.mean(), sc.std())
        log(f"  {name:20s} {sc.mean():.3f} ± {sc.std():.3f}")
    best = max(cv, key=lambda k: cv[k][0])
    model = models[best].fit(Xtr, ytr)
    pred = model.predict(Xte)

    log(f"\nHold-out test ({len(te)} failing checks from {len(set(groups[te]))} unseen scans):")
    log(f"  Baseline (Risk Level only)  accuracy {accuracy_score(yte, base[te]):.3f}  macro F1 {f1_score(yte, base[te], average='macro'):.3f}")
    log(f"  {best:27s} accuracy {accuracy_score(yte, pred):.3f}  macro F1 {f1_score(yte, pred, average='macro'):.3f}")
    log("\n" + classification_report(yte, pred, target_names=PRIORITIES, digits=3))

    # ranking quality: of the first 5 items an engineer works on, how many are truly P1?
    test = fail.iloc[te].assign(y=yte, risk=X.iloc[te].risk_rank.to_numpy(),
                                ml=model.predict_proba(Xte) @ np.arange(3))
    rng = np.random.default_rng(SEED)
    p_base, p_ml = [], []
    for _, g in test.groupby("scan"):
        if len(g) < 5:
            continue
        p_base.append(np.mean(g.y.to_numpy()[np.argsort(-(g.risk + rng.uniform(0, 1e-3, len(g))).to_numpy())[:5]] == 2))
        p_ml.append(np.mean(g.y.to_numpy()[np.argsort(-g.ml.to_numpy())[:5]] == 2))
    log(f"Top-5 of each scan that are truly P1:  sorted by Risk Level {np.mean(p_base):.1%}   sorted by ML {np.mean(p_ml):.1%}")

    # ---- figures
    fig, ax = plt.subplots(figsize=(7, 4))
    vals, cnt = np.unique(y, return_counts=True)
    ax.bar([PRIORITIES[v] for v in vals], cnt, color=["#2ecc71", "#f1c40f", "#e74c3c"], edgecolor="black")
    ax.set_title("Priority labels (synthetic analyst rubric)", fontweight="bold")
    plt.tight_layout(); plt.savefig(os.path.join(FIG, "01_label_distribution.png"), dpi=150); plt.close()

    fig, ax = plt.subplots(figsize=(8, 4))
    names = ["Baseline (Risk Level)"] + list(cv)
    means = [f1_score(ytr, base[tr], average="macro")] + [cv[n][0] for n in cv]
    stds = [0] + [cv[n][1] for n in cv]
    ax.barh(names, means, xerr=stds, color=["#95a5a6"] + ["#3498db"] * len(cv), edgecolor="black", capsize=3)
    for i, v in enumerate(means):
        ax.text(v + 0.01, i, f"{v:.3f}", va="center")
    ax.set_xlim(0, 1); ax.invert_yaxis(); ax.set_xlabel("macro F1 (grouped CV)")
    ax.set_title("Model comparison", fontweight="bold")
    plt.tight_layout(); plt.savefig(os.path.join(FIG, "02_model_comparison.png"), dpi=150); plt.close()

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.6))
    for ax, (title, p) in zip(axes, [("Baseline: Risk Level only", base[te]), (best, pred)]):
        ConfusionMatrixDisplay.from_predictions(yte, p, display_labels=["P3", "P2", "P1"], normalize="true",
                                                values_format=".0%", cmap="Blues", ax=ax, colorbar=False)
        ax.set_title(f"{title}\nmacro F1 {f1_score(yte, p, average='macro'):.3f}", fontweight="bold")
    plt.tight_layout(); plt.savefig(os.path.join(FIG, "03_confusion_matrices.png"), dpi=150); plt.close()

    pi = permutation_importance(model, Xte, yte, scoring="f1_macro", n_repeats=10, random_state=SEED)
    imp = pd.Series(pi.importances_mean, index=FEATURES).sort_values()
    fig, ax = plt.subplots(figsize=(8, 6))
    imp.tail(12).plot.barh(ax=ax, color="#16a085", edgecolor="black")
    ax.set_xlabel("drop in macro F1 when shuffled"); ax.set_title("Permutation feature importance", fontweight="bold")
    plt.tight_layout(); plt.savefig(os.path.join(FIG, "04_feature_importance.png"), dpi=150); plt.close()
    log("Most important features: " + ", ".join(f"{k} {v:.3f}" for k, v in imp.sort_values(ascending=False).head(5).items()))

    # ---- final model on all data + demo scan in the tool's format
    final = models[best].fit(X, y)
    joblib.dump(final, MODEL_PATH)
    write_demo_scan(data[data.scan == 0], os.path.join(HERE, "demo_scan.xlsx"))
    log(f"\nSaved {os.path.relpath(MODEL_PATH, ROOT)} ({best}) and ml/demo_scan.xlsx")
    with open(os.path.join(HERE, "results.txt"), "w") as f:
        f.write("\n".join(log_lines) + "\n")


if __name__ == "__main__":
    main()
