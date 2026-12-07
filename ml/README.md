# ML scan-result prioritizer

This is a small machine-learning add-on to the Azure Security Assessment Tool. The Rust
scanner is unchanged. The add-on reads the `scan.xlsx` the tool produces and ranks the failing
checks into **P1 (fix now) / P2 (soon) / P3 (later)**. The original report only offers a static
Risk Level per rule.

```bash
pip install -r ml/requirements.txt
python ml/train.py                       # simulate training data, train, evaluate, save ml/model.joblib
python ml/prioritizer.py scan.xlsx       # rank a real scan from the tool -> scan_prioritized.csv
python ml/prioritizer.py ml/demo_scan.xlsx
```

## How it works

1. **Input.** Each failing check (Status = "No") in `scan.xlsx` becomes one sample.
2. **Features** (`prioritizer.py`):
   - the rule's Risk Level;
   - the number of affected resources (lines in the Comments column);
   - the share of affected resources whose name suggests production or dev/test;
   - keyword groups in the rule title and description: exposure, authentication, encryption, logging, availability;
   - the Azure service.
3. **Training data** (`train.py`). There are no labelled real scans, so 400 scans are simulated
   from the **real 239 rules** in `files/*.json`. In each scan, random rules fail on random
   resources, written in the same format as the Comments column. The label is the priority an
   analyst would give, from a fixed scoring rubric (`analyst_priority`):
   - severity, exposure and authentication raise the priority;
   - production resources raise it more, and exposed production is extra urgent;
   - more affected resources raise it;
   - logging and availability topics lower it;
   - random noise is added.
4. **Models.** Logistic Regression, Gaussian NB, Decision Tree, Random Forest and Gradient
   Boosting are compared with grouped 5-fold cross-validation. The groups are scans, so one
   scan never appears in both train and test. A final hold-out uses 20% of the scans.

## Results (`results.txt`)

| | Accuracy | Macro F1 |
|---|---|---|
| Baseline: Risk Level only (Low→P3, Medium→P2, High/Critical→P1) | 0.576 | 0.521 |
| Logistic Regression (best in CV: 0.802 ± 0.003) | **0.802** | **0.803** |

Other models in CV: Gradient Boosting 0.796, Random Forest 0.792, Decision Tree 0.777, Gaussian NB 0.614.

**Ranking quality:** of the first 5 items in each scan, the share that are truly P1 is
**73.5%** when sorted by Risk Level and **97.8%** when sorted by the ML score.

**Most important features** (permutation importance):

| Feature | Importance |
|---|---|
| Risk Level | 0.253 |
| Production share | 0.163 |
| Exposure keywords | 0.112 |
| Authentication keywords | 0.063 |
| Dev share | 0.043 |

| | |
|---|---|
| ![](figures/02_model_comparison.png) | ![](figures/03_confusion_matrices.png) |
| ![](figures/01_label_distribution.png) | ![](figures/04_feature_importance.png) |

## Limitations

- **The labels are synthetic.** They come from one rubric, so the model partly learns that
  rubric. Logistic Regression wins because the rubric is mostly linear. Real analyst labels
  would be needed to claim real-world accuracy.
- **Environment comes from names only.** Production or dev is detected from resource names, and many names carry no hint.
- **Failed scans are not detected.** The original tool reports a failed or unauthenticated
  scan as "Yes" (passed), so the prioritizer only sees what the scanner reports as failing.
