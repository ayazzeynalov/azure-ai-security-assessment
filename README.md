# Azure AI Security Assessment

Azure security assessment combining rule-based scanning, machine learning, explainable AI and local LLM evaluation.

The project explores how AI can support cloud security assessment and risk prioritization while addressing the reliability and security limitations of language models.

## Architecture

![Architecture](docs/figures/architecture.png)

## Features

- Rust-based Azure scanner with 239 security checks across seven service categories.
- Machine learning-based risk prioritization using 17 features.
- Comparative evaluation of five classification models.
- Explainable AI for individual priority predictions.
- Retrieval-augmented generation (RAG) using security documentation.
- Local LLM evaluation and prompt injection testing.
- Deterministic validation of NSG, TLS and diagnostic settings.
- Offline demonstration and automated regression tests.

## Technology Stack

| Component | Technology |
|---|---|
| Security scanner | Rust, Azure CLI |
| Machine learning | Python, scikit-learn |
| Data processing | NumPy, pandas |
| Explainability | Logistic Regression feature contributions |
| Local LLMs | Gemma 3, Ollama |
| Validation | Pydantic |
| Cloud infrastructure | Microsoft Azure |
| Assessment reports | Excel, JSON |

## Machine Learning

Five classifiers were evaluated on 400 simulated Azure assessments containing 95,600 security check records and 17,204 failed checks.

Grouped cross-validation was used to prevent records from the same simulated assessment appearing in both training and validation sets.

| Model | Cross-validation Macro F1 |
|---|---:|
| Logistic Regression | 0.802 |
| Gaussian Naive Bayes | 0.614 |
| Decision Tree | 0.777 |
| Random Forest | 0.792 |
| Gradient Boosting | 0.796 |

Logistic Regression was selected based on its cross-validation performance and interpretability.

### Holdout Evaluation

| Approach | Accuracy | Macro F1 |
|---|---:|---:|
| Majority baseline | 39.4% | 0.188 |
| Severity baseline | 57.6% | 0.521 |
| Synthetic labeling rule without noise | 80.4% | 0.805 |
| Logistic Regression | 80.2% | 0.803 |

These results measure performance against synthetic priority labels rather than independently verified security risks.

![ML evaluation](docs/figures/dataset_evaluation.png)

## Explainable AI

Individual priority predictions are explained through feature contributions to the Logistic Regression decision scores.

The explanation identifies which features increased or decreased the predicted priority.

![Local explanation](docs/figures/local_lr_explanation.png)

## LLM Evaluation

Gemma 3 4B and 12B were evaluated across 44 security assessment cases, with and without document-grounded retrieval.

The benchmark covers NSG rules, TLS configurations, diagnostic settings and incomplete security evidence.

| Model | Mode | Accepted outputs | Correct assessments |
|---|---|---:|---:|
| Gemma 3 4B | Plain | 6/44 | 1/44 |
| Gemma 3 4B | RAG | 39/44 | 12/44 |
| Gemma 3 12B | Plain | 11/44 | 8/44 |
| Gemma 3 12B | RAG | 19/44 | 10/44 |

![LLM evaluation](docs/figures/schema_acceptance_correctness.png)

The results show that retrieval and structured output validation do not guarantee technically correct security conclusions.

## Security and Validation

The project evaluates prompt injection, unsupported claims and potentially unsafe remediation recommendations.

The final implementation separates:

- Original scanner findings.
- Machine learning priority predictions.
- Deterministic technical conclusions.
- Unverified LLM-generated drafts.

LLM outputs cannot overwrite authoritative technical conclusions or trigger automatic remediation.

## Installation

Clone the repository:

```bash
git clone https://github.com/ayazzeynalov/azure-ai-security-assessment.git
cd azure-ai-security-assessment
```

Create a Python virtual environment and install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Offline Demo

```bash
python -B extension/v3/main.py demo
```

The demonstration uses saved Azure assessment workbooks and synthetic verification cases. It does not require Azure credentials, a running LLM or network access after installation.

## Testing

```bash
python -B -m unittest discover -s extension/v3/tests
```

The final portable test suite contains 40 tests covering technical validation, regression behavior, package integrity and containment of unverified LLM outputs.

## Project Structure

```text
src/              Rust security scanner
files/            Azure security rules
ml/               Machine learning and prioritization
extension/        Explainability, retrieval and validation
extension/v3/     Final assessment application
nsg-test/         Azure assessment examples
reproducibility/  Selected experimental results
docs/figures/     Architecture and evaluation figures
```

## Limitations

This project is a research prototype.

Machine learning priorities are based on synthetic labels. LLM assessments require verification, and deterministic validation covers a limited set of Azure configurations.

The system does not establish effective network reachability from scanner findings alone and does not perform automatic remediation.


## Reproducibility

The public release includes the offline application,
verification cases, documentation summaries and recorded
source hashes.

Full third-party website snapshots are retained separately.
The original experimental retrieval pipeline requires
the archived source corpus.

The evaluation uses documentation-grounded, AI-assisted
reference assessments, synthetic security scenarios
and controlled Azure experiments.

Further independent expert evaluation would strengthen
the generalizability of the results.

## Authors

- Ayaz Zeynalov
- Kuzey Arda Bulut

The project builds on Kuzey Arda Bulut's [Azure security scanner](https://github.com/kuzeyardabulut/azure-assessment) and extends it with machine learning evaluation, explainability, RAG and LLM security analysis.

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).

## Original Scanner and ML Workflow

The original Rust scanner supports 239 security checks
across seven Azure service categories.

### Full Azure assessment

Requires Rust, Azure CLI and an authorized Azure subscription.

```bash
az login
az account show
cargo run --release
```

### Offline ML demonstration

```bash
python ml/prioritizer.py ml/demo_scan.xlsx
```

The synthetic demo contains 239 checks and 10 failed checks.
A formatted presentation copy is available in
ml/demo_scan_formatted.xlsx.

The trained model is already included.

The nsg-test directory contains separate controlled Azure
network security experiments covering 18 checks.

See [ML documentation](ml/README.md) and
[original scanner documentation](docs/original_scanner.md).
