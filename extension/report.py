import json
import html

from evidence import HERE, new_run, read_development_cases, sha256, verify_protected, write_json
from llm import api, assess, unload
from retrieval import retrieve


def escape(text):
    text = html.escape(" ".join(str(text).split()), quote=False)
    for symbol in "\\`*_{}[]()#+-.!|":
        text = text.replace(symbol, "\\" + symbol)
    return text


def deterministic_explanation(case, documents):
    evidence = case["evidence_refs"][0]
    return {"analysis": [{"text": case["observation"], "sources": [evidence]}],
            "remediation": [{"text": doc["project_template_action"], "sources": [doc["id"]]}
                            for doc in documents],
            "verification": "Confirm current configuration and successful scan execution.",
            "uncertainties": ["No live connectivity or remediation was verified."],
            "priority": "insufficient_evidence"}


def write_report(output, cases, records):
    lines = ["# Local Azure risk analysis", "",
             "Development cases only. Suggestions do not change scanner statuses or ML predictions.", "",
             "Deterministic output repeats the observation and points to mapped guidance; it does not infer a priority.", ""]
    for case in cases:
        lines += ["## " + escape(case["case_id"] + ": " + case["title"]), "",
                  "Evidence kind: " + escape(case["evidence_kind"]) + ".", ""]
        for record in [r for r in records if r["case_id"] == case["case_id"]]:
            lines += ["### " + escape(record["method"]), ""]
            answer = record.get("assessment")
            if answer is None:
                lines += ["Assessment rejected or unavailable.", ""]
                continue
            lines += ["Suggested priority: " + escape(answer["priority"]), ""]
            for label, field in [("Analysis", "analysis"), ("Recommendation", "remediation")]:
                for claim in answer[field]:
                    lines += [label + ": " + escape(claim["text"]) + " Sources: " +
                              escape(", ".join(claim["sources"])) + ".", ""]
            lines += ["Verification: " + escape(answer["verification"]), ""]
            for uncertainty in answer["uncertainties"]:
                lines += ["Unknown: " + escape(uncertainty), ""]
        for doc in retrieve(case):
            lines += [f"Documentation: [{doc['id']}]({doc['url']})", ""]
    (output / "report.md").write_text("\n".join(lines) + "\n")


def analyze(cases_path=None, model=None):
    verify_protected()
    if model is None:
        selected = json.loads((HERE / "data/selected_model.json").read_text())
        model = selected["model"]
        installed = next(row for row in api("tags")["models"] if row["name"] == model)
        if installed["digest"] != selected["digest"]:
            raise ValueError("Selected model changed")
    path = cases_path or HERE / "data/calibration_cases.jsonl"
    cases = read_development_cases(path)
    output = new_run("stage3_analysis")
    records = []
    try:
        for case in cases:
            documents = retrieve(case)
            records.append({"case_id": case["case_id"], "method": "deterministic",
                            "assessment": deterministic_explanation(case, documents)})
            for method, supplied in [("LLM_without_RAG", []), ("LLM_mapped_RAG", documents)]:
                record = assess(case, supplied, model)
                record.update(case_id=case["case_id"], method=method)
                write_json(output / f"{case['case_id']}_{method}.json", record)
                records.append(record)
                print(case["case_id"], method, "accepted" if "assessment" in record else "rejected", flush=True)
    finally:
        unload(model)
        write_json(output / "protected_verification.json", verify_protected())
    write_json(output / "manifest.json", {"model": model, "cases_sha256": sha256(path),
                                         "documents_sha256": sha256(HERE / "data/documents.jsonl"),
                                         "quality": "independent human review pending"})
    write_report(output, cases, records)
    print(output, flush=True)
    return output
