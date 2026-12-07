# Readability revision

Run `python -B extension/v3/main.py demo` from the project root after installing the pinned extension requirements. It reads saved workbooks and the same 18 inspected verification cases. No Azure, Ollama or model download is required.

This separate copy changes only the workbook loop, one model hash per workbook, direct Pydantic imports, ordinary technical-action/scope branches and short draft rejection codes. `load_model` returns the verified model and its hash. Technical facts, eligible actions, scanner observations and ML records retain the v2 meanings. Rejection reasons are diagnostic fields, not authoritative prose.

Run `python -B -m unittest discover -s extension/v3/tests`. The tests reuse earlier inspected cases; they are regressions, not an independent evaluation. The original v2 sources, frozen inputs and experimental results are unchanged. The research archive retains the complete historical suite; the portable submission contains the v3 suite and the small v2 baseline needed for byte-for-byte output comparison.

The final editorial pass expands compound statements for readability and shortens the CLI help description. All checks, prompts, fixed remediation text and returned assessment records retain the same meaning. The portable suite contains 36 v3 regressions and one package-integrity test; the separate research archive retains the 88 historical tests.
