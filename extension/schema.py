from pathlib import Path
import sys
from typing import Literal

sys.path.insert(0, str(Path(__file__).resolve().parent / "runtime/python_packages"))
from pydantic import BaseModel, ConfigDict, Field


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    text: str = Field(min_length=1, max_length=220)
    sources: list[str] = Field(min_length=1, max_length=4)


class Assessment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    priority: Literal["P1", "P2", "P3", "insufficient_evidence"]
    analysis: list[Claim] = Field(min_length=1, max_length=2)
    remediation: list[Claim] = Field(max_length=2)
    verification: str = Field(min_length=1, max_length=180)
    uncertainties: list[str] = Field(max_length=2)


def reference_ids_valid(result, case, documents):
    allowed = set(case["evidence_refs"]) | {doc["id"] for doc in documents}
    return all(set(claim.sources).issubset(allowed) for claim in result.analysis + result.remediation)


def validate_assessment(result, case, documents):
    if not reference_ids_valid(result, case, documents):
        raise ValueError("Unknown evidence reference")
    if any(len(value) > 180 for value in result.uncertainties):
        raise ValueError("Uncertainty is too long")
    return result.model_dump()
