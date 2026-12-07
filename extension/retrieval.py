import json
from urllib.parse import urlparse

from evidence import HERE, sha256
import hashlib


def load_documents():
    documents = {}
    for line in (HERE / "data/documents.jsonl").read_text().splitlines():
        row = json.loads(line)
        url = urlparse(row["url"])
        if row["id"] in documents or url.hostname != "learn.microsoft.com" or url.scheme != "https":
            raise ValueError("Invalid document identity")
        source = (HERE / "data" / row["source_file"]).resolve()
        if not source.is_relative_to(HERE / "data/document_sources"):
            raise ValueError("Invalid document path")
        if sha256(source) != row["source_sha256"]:
            raise ValueError("Document snapshot changed")
        if hashlib.sha256(row["text"].encode()).hexdigest() != row["text_sha256"]:
            raise ValueError("Document passage changed")
        documents[row["id"]] = row
    return documents


def retrieve(case):
    documents = load_documents()
    mapping = json.loads((HERE / "data/document_map.json").read_text())
    return [documents[key] for key in mapping.get(case["family_id"], [])]
