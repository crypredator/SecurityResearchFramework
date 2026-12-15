"""Post-V11, pre-implementation frozen numeric-domain conditional diagnostic."""

import hashlib
import json
import socket
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from scripts import benchmark_conditional_reasoning_v11 as v11

CORPUS = Path(__file__).with_name("numeric_identity_v11_extension.json")
DIGEST = "dadaa9c4da776dd8bc03d3b4782d7ad64eabf426f781d73cdfca697ce4fb372e"


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_extension_mismatch")
    doc = json.loads(raw)
    if (
        doc["schema"] != "srf-numeric-identity-v11-extension"
        or doc["base_corpus_digest"] != v11.DIGEST
        or doc["profile"] != "property"
        or len(doc["cases"]) != 13
        or len({c["id"] for c in doc["cases"]}) != 13
        or any(c["profile"] != doc["profile"] for c in doc["cases"])
    ):
        raise ValueError("invalid_extension")
    return doc


def run():
    doc = load_corpus()
    base = v11.load_corpus()
    profile = base["profiles"][doc["profile"]]
    with (
        patch.object(socket, "socket", v11._offline),
        patch.object(socket, "getaddrinfo", v11._offline),
    ):
        rows = [v11.evaluate_case(base["host"], profile, c) for c in doc["cases"]]
    assert len({r["raw_digest"] for r in rows}) == 1
    return dict(
        schema="srf-numeric-identity-v11-extension-result",
        corpus_digest=DIGEST,
        base_corpus_digest=v11.DIGEST,
        cases=rows,
        metrics=dict(
            cases=len(rows),
            correct=sum(r["correct"] for r in rows),
            conclusions=dict(Counter(r["actual"] for r in rows)),
            outcomes=dict(Counter(x for r in rows for x in r["outcomes"])),
            visible_captures=1,
        ),
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if not all(r["correct"] for r in result["cases"]):
        raise SystemExit(1)
