"""Run a bounded TOML fixture diagnostic against the local declaration review.

Input is JSON containing public upstream fixture text and Git blob identifiers.
The runner never retrieves files, executes fixture content or changes inputs.
"""

import hashlib
import json
import sys

from srf.integrations.config_contract_review import (
    ConfigReviewError,
    review_config_contract,
)
from srf.integrations.local_review_report import review_report_from_inputs

SOURCE = b"def sample() -> int: return 1"
PC = b'[{"name":"sample","kind":"function","docstring":false,"return_annotation":true}]'


def verified_blob(text, digest):
    raw = text.encode("utf-8")
    header = b"blob " + str(len(raw)).encode() + b"\x00"
    if hashlib.sha1(header + raw).hexdigest() != digest:
        raise ValueError("upstream blob mismatch")
    return raw


def leaves(value, path=()):
    if isinstance(value, dict) and set(value) == {"type", "value"}:
        tag, raw = value["type"], value["value"]
        if (
            not path
            or len(path) > 8
            or any(
                not part
                or len(part) > 128
                or not part.isascii()
                or any(ord(char) < 32 or ord(char) == 127 for char in part)
                for part in path
            )
        ):
            yield None
        elif tag == "string" and isinstance(raw, str) and len(raw) <= 1024:
            yield {"path": list(path), "equals": raw}
        elif tag == "integer" and -(2**63) <= int(raw) < 2**63:
            yield {"path": list(path), "equals": int(raw)}
        elif tag == "bool" and raw in ("true", "false"):
            yield {"path": list(path), "equals": raw == "true"}
        else:
            yield None
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from leaves(child, path + (key,))
    else:
        yield None


def evaluate(rows):
    prepared = []
    for row in rows:
        material = verified_blob(row["data"], row["sha"])
        oracle = None
        if row["label"] == "valid":
            oracle = json.loads(verified_blob(row["expected"], row["expected_sha"]))
        prepared.append((row, material, oracle))

    output = []
    for row, material, oracle in prepared:
        item = {
            "path": row["path"],
            "sha": row["sha"],
            "expected_sha": row.get("expected_sha"),
            "label": row["label"],
        }
        if oracle is None:
            try:
                review_config_contract(material, b"[]")
            except ConfigReviewError:
                item["rejected"] = True
            else:
                item["rejected"] = False
            try:
                review_report_from_inputs(SOURCE, PC, material, b"[]")
            except ConfigReviewError:
                item["eri_rejected"] = True
            else:
                item["eri_rejected"] = False
        else:
            nodes = list(leaves(oracle))
            reqs = [node for node in nodes if node is not None]
            contract = json.dumps(reqs, ensure_ascii=True).encode()
            item["requirements"] = len(reqs)
            item["excluded_nodes"] = nodes.count(None)
            try:
                review = review_config_contract(material, contract)
            except ConfigReviewError:
                item.update(accepted=False, matches=0, report_correct=False)
            else:
                matches = sum(entry.status.value == "match" for entry in review.entries)
                report = review_report_from_inputs(SOURCE, PC, material, contract)
                expected = "declared_match" if reqs else "incomplete_contracts"
                correct = (
                    report["replay"] == {"python": "reproduced", "toml": "reproduced"}
                    and report["declared_contract_disposition"] == expected
                    and report["report_disposition"] == "hold"
                    and report["assessment"] == "unresolved"
                    and len(report["observations"]) == len(reqs) + 1
                )
                item.update(accepted=True, matches=matches, report_correct=correct)
        output.append(item)
    return output


def main():
    rows = json.loads(sys.stdin.read(512 * 1024 + 1))
    if type(rows) is not list or not 1 <= len(rows) <= 19:
        raise ValueError("invalid fixture batch")
    print(json.dumps({"python": sys.version.split()[0], "cases": evaluate(rows)}))


if __name__ == "__main__":
    main()
