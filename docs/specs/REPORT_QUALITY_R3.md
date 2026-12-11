# R3 - report quality diagnostic (standalone metadata boundary)

Status: initial diagnostic only. No production integration.

Purpose: evaluate the existing R2 public metadata projection as a
report input. It deliberately omits identifying and integrity fields.
Neither equality nor inequality of exported metadata establishes
artifact identity, authenticity, ownership, or semantic evidence.
Do not use the public JSON as an evidence identifier or deduplication
key. Retain sensitive receipts separately and locally.

Frozen synthetic checks:
- For each of the three declared kinds, read two explicitly selected
  temporary regular files containing different benign bytes.
  Their receipts must differ and public metadata must be equal.
- For each declared kind, read equal benign bytes from two paths.
  Receipt and public projection must be equal; this does not establish
  independent origin or source identity.
- Supply identical bytes with different declared kinds. Digest equality
  and distinct public projections must coexist without a verified claim
  of source classification.
- Verify that the public projection contains exactly the existing three
  fields and no path, content, length or digest.

These checks exercise actual R2 intake and serialization interfaces,
not a new analysis or export engine. They are self-authored synthetic
controls, not an independent holdout or semantic proof.

Manual report review rubric (not an automated vulnerability verifier):
1. Separate supplied facts, interpretations and unknowns.
2. Identify origin as declared or independently established.
3. Preserve locally reviewable references without publishing private data.
4. Describe contradictions and missing context.
5. Explain the basis and limitations of each conclusion.
6. Review redaction and sharing approval before publication.
7. Do not equate metadata similarity, matching hashes or incomplete
   information with verified findings.
8. Keep unresolved conclusions explicitly unresolved.

A report is not independently validated by passing these metadata tests.
Human review and separate blinded evaluation of report quality remain
required. No target access, automated vulnerability assessment, code
execution, network activity or publishing in this diagnostic.
