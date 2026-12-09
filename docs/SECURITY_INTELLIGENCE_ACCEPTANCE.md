# SRF Security Intelligence - product acceptance requirements

Date: 2026-12-08. User prioritizes a professional evidence-driven research tool over a generic scanner or traffic viewer. These requirements supersede cosmetic GUI-first sequencing, not the existing safety and provenance constraints.

## Input and workflow

One authorized local HAR from one account is the mandatory baseline scenario. The absence of a second account must not block other analyses. Optional independent context or additional authorized material is required only when necessary to establish the specific security property. Do not invent identity, ownership, authorization, backend effects or policy from response appearance. Keep captured evidence private and offline. No scope expansion, target requests or active verification without separate authorization.

## Evidence standard

An observation is not a vulnerability; a known CVE is not automatically applicable to a target; an identifier, reflected parameter or database error alone is not proof of exploitation or a security violation. Separate observations, internal hypotheses, potential findings and analyst-confirmed vulnerabilities. Every confirmed result must have reproducible source-bound evidence, established applicability, a specific violated security property and justified impact. Reject unsupported claims and account for plausible alternative explanations. An abstention does not establish safety.

Broader passive coverage is a goal: protocol/security configuration, information disclosure, session/authentication, API authorization, injection-related evidence, dependency/advisory intelligence and business logic. Only advertise supported semantics, not category labels or test counts as coverage. Do not equate public advisory membership with confirmed applicability. Preserve native privacy and temporal gates.

## Benchmark and release gate

The user's aspirational goal is substantially outperforming Burp Suite and ZAP, including a 100x improvement where a meaningful metric permits measurement. No such result is established. Evaluate per supported class on separately labelled vulnerable and non-vulnerable controlled fixtures; include held-out applications and negative controls. Publish denominators, precision, recall, false-positive counts/rates, false negatives, abstentions, analyst time, coverage, scope, tool versions/configuration and reproducibility. Compare equivalent permitted input and verification modes; distinguish passive-only from authorized active runs. Do not claim 100% accuracy from a finite suite or a 100x improvement against a zero baseline. Prioritize a high-precision confirmed-result channel without hiding missed findings. Assess regression correctness separately from practical detection accuracy. A product release is not accepted solely because GUI, installer or tests exist.

## Sequence

Prioritize knowledge source integrity and reviewed reasoning/evidence contracts. 16.7.1-16.7.3 now provide KEV storage and offline CVE/GHSA structured advisory matching; results remain advisory-only and do not establish target vulnerability. 16.7.4 is the next Codex-owned CPE Applicability Tree Evaluator for CVE CNA/ADP and NVD 2.0 AND/OR/negate semantics; unsupported trees continue to abstain. 16.8 reviewed versioned rule repository; 16.9 passive analysis and transparent deduplicated hypothesis discovery; 16.10 evidence correlation and reasoning; 16.11 alternative-explanation checks and prioritization. These remain engineering goals, not implemented capabilities. 16.6.2B findings collection/filtering and improved evidence viewer remain backlog, not silently completed. 17 active verification separately authorized; 18 impact/reporting; 19 benchmark; 20 packaging. Run practical labelled checks early rather than waiting until final packaging.
