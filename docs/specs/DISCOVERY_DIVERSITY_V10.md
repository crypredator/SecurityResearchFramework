# V10 — fresh authored diversity diagnostic

Date: 2026-12-11. Prerequisite H10 accepted locally. Alpha NO-GO.

Frozen corpus exact SHA256:
65e98924ff6cd41c97f472a4b43e285bfc804738ebf96e667128d9eac2f807a0
Recorded before first analyzer run. No production detector change.
This is a new synthetic response corpus authored by ChatGPT with knowledge
of current implementation, not a blind, third-party or executed-model
oracle. Labels are stipulated policy worlds, not verified backend truth.
No network, external transfer or actual HAR. Existing V9 remains frozen.

12 paired families, 24 runs, 20 distinct HARs, 64 exchange instances
(including four duplicate pairs). Eight pairs have visible differences
between defective and legitimate variants. Four have identical bytes
and different stipulated policies (delegation, shared tenant membership,
public operation description, repeatable purchase). The term visible
difference does not imply the correct policy can be inferred from HAR.
Each case has one target occurrence and expected question kind. Labels,
variant, family metadata, reason and target ordinal stay outside HAR;
case ID derives solely from HAR SHA256. Use synthetic .invalid hosts.
All captured request methods and body bytes preserved by local adapter.
No target traffic; sockets and DNS disabled during evaluation.

Measure exact target question kind and any marked target for H1/H2,
plus H7, plus H8, plus H9. Count background and all question-bearing
exchanges separately. Compare H10 canonical ID versus scheduled prefix
at 1/2/4 groups per capture; count actual groups and distinct source
exchanges per capture. Hidden pair outputs must remain identical.
Preserve existing scope binding, message membership, absence of findings
and automatic dispatch. No interpretation as actual precision, recall,
severity, independent corroboration, or verified false-positive findings.
Corpus is a development diagnostic, not release qualification.
No post-result tuning in this stage. Future improvements should address
generalized semantics and evidence quality, not special-case these rows.
An independently labelled real-app or controlled-app evaluation remains
a release blocker.
