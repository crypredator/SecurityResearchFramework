# G3a — scoped subject/resource equality candidate review

Date: 2026-12-10
Published base: 11f8301bbb1484870c0412d6cf1020aaf60b2095

## Objective
Preserve the existing native identity candidate relation kinds and their
complete evidence memberships, alongside G2a application reconstruction.
This is an observation adapter, not new identity resolution, policy
inference or vulnerability detection. No live request or proof promotion.

## API and implementation
build_subject_resource_review(source, *, manifest, acceptance) returns
SubjectResourceReview(application, identity, incomplete). Shared private
G2b composition performs one native pipeline pass, projects A1, discovery
and optional G3a, and discards native data before later assembly.
Existing G2a/G2b public schemas and APIs remain unchanged.
Identity report retains native relation/group/signal IDs, exact occurrence
and request message IDs, role, source, trust label and value type.
No raw values, selectors, field names, credentials or URLs retained by
G3a. Opaque native IDs remain correlatable, not anonymous.

Four native relation types: subject equals user reference, subject equals
resource reference, tenant equals tenant reference, owner hint equals
resource reference. These express exact-value equality only. Full native
group membership is preserved, including other roles in that equality
group. Native analyzer can group values across origins; G3a excludes
the entire candidate if any member is outside accepted scope or unknown.
No merging, transitive identity, pair expansion, or source isolation claim.
Even an all-in-scope cross-origin equality is not semantic identity.

## Bounds and accounting
Maximum 2000 candidates, 256 members per candidate, 16384 total member
references. Oversize candidates omitted whole. Exact receipt/blob binding,
unique native group/signal index, complete matching group membership,
exact request message refs, role presence, trust/source consistency and
value type checked. Candidate IDs canonical, counts retained/excluded/
unresolved/omitted conserve native candidate count. Incomplete reflects
scope gaps, partial stage/import and omissions. Scope filtering applies
to output; native input is not isolated. Fresh-source API recommended;
models do not authenticate arbitrary constructed reports. All authority
flags false. Missing equality is not evidence of different identities.
Every candidate carries four open questions: assertion authenticity,
identifier namespace/meaning, subject/resource identity, policy.

## Future authorized pilot
User plans a site supplied by a colleague. Before any active test,
obtain explicit owner authorization and a scope manifest with permitted
hosts, accounts, methods, rates, test data and stop conditions.
Use synthetic/local validation until then. Future pilot emphasizes
API access-control boundaries, sensitive exposure, observed undocumented
operations and business invariants rather than injection-only examples.
A discovered endpoint or exposed secret is not permission to use it.
Do not infer access to administrative functions from paths or role claims.
No domain, credentials, actual capture, or active test was supplied here.
Next G3b: explicit identity/policy premises and unknowns, with independent
controls before any semantic inference; assess Codex for complex logic.
