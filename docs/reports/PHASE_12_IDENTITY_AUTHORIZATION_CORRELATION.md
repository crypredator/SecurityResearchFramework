# PHASE 12 — Identity & Authorization Correlation

**Дата:** 2026-12-02
**Статус:** реализовано, проверено и опубликовано в GitHub; integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563`, remote `main` SHA `6531f26e284502a260fdf2bc17019b19f50c0a32`.
**Baseline:** 97ffd48ab931a863397534d6a92fb8100e333f69.
**Runtime:** Python 3.12.6 x64.

## 1. Цель и границы

PHASE 12 добавляет первый offline analyzer для извлечения и корреляции наблюдаемых identity/access-control hints из уже импортированных HTTP requests.

Файлы реализации:
- src/srf/analyzers/identity_authorization.py
- src/srf/analyzers/__init__.py
- tests/test_identity_authorization.py
- docs/IDENTITY_AUTHORIZATION_CORRELATION_CONTRACT.md

Core, HAR adapter, HTTP Inventory, Semantic Response Analysis и CLI behavior не менялись. Core IdentityContext не мутируется: analyzer возвращает отдельный immutable result, поскольку для Core Evidence требуется отдельная materialization strategy.

## 2. Извлекаемые источники

- Authorization scheme: только allowlisted scheme labels; credential value не возвращается.
- JWT: compact three-segment header/payload parsing; только allowlisted top-level claims.
- Request headers: точные allowlisted identity/tenant/role/session/owner hint names.
- URL query и HAR postData.params: только allowlisted parameter names; generic id и secret-like parameter names игнорируются.
- Cookies: только allowlisted session/token cookie names; значения не возвращаются.
- Path: UUID/decimal candidate только после allowlisted collection names (users, tenants, orders, documents и др.).

Все headers/query/form values являются assertions. Path IDs — heuristic candidates. JWT claims всегда unverified.

## 3. JWT handling

Header и payload декодируются локально. Проверяются JSON object structure, strict UTF-8, duplicate keys, depth/node/byte limits и top-level claim count. Не проверяются signature, issuer, audience, expiration, not-before, key selection и algorithm trust. Даже alg=none не считается доверенным. Claims не превращаются в authenticated user или effective subject.

## 4. Privacy

Result не содержит:
- Authorization credentials и JWT compact strings;
- JWT claim values;
- cookie values;
- identity header values;
- query/form parameter values;
- path identifier values;
- исходные URL/query strings/body fragments.

Exact equality выполняется в памяти. Output groups содержат signal IDs, тип значения и semantic roles; group IDs вычисляются из sorted signal IDs, не из raw values. Это снижает риск dictionary recovery, но сам analysis result остаётся чувствительным из-за раскрываемых связей и не должен публиковаться.

## 5. Equality и candidate relations

Сравнение строго type-preserving и exact. Нет case folding, Unicode normalization, numeric/string coercion, arbitrary trimming или fuzzy matching.

Разрешённые candidate relations:
- subject_equals_user_reference;
- subject_equals_resource_reference;
- tenant_equals_tenant_reference;
- resource_owner_hint_equals_resource_reference.

Каждая relation помечена value_equality_only_not_ownership. Совпадение subject с path/resource ID не доказывает ownership, object access или BOLA. Различие ID также не доказывает уязвимость.

Opaque credentials и cookie values сравниваются в отдельных namespaces. Cookie value сопоставляется только с тем же cookie name; Authorization credential — с тем же scheme. Token cookie (access_token/id_token/jwt/auth_token) классифицируется как credential, а не как verified session.

## 6. Status и Provenance

Authentication status и Authorization status всегда unknown. HTTP status, JWT role claim, Authorization header, cookie и custom headers не меняют эти статусы.

Проверяются canonical ArtifactReceipt, SourceRecordOccurrence, ReceiptOccurrenceLink и canonical ProtocolMessage. Duplicate exchange/request references не анализируются повторно. Невалидный exchange пропускается с safe diagnostic.

Analyzer не выполняет network I/O, redirect following, server-side session lookup, JWT verification или Core ResearchCase mutation. Findings не создаются.

## 7. Resource limits

Default limits:
- 100,000 exchanges;
- 10,000 diagnostics;
- 256 signals per request и 100,000 total;
- 16 JWT-shaped credentials per request и 10,000 per run;
- 16 KiB credential bytes;
- 4 KiB identity header/query/form value;
- 2 KiB JWT header, 8 KiB JWT payload;
- 128 top-level claims, depth 16, 2,048 JSON nodes;
- 4,096 query/form parameters combined per request;
- 512 headers, 256 cookies, 128 path segments per request.

Превышение лимита приводит к partial result и safe diagnostic; raw value не выводится.

## 8. API

```python
from srf.analyzers.identity_authorization import (
    IdentityOptions,
    analyze_identity_authorization,
)

analysis = analyze_identity_authorization(import_result, IdentityOptions())
```

API принимает ImportResult, не HAR JSON. CLI workflow намеренно не расширялся.

## 9. Проверки

- На исходной приёмке PHASE 12: **41 passed**; после cross-phase hardening в PHASE 13 текущий targeted suite: **47 passed**.
- Полный pytest после PHASE 12: **147 passed**.
- Ruff: All checks passed.
- compileall: passed.
- Tests cover JWT header/payload, duplicate claims, unverified claims, credential/cookie privacy, headers, query/form, path candidates, equality relations, type preservation, limits, Provenance, deterministic output и no-network behavior.
- Использовались только synthetic HAR fixtures; реальные browser exports не проверялись.

## 10. Ограничения и следующий этап

PHASE 12 — это identity hint extraction и exact equality correlation, не полноценный authorization engine. Не реализованы JWT signature verification, OAuth/OIDC/SAML flows, session validity, identity provider trust, role/permission policy, endpoint-specific ownership contracts, response body identity extraction и BOLA/IDOR findings.

Следующий этап по roadmap — PHASE 13: Sensitive Data & Secret Analysis. Он должен классифицировать локальные данные и секреты, сохранять Provenance и обеспечивать безопасное masking.

PHASE 10–12 включены в integration commit `39ff8170a8369f0fe633adf18ef529dd51a9b563` вместе с PHASE 13; публикация выполняется обычным push после финальной сверки.
