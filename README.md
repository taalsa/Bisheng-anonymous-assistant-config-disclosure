# Bisheng 3.0.2 `assistant/info` — Anonymous Information Disclosure Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Bisheng-anonymous-assistant-config-disclosure)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-7.5_High_(suggested)-orange)](https://www.first.org/cvss/specification-document)
[![CWE-200](https://img.shields.io/badge/CWE-200-red)](https://cwe.mitre.org/data/definitions/200.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Bisheng-anonymous-assistant-config-disclosure)

> **Vulnerability:** Bisheng 3.0.2 serves `GET /api/v3/assistant/info/{assistant_id}` from the `public_endpoints` router. The route on `public_endpoints/api/endpoints/assistant.py:22` declares no authentication dependency, and the handler discards the request object (`del request`, line 24) before running the lookup through `public_execution()`, which supplies the default operator. `api/services/assistant.py::get_assistant_info` (`:289-343`) then builds the response through `AssistantInfo(**assistant.model_dump(), tool_list=..., flow_list=..., knowledge_list=..., can_share=...)`, so the response model carries `system_prompt`, `prompt`, `model_name`, `temperature`, `max_token` and the tool/flow/knowledge lists. The `logo` field is rewritten by `get_logo_share_link_async` (`common/services/base.py:40`) into a RustFS presigned URL that names the signing account in `X-Amz-Credential=rustfsadmin` and carries a 7-day expiry (`X-Amz-Expires=604800`).
>
> **Impact:** An unauthenticated caller receives the application's prompt and model configuration, together with a presigned logo URL that identifies the RustFS root signing account and embeds a signature valid for seven days. Classified as **Information Disclosure** (CWE-200, the CWE assigned in the audit report).

**Internal tracking ID:** `BS-2026-005`

## Metadata

| Field | Value |
|---|---|
| Affected product | Bisheng 3.0.2 (`public_endpoints` router mounted at `/api/v3`) |
| Vulnerable component | `public_endpoints/api/endpoints/assistant.py:22` (`get_assistant_info`) → `api/services/assistant.py::get_assistant_info` (`:289-343`) → `common/services/base.py:40` (`get_logo_share_link_async` → `presigned_get_object`) |
| Vulnerability type | CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor |
| Taint source | Anonymous `GET /api/v3/assistant/info/{assistant_id}` (no `Authorization` header, no session cookie) |
| Trigger condition | The target application is published (`status=ONLINE`) and its `assistant_id` is known. The audit report further describes anonymous enumeration of published applications; this reproduction uses a known id and does not exercise enumeration |
| CVSS 3.1 | **7.5 High**（建议评估值） — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`; the audit report rates the finding 高危 and gives no numeric score |
| Verified effect | Anonymous `HTTP 200` for the published assistant `guest_exec_demo` (`id=0f95440431774f24a978a19eaaccda74`, `user_id=1`). The terminal transcript shows `system_prompt` present as an **empty string**, `prompt='You are a demo assistant for guest access testing.'`, `model_name=1`, `temperature=1.0`, `max_token=32000`, and a `logo` presigned URL containing `X-Amz-Credential=rustfsadmin` and `X-Amz-Expires=604800`. All four script-defined checks evaluated `True` (one status-code check, two field-presence checks, one string match for `X-Amz-Credential=rustfsadmin`) → `EXP_SUCCESS=True`. `tool_list` / `flow_list` / `knowledge_list` are part of the serialiser per the source analysis; the transcript does not print them |

## Summary

Bisheng 3.0.2 mounts a `public_endpoints` router under `/api/v3` for endpoints a visitor is expected to reach before signing in. The assistant-detail route is registered on that router with no authentication dependency, and the handler does not build a reduced public view: it delegates to `public_execution("assistant", normalized_id)`, which resolves an operator context for the call. `PublishedAssistantService.get_info` → `api/services/assistant.py::get_assistant_info` then serialises the row:

- `AssistantInfo(**assistant.model_dump(), ...)` — the assistant columns are copied into the response model, `system_prompt`, `prompt`, `model_name`, `temperature` and `max_token` among them (source analysis; the transcript shows the values only for the demo application).
- `tool_list`, `flow_list` and `knowledge_list` are appended by the same serialiser (source analysis; not printed by the script).
- The response-level change the handler applies is `data.model_copy(update={"can_share": False})` (line 31), i.e. one boolean is masked; the remaining fields pass through from `model_dump()`.
- `assistant.logo` is replaced by `cls.get_logo_share_link_async(assistant.logo)` (`common/services/base.py:40`), which goes through the MinIO/RustFS `presigned_get_object` helper. The audited build signs with the root account: the resulting URL names the access-key **ID** `rustfsadmin` and expires in 7 days (`X-Amz-Expires=604800`). A presigned URL carries the key ID, the scope, the expiry and the signature — it does **not** carry the secret access key.

A single anonymous request therefore returns the application prompt and model configuration, plus a presigned logo URL that identifies the RustFS root signing account. The audit report records that URL as a potential entry point to its separate finding #6 (object-storage takeover); the present finding does not verify any takeover, and no secret key was obtained.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Auth | `/api/v3` `public_endpoints` router | route declared without an authentication dependency; the audited instance answered it with no credential |
| Entry | `public_endpoints/api/endpoints/assistant.py:22` `get_assistant_info` | `GET /info/{assistant_id}`; the handler discards the request object (`del request`, line 24) |
| Impersonation | `public_execution("assistant", normalized_id)` (line 26) | resolves an operator context for the call; per the audit, the default operator is used |
| Service | `api/services/assistant.py::get_assistant_info` (`:289-343`) | loads the assistant and returns `AssistantInfo(**assistant.model_dump(), tool_list, flow_list, knowledge_list, can_share)` |
| Permission checks | same function (`:292-313`, visible in the audit source screenshot) | existence / `is_delete` check, share-link grant check and `check_business_action(...)` are present; the anonymous call runs as the default operator, so they do not restrict this response |
| Leak | `system_prompt` / `prompt` / `model_name` / `temperature` / `max_token` | prompt and model configuration disclosed (empty `system_prompt` in the run) |
| Amplification | `get_logo_share_link_async` (`common/services/base.py:40`) → `presigned_get_object` | presigned URL names the root signing account (`X-Amz-Credential=rustfsadmin`), 7-day expiry; no secret key in the URL |
| Output | `resp_200(data=...)` (line 31) → anonymous client | `can_share` is masked by `model_copy`; the other fields are returned as serialised |

**Taint chain:** anonymous `GET /api/v3/assistant/info/{id}` → `public_endpoints` route (no auth dependency) → `public_execution` as default operator → `PublishedAssistantService.get_info` → `api/services/assistant.py::get_assistant_info` → `assistant.model_dump()` + `get_logo_share_link_async` (presigned URL naming the root account) → `resp_200` to the caller. The service function does contain permission checks (existence, `is_delete`, share grant, `check_business_action`), but they are evaluated for the operator supplied by `public_execution`, so they do not gate an anonymous caller.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable in the audited deployment** | the route is registered on the `public_endpoints` router mounted at `/api/v3`; the audited local 3.0.2 instance answered it without a credential, and the report records no configuration switch guarding it |
| G2 | **More than one caller shares the same serialiser** | the same `api/services/assistant.py::get_assistant_info` is used by the anonymous public route and by the logged-in / share-token detail path (`share_link` and `check_business_action` logic in `:289-343`). This is a code-level observation from the audit source; only the anonymous path was reproduced |
| G3 | **Decoupled from the execution layer** | triggering needs an anonymous HTTP GET — no login, no browser step, no LLM turn, no user interaction |
| G4 | **Shared code across deployments** | `public_execution` and the `AssistantInfo` model are shared code, so other 3.0.2 deployments are expected to expose the same route; verification was performed on one local deployment only |
| G5 | **Response masking is not a security boundary** | the handler masks `can_share` (one boolean) while the other fields are serialised from `assistant.model_dump()` |

## Reproduction

### Requirements

- Python 3.8+ and `pip install requests` (`rsa` is only used by the `register()` / `login()` helpers in `exp_common.py`, which this exploit does not call).

### Prerequisites

A local Bisheng 3.0.2 deployment answering on `http://127.0.0.1:7860` with `/health` returning `OK`, and at least one published application (`status=ONLINE`). The exploit sends no credentials, so no account is needed.

### Run the exploit

The repository includes `exp_v5_info_leak.py` and the shared `exp_common.py` helper — a real-payload reproduction that performs the anonymous request and evaluates four leak criteria. It issues read-only GET requests against the target.

```bash
# anonymous reproduction: 200 + prompt + model parameters + presigned logo URL naming rustfsadmin
python exp_v5_info_leak.py
```

`exp_common.py` provides the shared `banner`, `ensure_service`, `api_get` and `verdict` helpers used by the Bisheng exploit suite.

### Configuration

No environment variables are read. Two Python constants are edited in place:

| Constant | Default | Meaning |
|---|---|---|
| `BASE` (in `exp_common.py`) | `http://127.0.0.1:7860` | Bisheng base URL |
| `ASSISTANT_ID` (in `exp_v5_info_leak.py`) | `0f95440431774f24a978a19eaaccda74` | id of the published assistant to query (`guest_exec_demo`, `user_id=1`); instance-specific, replace it with any published application id of the instance under test |

### Real-payload target

1. `http://127.0.0.1:7860/api/v3/assistant/info/0f95440431774f24a978a19eaaccda74` — the published assistant `guest_exec_demo` of the audited instance, requested without an `Authorization` header.

The payload effect is the vulnerability itself: **anonymous retrieval of the application prompt and model configuration, plus a presigned URL that names the RustFS root signing account**.

### Expected output (excerpt)

The block below is the audit terminal output, **translated to English and abridged**; the original Chinese transcript is the screenshot `screenshots/03-exp-execution-anonymous-200-system-prompt-model-params-root-ak.png`. It is not an independent run of the current English script.

```
========================================================================
Bisheng 3.0.2 vulnerability #5: anonymous information disclosure (system prompt + model parameters + RustFS root AK)
========================================================================
Location: GET /api/v3/assistant/info/{id} (public_endpoints/api/endpoints/assistant.py:22)
[1] anonymous request /api/v3/assistant/info/0f95440431774f24a978a19eaaccda74 -> HTTP 200
    id=0f95440431774f24a978a19eaaccda74 name='guest_exec_demo' user_id=1 model_name=1 temperature=1.0 max_token=32000
    system_prompt: ''
    prompt: 'You are a demo assistant for guest access testing.'
    logo: /bisheng/bisheng/logo.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=rustfsadmin%2F20261120%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Expires=604800...
[!] full presigned URL:  /bisheng/bisheng/logo.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=rustfsadmin...

[verdict]
  anonymous access to /api/v3/assistant/info returns 200 : True (PASS)
  system prompt leaked (system_prompt/prompt) : True (PASS)
  model parameters leaked (model_name/temperature/max_token) : True (PASS)
  logo presigned URL exposes the RustFS root AK (rustfsadmin) : True (PASS)

[EXP] bisheng vulnerability reproduction: EXP_SUCCESS=True
```

The four checks are the script's own and are not all of one kind: `anonymous access ... returns 200` is a **status-code** check, `system prompt leaked (system_prompt/prompt)` and `model parameters leaked (model_name/temperature/max_token)` are **field-presence** checks (`"system_prompt" in info or "prompt" in info`, and the three model keys), and `logo presigned URL exposes the RustFS root AK (rustfsadmin)` is a **string match** on `X-Amz-Credential=rustfsadmin` in the URL. None of them tests the non-emptiness of the values. The label `root AK` is the script's wording for the access-key **ID**; no secret key is involved.

### Manual curl reproduction

```bash
# 1) anonymous call: no Authorization header, no cookie
curl -s http://127.0.0.1:7860/api/v3/assistant/info/0f95440431774f24a978a19eaaccda74
# 2) pull the returned fields out of the response
curl -s http://127.0.0.1:7860/api/v3/assistant/info/0f95440431774f24a978a19eaaccda74 \
  | python -c "import sys,json;d=json.load(sys.stdin)['data'];print(d['prompt']);print(d['model_name'],d['temperature'],d['max_token']);print(d['logo'])"
# 3) the presigned logo URL names the signing account (access-key ID)
curl -s http://127.0.0.1:7860/api/v3/assistant/info/0f95440431774f24a978a19eaaccda74 \
  | grep -o 'X-Amz-Credential=[^&]*'
```

## Real-target verification (authentic payload)

Against the local Bisheng 3.0.2 instance (`127.0.0.1:7860`) the anonymous request returned **HTTP 200** with the application record. What the terminal transcript actually shows: `id=0f95440431774f24a978a19eaaccda74`, `name='guest_exec_demo'`, `user_id=1`, `model_name=1`, `temperature=1.0`, `max_token=32000`, `system_prompt` present as an **empty string**, `prompt='You are a demo assistant for guest access testing.'`, and the `logo` presigned URL. `tool_list` / `flow_list` / `knowledge_list` come from the serialiser described in the source analysis; the script does not print them, so they are not claimed as measured output.

The `logo` value was a RustFS presigned URL rather than a plain path — `/bisheng/bisheng/logo.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=rustfsadmin%2F20261120%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Expires=604800&...&X-Amz-Signature=...`. It names the root access-key **ID** and carries a seven-day signature; the secret access key is not part of a presigned URL and was not obtained.

Verdict from the audited reproduction run: anonymous `200` **True**, prompt/`system_prompt` field present **True**, model-parameter fields present **True**, `rustfsadmin` named in the presigned URL **True** — 4/4 PASS, `EXP_SUCCESS=True` — **VULNERABLE** (anonymous configuration disclosure).

## Remediation

**P0 — Authenticate and minimise the response (primary fix).**  
Take `get_assistant_info` off the anonymous `public_endpoints` router, or attach the normal authentication dependency to `public_endpoints/api/endpoints/assistant.py`, and stop resolving the anonymous call through `public_execution` as the default operator. Replace the `AssistantInfo(**assistant.model_dump(), ...)` serialisation with a minimal public view (name, description, icon) that does not carry `system_prompt`, `prompt`, `model_name`, `temperature` or `max_token`.

**P1 — Least-privilege object storage (preventive).**  
Issue logo share links from a dedicated sub-account that can only read the served bucket, with a short expiry, instead of signing with the RustFS root account. Because this finding discloses the key **ID** and a signature rather than the secret access key, exposure of the key material itself is not established; rotating the root credential remains a sensible precaution if the instance was reachable, or expose logos through a CDN/service that does not hand out registry credentials.

**P2 — Defence in depth.**  
Replace the field-by-field masking with a response-model allow-list so new columns cannot leak by default, audit the other `public_endpoints` routes for the same `model_dump()` pattern, and add a regression test asserting that an anonymous GET of `/api/v3/assistant/info/{id}` cannot observe the sensitive fields.

**Workaround for operators today.**  
Do not expose `/api/v3` assistant endpoints to untrusted networks; front Bisheng with an authenticating reverse proxy that requires a session for `/api/v3/assistant/info/{id}`, and strip `system_prompt` / model parameters from assistant detail replies at the proxy until a fixed release is available.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source: the `/info/{assistant_id}` route on `public_endpoints` declares no auth dependency and calls `public_execution` (`assistant.py:22-32`) | Verified (source screenshot) |
| 2 | Sink source: `get_assistant_info` builds `AssistantInfo(**assistant.model_dump(), ...)` and rewrites `logo` through the presign helper (`api/services/assistant.py:289-343`) | Screenshot shows lines 289-313 (existence / `is_delete` / `share_link` / `check_business_action`); the `logo` assignment and the `return` statement come from the report body, which shows no line numbers |
| 3 | `exp_v5_info_leak.py` execution: anonymous `GET /api/v3/assistant/info/{id}` | Verified |
| 4 | Measured output: `system_prompt` present but empty; `prompt` non-empty; `model_name` / `temperature` / `max_token` returned | Verified |
| 5 | Measured output: `logo` is a presigned URL naming `rustfsadmin` with `X-Amz-Expires=604800`; no secret access key contained | Verified |
| 6 | Verdict: 4/4 script-defined checks `True` (status code, two field-presence checks, one string match), `EXP_SUCCESS=True` | Verified |
| 7 | `tool_list` / `flow_list` / `knowledge_list` carried by the serialiser | Source analysis only (not printed by the script) |

Screenshots referenced in the audit report are stored under `screenshots/`.

- `01-sink-assistant-info-endpoint-no-auth-public-api.png`
- `02-sink-get-assistant-info-returns-full-config-and-logo-presign.png`
- `03-exp-execution-anonymous-200-system-prompt-model-params-root-ak.png`

The screenshots were captured during the audit, before the code strings were translated to English. No independent raw run log (TXT) was supplied with the audit material, and none is claimed here: the terminal screenshot is the record of the run, and the transcript above is its **translated and abridged** rendering.

## Disclosure

The audit report records the testing against a locally deployed Bisheng 3.0.2 instance answering on `127.0.0.1:7860`, with `guest_exec_demo` as the published application used for the request. The reproduction itself sends read-only GET requests and records what the response returns.

The report is prepared for the dataelement/bisheng private security advisory form (`Security and quality → Advisories → Report a vulnerability`); submissions of that form are visible to the repository maintainers, and a CVE id can be requested by the maintainers when the advisory is published. No CVE id has been assigned at the time of writing. The report is prepared in line with the project's `SECURITY.md`: private reporting (the vulnerability is not reported through public issues, discussions or pull requests), the tested version stated, the known mitigation included, and coordination inside the project's 90-day disclosure window. The reproduction material has not yet been handed to the maintainers; it is kept by the reporter for private sharing with the advisory submission.

| Date | Event |
|---|---|
| Not recorded | Code audit; anonymous access reproduced against a local Bisheng 3.0.2 instance (`:7860`) |
| 2026-12 (advisory draft; submission date to be recorded when filed) | Advisory drafted at this repository, prepared for the dataelement/bisheng security advisory form |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Reproduction material (this repository) — https://github.com/taalsa/Bisheng-anonymous-assistant-config-disclosure
- Bisheng (dataelement) repository — https://github.com/dataelement/bisheng
- Report a vulnerability (private security advisory form) — https://github.com/dataelement/bisheng/security/advisories/new
- Backend sources (`public_endpoints/api/endpoints/assistant.py`, `api/services/assistant.py`, `common/services/base.py`) — https://github.com/dataelement/bisheng/tree/main/src/backend/bisheng
- CWE-200 — https://cwe.mitre.org/data/definitions/200.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document
- CVSS v4.0 — https://www.first.org/cvss/v4-0/

## Repository

- **Name:** `Bisheng-anonymous-assistant-config-disclosure`
- **URL:** https://github.com/taalsa/Bisheng-anonymous-assistant-config-disclosure
- **About (GitHub description, 271 characters):** Bisheng 3.0.2 returns the assistant record (system_prompt, prompt, model_name, temperature, max_token) to an anonymous GET /api/v3/assistant/info/{id}, and the logo field is a RustFS presigned URL naming the root signing account rustfsadmin with a 7-day expiry (CWE-200).

## License

This repository contains vulnerability research and reproduction material for Bisheng 3.0.2's anonymous assistant information disclosure. It is intended for defensive security, auditing, and educational use only.
