# OWASP Top 10 laboratory assessments

Ten focused control assessments mapped to the OWASP Top 10:2025. The implementation is a set of small Python controls with positive and negative assertions over synthetic inputs. The suites run in-process, including an isolated SQLite database for the query case. [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction/)

## Install and run

Use Python 3.9 or newer. From the repository root, run the standard-library suite. It installs no dependencies and requires no network access.

```sh
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s tests -v -k a05
```

`owasp_lab/controls.py` implements the controls. `tests/test_controls.py` describes the fixture behavior and assertions. The [verification transcript](evidence/test-run.txt) records the ten controls and their documentation traceability check.

## Assessment matrix

| OWASP category | Controlled assessment | Recommendation and limit |
| --- | --- | --- |
| A01 Broken Access Control | Check matching identity and owner, a different identity and an empty identity. | Enforce ownership where the object is accessed. Repeat across alternate flows and tenant boundaries. |
| A02 Security Misconfiguration | Check the configured HTML MIME-sniffing and framing controls. | Apply configuration centrally and sample deployed responses. The fixture checks header values in Python. |
| A03 Software Supply Chain Failures | Compare fixture artifact bytes against an approved SHA-256 digest and reject changed bytes. | Obtain expected digests through authenticated provenance and verify in the build. A local hash match alone does not establish origin. |
| A04 Cryptographic Failures | Require trusted HTTPS metadata before allowing a private response. | Confirm TLS termination and proxy trust in deployment. This case accepts a scheme label and does not evaluate encryption. |
| A05 Injection | Exercise SQLite parameter binding with a normal title containing an apostrophe. | Bind data values and constrain any dynamic identifiers. This covers one query. |
| A06 Insecure Design | Enforce a guest count invariant at minimum and maximum values. | Validate business constraints at the decision point and under concurrency. The model has no booking state. |
| A07 Authentication Failures | Validate session expiry and revocation, including the exact expiry boundary. | Enforce server-side expiry and invalidation. Credential issuance and identity proofing are outside scope. |
| A08 Software or Data Integrity Failures | Check an HMAC over message bytes and reject a changed message. | Verify authenticity before trusting input. Address key management and replay separately. |
| A09 Security Logging and Alerting Failures | Verify an audit event and a critical alert with minimal structured fields. | Confirm ingestion, alert routing and response on the deployed system. The lab substitutes in-memory sinks. |
| A10 Mishandling of Exceptional Conditions | Inject a catalog dependency error and verify a generic HTTP-style 503. | Keep internal exception detail in private diagnostics. Test rollback and recovery when state is involved. |

## Interview preparation

Choose one row and explain the boundary, the expected behavior, the negative case and the gap between the lab and a deployed application. For A03 and A08, contrast a pinned digest from a trusted source with a keyed integrity check over a message. For A06, explain how a per-request limit could hold while a multi-request workflow violates the business rule.

## Local verification and provenance

AI-assisted implementation, documentation and execution on macOS with Python 3.9.6 on December 9, 2026. All ten local controls passed their fixture assertions. The matrix demonstrates selected controls within each category. Peter Olaitan's independent reproduction and review are pending.

## Upgrade verification

The [assessment records](assessments/control-review.md) map each case to a root cause, potential business impact, an observed fixture behavior and mitigation. Every record names a matching executable regression. The impact scenarios remain hypothetical.

```sh
python3 -m unittest discover -s tests -v
```

```mermaid
flowchart LR
    A[Synthetic records and local resources] --> B[Ten targeted controls] --> C[Positive and negative assertions] --> D[Assessment records and transcript]
```

[Current test transcript](evidence/test-run.txt)
