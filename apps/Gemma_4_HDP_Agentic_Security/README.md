# Gemma 4 function calls with HDP

This example records human delegation provenance for Gemma 4 tool calls. It follows the [HDP Agentic Delegation Internet-Draft, revision -04](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/04/) and uses [`hdp-core-py`](https://pypi.org/project/hdp-core-py/) for token signing, hop signing, and offline verification.

## Protocol versions

| HDP version | Signature algorithm | Use in this example |
|---|---|---|
| `0.1` | Ed25519 | The protocol form from draft -03, unchanged in -04 |
| `0.2` | ML-DSA-65-Ed25519 | RFC 10073 composite of post-quantum ML-DSA-65 and Ed25519 |

The notebook issues the same human delegation as both versions. An auditor can verify each record offline with the issuer's public key and a local policy. Version 0.2 is included because audit records may be read years after issuance. Once classical signatures can be forged, a record signed with Ed25519 alone cannot be distinguished from a forgery. The 0.2 composite requires both signature components to verify.

An HDP token is a signed record, not an access decision. The example middleware uses the application's tool allowlist, action classes, class ceiling, and confirmation callback to allow, confirm, or block calls. It attaches the HDP verification result and any signed hop as provenance. Verification results and token fields do not grant or refuse calls.

## Quick start

Install the example dependencies, including the pinned Python package:

```bash
pip install transformers torch cryptography hdp-core-py==0.1.0
```

Issue and use both protocol versions:

```python
import time

from hdp_core import TrustedKey
from hdp_middleware import (
    DEFAULT_TOOL_CLASS_MAP,
    HDPMiddleware,
    IrreversibilityClass,
    issue_hdp_record,
)

delegation = {
    "principal_id": "alice@example.com",
    "session_id": "gemma4-session-01",
    "intent": "Check the weather and prepare a weekly email report.",
    "authorized_tools": ["get_weather", "send_email"],
}
issued_at_ms = int(time.time() * 1000)
expires_at_ms = issued_at_ms + 3_600_000

for version, algorithm, kid in (
    ("0.1", "Ed25519", "alice-ed25519"),
    ("0.2", "ML-DSA-65-Ed25519", "alice-composite"),
):
    token, private_key, public_key = issue_hdp_record(
        protocol_version=version,
        algorithm=algorithm,
        kid=kid,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        **delegation,
    )
    middleware = HDPMiddleware(
        protocol_version=version,
        algorithm=algorithm,
        signing_key=private_key,
        trusted_key=TrustedKey(algorithm, public_key, "active", kid),
        application_allowed_tools={"get_weather", "send_email"},
        tool_class_map=DEFAULT_TOOL_CLASS_MAP,
        max_class=IrreversibilityClass.CLASS_2,
        confirmation_callback=lambda tool, parameters: True,
    )
    decision = middleware.gate(
        {"name": "get_weather", "parameters": {"location": "Auckland"}},
        token,
    )
    print(version, algorithm, decision)
```

The confirmation callback above is a demonstration stub. Replace it with the application's confirmation flow. The private key is passed to the example middleware because it signs the recorded hops.

Version 0.2 tokens with one or more hops exceed the 8,192-byte HDP-Token header limit. Under draft -04 Section 8.2, carry a larger token as message content with `Content-Type: application/hdp-token+json`, or store it and send an `HDP-Token-Ref` reference.

## Application policy in the example

| Class | Example actions | Application behavior |
|---|---|---|
| 0 | Weather and read queries | Allow when named in the local tool allowlist |
| 1 | Reversible writes | Allow when named in the local tool allowlist |
| 2 | Email, deletion, and publishing | Require the application's confirmation callback when allowlisted |
| 3 | Physical actuation | Block when above the application's class ceiling |

The table describes this application's policy. The HDP scope records the principal's declared tools and intent for later review; it does not enforce the table.

## Files

| File | Description |
|---|---|
| `Gemma_4_HDP_Agentic_Security.ipynb` | Walkthrough for issuance, Gemma function calls, application policy, verification, and token sizes |
| `hdp_middleware.py` | Example record issuance and application middleware using `hdp-core-py` |

## HDP-P

The notebook retains a separate illustrative HDP-P extension payload for embodied deployments. HDP-P is a separate companion draft and the extension object is not part of the HDP -04 core token structure. See the [HDP-P companion reference](https://doi.org/10.5281/ZENODO.19332440).

## References

- [HDP Agentic Delegation Internet-Draft, revision -04](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/04/)
- [HDP source repository](https://github.com/Helixar-AI/HDP)
- [hdp-core-py on PyPI](https://pypi.org/project/hdp-core-py/)
- [HDP-P companion reference](https://doi.org/10.5281/ZENODO.19332440)
- [Helixar](https://helixar.ai)
