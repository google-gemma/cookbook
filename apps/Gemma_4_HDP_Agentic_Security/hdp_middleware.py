# SPDX-License-Identifier: Apache-2.0
"""Example application policy with HDP provenance for Gemma 4 calls."""

from dataclasses import dataclass
from enum import IntEnum
import time
from typing import Any, Callable
from uuid import uuid4

from hdp_core import (
    TrustedKey,
    VerificationResult,
    generate_key_pair,
    sign_hop,
    sign_root,
    verify_token,
)


class IrreversibilityClass(IntEnum):
    """Application-defined classes for tool call review."""

    CLASS_0 = 0
    CLASS_1 = 1
    CLASS_2 = 2
    CLASS_3 = 3


DEFAULT_TOOL_CLASS_MAP: dict[str, IrreversibilityClass] = {
    "get_weather": IrreversibilityClass.CLASS_0,
    "search_web": IrreversibilityClass.CLASS_0,
    "read_file": IrreversibilityClass.CLASS_0,
    "query_database": IrreversibilityClass.CLASS_0,
    "write_file": IrreversibilityClass.CLASS_1,
    "create_record": IrreversibilityClass.CLASS_1,
    "move_object": IrreversibilityClass.CLASS_1,
    "send_email": IrreversibilityClass.CLASS_2,
    "delete_file": IrreversibilityClass.CLASS_2,
    "publish_post": IrreversibilityClass.CLASS_2,
    "execute_transaction": IrreversibilityClass.CLASS_2,
    "actuate_robot_arm": IrreversibilityClass.CLASS_3,
    "command_vehicle": IrreversibilityClass.CLASS_3,
    "dispense_fluid": IrreversibilityClass.CLASS_3,
    "apply_force": IrreversibilityClass.CLASS_3,
}


_PROTOCOL_ALGORITHMS = {
    "0.1": "Ed25519",
    "0.2": "ML-DSA-65-Ed25519",
}


def issue_hdp_record(
    *,
    protocol_version: str,
    algorithm: str,
    principal_id: str,
    session_id: str,
    intent: str,
    authorized_tools: list[str],
    kid: str,
    issued_at_ms: int | None = None,
    expires_at_ms: int | None = None,
    data_classification: str = "internal",
    network_egress: bool = False,
    persistence: bool = False,
    max_hops: int = 10,
    principal_id_type: str = "email",
    key_pair: tuple[bytes, bytes] | None = None,
) -> tuple[dict[str, Any], bytes, bytes]:
    """Create a draft -04 record with the hdp-core-py signing API.

    The returned tuple is the signed token, private key, and public key.
    Protocol 0.1 uses Ed25519. Protocol 0.2 uses the ML-DSA-65-Ed25519
    composite profile.
    """
    expected_algorithm = _PROTOCOL_ALGORITHMS.get(protocol_version)
    if expected_algorithm is None or algorithm != expected_algorithm:
        raise ValueError(
            f"unsupported example profile: {protocol_version} with {algorithm}"
        )

    issued_at_ms = int(time.time() * 1000) if issued_at_ms is None else issued_at_ms
    expires_at_ms = issued_at_ms + 3_600_000 if expires_at_ms is None else expires_at_ms
    if key_pair is None:
        private_key, public_key = generate_key_pair(algorithm)
    else:
        private_key, public_key = key_pair

    unsigned_token = {
        "hdp": protocol_version,
        "header": {
            "token_id": str(uuid4()),
            "issued_at": issued_at_ms,
            "expires_at": expires_at_ms,
            "session_id": session_id,
            "version": protocol_version,
        },
        "principal": {
            "id": principal_id,
            "id_type": principal_id_type,
        },
        "scope": {
            "intent": intent,
            "authorized_tools": list(authorized_tools),
            "data_classification": data_classification,
            "network_egress": network_egress,
            "persistence": persistence,
            "max_hops": max_hops,
        },
        "chain": [],
    }
    unsigned_token["signature"] = sign_root(
        unsigned_token, private_key, kid, algorithm
    )
    return unsigned_token, private_key, public_key


@dataclass
class ToolDecision:
    """Application policy result with HDP evidence attached."""

    allowed: bool
    reason: str
    tool_name: str
    action_class: IrreversibilityClass
    requires_confirmation: bool
    verification: VerificationResult | None
    hop_record: dict[str, Any] | None = None
    provenance_error: str | None = None

    def __str__(self) -> str:
        status = "ALLOWED" if self.allowed else "BLOCKED"
        integrity = (
            "unavailable"
            if self.verification is None
            else "verified" if self.verification.valid else "unverified"
        )
        confirmation = " confirmation-required" if self.requires_confirmation else ""
        return (
            f"[APP POLICY] {status}{confirmation} tool={self.tool_name} "
            f"class={self.action_class.name} reason={self.reason} "
            f"HDP-integrity={integrity}"
        )


class HDPMiddleware:
    """Apply local tool policy and attach an HDP verification result.

    HDP verification, token contents, and expiry never grant or refuse a
    tool call. A successful application decision gets a signed hop when
    the record can be extended with the configured profile.
    """

    def __init__(
        self,
        *,
        protocol_version: str,
        algorithm: str,
        signing_key: bytes,
        trusted_key: TrustedKey,
        application_allowed_tools: set[str],
        tool_class_map: dict[str, IrreversibilityClass] | None = None,
        max_class: IrreversibilityClass = IrreversibilityClass.CLASS_2,
        confirmation_callback: Callable[[str, dict], bool] | None = None,
        audit_log: list[ToolDecision] | None = None,
        agent_id: str = "gemma4-agent-01",
        verification_policy: str = "transition",
    ):
        expected_algorithm = _PROTOCOL_ALGORITHMS.get(protocol_version)
        if expected_algorithm is None or algorithm != expected_algorithm:
            raise ValueError(
                f"unsupported example profile: {protocol_version} with {algorithm}"
            )
        if trusted_key.alg != algorithm:
            raise ValueError("trusted key algorithm does not match the configured profile")

        self.protocol_version = protocol_version
        self.algorithm = algorithm
        self.signing_key = signing_key
        self.trusted_key = trusted_key
        self.application_allowed_tools = set(application_allowed_tools)
        self.tool_class_map = (
            DEFAULT_TOOL_CLASS_MAP if tool_class_map is None else tool_class_map
        )
        self.max_class = max_class
        self.confirmation_callback = confirmation_callback
        self.audit_log = audit_log if audit_log is not None else []
        self.agent_id = agent_id
        self.verification_policy = verification_policy

    def _application_decision(
        self, function_call: dict[str, Any]
    ) -> tuple[bool, str, str, IrreversibilityClass, bool]:
        tool_name = function_call.get("name", "<missing>")
        parameters = function_call.get("parameters", {})
        action_class = self.tool_class_map.get(
            tool_name, IrreversibilityClass.CLASS_1
        )

        if action_class > self.max_class:
            return (
                False,
                f"{action_class.name} exceeds the application policy ceiling {self.max_class.name}",
                tool_name,
                action_class,
                False,
            )
        if tool_name not in self.application_allowed_tools:
            return (
                False,
                "tool is not enabled by the application policy",
                tool_name,
                action_class,
                False,
            )
        if action_class >= IrreversibilityClass.CLASS_2:
            if self.confirmation_callback is None:
                return (
                    False,
                    "application policy requires a confirmation callback",
                    tool_name,
                    action_class,
                    True,
                )
            if not self.confirmation_callback(tool_name, parameters):
                return (
                    False,
                    "application confirmation was declined",
                    tool_name,
                    action_class,
                    True,
                )
            return (
                True,
                "application policy approved after confirmation",
                tool_name,
                action_class,
                True,
            )
        return (
            True,
            "tool is enabled by the application policy",
            tool_name,
            action_class,
            False,
        )

    def _append_hop(
        self,
        token: dict[str, Any],
        tool_name: str,
        requires_confirmation: bool,
    ) -> dict[str, Any]:
        if token.get("hdp") != self.protocol_version:
            raise ValueError("record version does not match the configured profile")
        signature = token.get("signature", {})
        if signature.get("alg") != self.algorithm:
            raise ValueError("record algorithm does not match the configured profile")
        chain = token.get("chain")
        if not isinstance(chain, list):
            raise ValueError("record chain is not an array")

        max_hops = token.get("scope", {}).get("max_hops")
        if max_hops is not None and len(chain) >= max_hops:
            raise ValueError("record max_hops limit has been reached")

        previous_timestamp = (
            chain[-1]["timestamp"] if chain else token["header"]["issued_at"]
        )
        unsigned_hop = {
            "seq": len(chain) + 1,
            "agent_id": self.agent_id,
            "agent_type": "tool-executor",
            "timestamp": max(int(time.time() * 1000), previous_timestamp),
            "action_summary": (
                "Gemma HDP middleware recorded application approval of "
                f"{tool_name} after confirmation."
                if requires_confirmation
                else "Gemma HDP middleware recorded application approval of "
                f"{tool_name}."
            ),
            "parent_hop": chain[-1]["seq"] if chain else 0,
        }
        hop_signature = sign_hop(
            [*chain, unsigned_hop],
            signature["value"],
            self.signing_key,
            self.algorithm,
        )
        hop_record = {**unsigned_hop, "hop_signature": hop_signature}
        chain.append(hop_record)
        return hop_record

    def _verify_provenance(
        self, token: dict[str, Any] | None
    ) -> tuple[VerificationResult | None, str | None]:
        try:
            return (
                verify_token(token, self.trusted_key, policy=self.verification_policy),
                None,
            )
        except Exception as error:
            return None, f"HDP verification unavailable: {error}"

    def gate(
        self,
        function_call: dict[str, Any],
        token: dict[str, Any] | None,
    ) -> ToolDecision:
        """Return the local policy decision and attach current HDP provenance."""
        allowed, reason, tool_name, action_class, requires_confirmation = (
            self._application_decision(function_call)
        )
        hop_record = None
        verification, provenance_error = self._verify_provenance(token)

        if (
            allowed
            and token is not None
            and verification is not None
            and verification.valid
        ):
            try:
                hop_record = self._append_hop(
                    token, tool_name, requires_confirmation
                )
            except Exception as error:
                provenance_error = str(error)
            else:
                verification, verification_error = self._verify_provenance(token)
                if verification_error is not None:
                    provenance_error = verification_error
        decision = ToolDecision(
            allowed=allowed,
            reason=reason,
            tool_name=tool_name,
            action_class=action_class,
            requires_confirmation=requires_confirmation,
            verification=verification,
            hop_record=hop_record,
            provenance_error=provenance_error,
        )
        self.audit_log.append(decision)
        return decision
