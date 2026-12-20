"""External verifier for TrustChain responses.

This module provides verification-only functionality for third parties
who want to verify signed responses without signing capability.
"""

import base64
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Union

try:
    from trustchain import signatures as suites

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

from .signer import SignedResponse, Signer, _verify_response


@dataclass
class VerificationResult:
    """Result of signature verification."""

    valid: bool
    tool_id: str
    key_id: Optional[str] = None
    error: Optional[str] = None

    @property
    def is_verified(self) -> bool:
        return self.valid


class TrustChainVerifier:
    """Verify TrustChain signatures without signing capability.

    Use this when you need to verify responses from another system
    but don't need to sign responses yourself.

    Example:
        # Get public key from the signing system
        public_key = signing_system.export_public_key()

        # Create verifier
        verifier = TrustChainVerifier(public_key)

        # Verify responses
        result = verifier.verify(signed_response)
        if result.valid:
            print("Response is authentic!")
    """

    def __init__(
        self,
        public_key: str,
        key_id: Optional[str] = None,
        max_age_seconds: Optional[int] = 300,
        max_future_skew_seconds: int = 30,
        *,
        algorithm: Optional[str] = None,
    ):
        """Initialize verifier with public key.

        Args:
            public_key: Base64-encoded profile public key
            key_id: Optional key identifier for logging
            max_age_seconds: Reject responses older than this age. Use None to disable.
            max_future_skew_seconds: Allowed future clock skew for timestamps.
        """
        if not HAS_CRYPTOGRAPHY:
            raise ValueError("cryptography library required for verification")

        self._public_key_b64 = public_key
        self._key_id = key_id
        self._max_age_seconds = max_age_seconds
        self._max_future_skew_seconds = max_future_skew_seconds

        try:
            public_bytes = base64.b64decode(public_key, validate=True)
            self._public_key = suites.public_key(public_bytes, expected=algorithm)
        except Exception as e:
            raise ValueError(f"Invalid public key: {e}")

    def verify(
        self, response: Union[SignedResponse, Dict[str, Any]]
    ) -> VerificationResult:
        """Verify a signed response.

        Args:
            response: SignedResponse or dict with signature data

        Returns:
            VerificationResult with valid=True if signature is authentic
        """
        # Convert dict to SignedResponse if needed
        if isinstance(response, dict):
            try:
                response = SignedResponse(**response)
            except Exception as e:
                return VerificationResult(
                    valid=False,
                    tool_id="unknown",
                    key_id=self._key_id,
                    error=f"Invalid response format: {e}",
                )

        try:
            now = time.time()
            if self._max_age_seconds is not None:
                if response.timestamp > now + self._max_future_skew_seconds:
                    raise ValueError("Response timestamp is in the future")
                if now - response.timestamp > self._max_age_seconds:
                    raise ValueError("Response timestamp is too old")

            _verify_response(self._public_key, response)
            return VerificationResult(
                valid=True, tool_id=response.tool_id, key_id=self._key_id
            )
        except Exception as e:
            return VerificationResult(
                valid=False,
                tool_id=response.tool_id,
                key_id=self._key_id,
                error=f"Verification failed: {e}",
            )

    def get_public_key(self) -> str:
        """Get the public key being used for verification."""
        return self._public_key_b64

    @classmethod
    def from_key_file(cls, filepath: str) -> "TrustChainVerifier":
        """Create verifier from exported key file.

        Args:
            filepath: Path to JSON key file (from TrustChain.save_keys())

        Returns:
            TrustChainVerifier instance
        """
        with open(filepath) as f:
            key_data = json.load(f)

        if key_data.get("type") == "fallback":
            raise ValueError("Cannot verify fallback signatures externally")

        signer = Signer.from_keys(key_data)
        return cls(
            signer.get_public_key(), key_id=signer.key_id, algorithm=signer.algorithm
        )
