"""Utility functions for verifying JWTs signed with JWK keys.

The module provides a single public function `verify_jwk_token` that
verifies a JWT's signature using a supplied JWK. It raises a custom
exception `InvalidJWKSignatureError` when the signature cannot be
validated.

The implementation relies on the `PyJWT` library (``jwt``) which is
commonly used in Python projects for JWT handling.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import jwt
from jwt import PyJWKClient, InvalidSignatureError, DecodeError

__all__ = [
    "InvalidJWKSignatureError",
    "get_public_key_from_jwk",
    "verify_jwk_token",
]


class InvalidJWKSignatureError(Exception):
    """Raised when a JWT cannot be verified against a JWK.

    This exception is intentionally lightweight so that callers can
    catch it specifically without swallowing unrelated JWT errors.
    """

    def __init__(self, message: str = "Invalid JWK token signature") -> None:
        super().__init__(message)


def get_public_key_from_jwk(jwk: Dict[str, Any]) -> Any:
    """Return a public key object usable by :mod:`jwt`.

    Parameters
    ----------
    jwk:
        A dictionary representing a JWK. It must contain at least the
        ``kty`` (key type) and ``alg`` (algorithm) fields.

    Returns
    -------
    Any
        A key object that can be passed to :func:`jwt.decode`.

    Raises
    ------
    ValueError
        If the JWK is missing required fields or uses an unsupported
        key type.
    """

    # PyJWT can load a JWK directly via PyJWKClient, but that class
    # expects a URL.  For a single key we can use the lower‑level
    # ``jwt.algorithms.RSAAlgorithm`` or ``ECAlgorithm`` helpers.
    try:
        # ``jwt.algorithms.RSAAlgorithm.from_jwk`` expects a JSON string.
        jwk_json = json.dumps(jwk)
        key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk_json)
        return key
    except Exception as exc:  # pragma: no cover - defensive
        raise ValueError(f"Failed to load JWK: {exc}") from exc


def verify_jwk_token(token: str, jwk: Dict[str, Any]) -> Dict[str, Any]:
    """Verify a JWT's signature using a JWK.

    Parameters
    ----------
    token:
        The JWT string to verify.
    jwk:
        The JWK dictionary that contains the public key used to sign
        the token.

    Returns
    -------
    dict
        The decoded JWT payload if verification succeeds.

    Raises
    ------
    InvalidJWKSignatureError
        If the signature cannot be verified.
    jwt.PyJWTError
        For other JWT related errors (e.g., expired token, invalid
        claims).  These are re‑raised unchanged.
    """

    try:
        public_key = get_public_key_from_jwk(jwk)
        # ``jwt.decode`` will automatically verify the signature.
        payload = jwt.decode(
            token,
            key=public_key,
            algorithms=[jwk.get("alg", "RS256")],
            options={"verify_aud": False, "verify_iss": False},
        )
        return payload
    except InvalidSignatureError as exc:
        raise InvalidJWKSignatureError("Signature verification failed") from exc
    except DecodeError as exc:
        # This covers malformed tokens or unsupported algorithms.
        raise InvalidJWKSignatureError("Failed to decode token") from exc
    except Exception as exc:  # pragma: no cover - defensive
        # Re‑raise any other PyJWT errors unchanged.
        raise
