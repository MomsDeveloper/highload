"""Utility for verifying JWTs signed with JWKs.

This module provides a single public function :func:`verify_jwt_with_jwk` that
verifies a JWT token using a JWK set. It handles key selection based on the
`kid` header, supports RSA and EC keys, and returns the decoded payload.

The function raises :class:`InvalidJWKSignature` when the signature cannot be
verified.

Example usage::

    from utils.jwk_verifier import verify_jwt_with_jwk
    payload = verify_jwt_with_jwk(token, jwk_set)

The module depends on the `PyJWT` library (``pip install PyJWT``).
"""

from __future__ import annotations

from typing import Any, Dict

import jwt
from jwt import PyJWKClient, InvalidSignatureError, PyJWTError

__all__ = ["verify_jwt_with_jwk", "InvalidJWKSignature"]


class InvalidJWKSignature(Exception):
    """Raised when a JWT token cannot be verified with the provided JWK set."""

    def __init__(self, message: str = "Invalid JWK token signature") -> None:
        super().__init__(message)


def _get_kid_from_token(token: str) -> str:
    """Return the ``kid`` value from the JWT header.

    The function decodes the header without verifying the signature to
    extract the ``kid``. If the header is malformed or the ``kid`` is missing,
    a :class:`InvalidJWKSignature` exception is raised.
    """
    try:
        unverified_header = jwt.get_unverified_header(token)
    except PyJWTError as exc:
        raise InvalidJWKSignature("Failed to decode JWT header") from exc

    kid = unverified_header.get("kid")
    if not kid:
        raise InvalidJWKSignature("JWT header missing 'kid' claim")
    return kid


def _build_jwk_client(jwk_set: Dict[str, Any]) -> PyJWKClient:
    """Create a :class:`PyJWKClient` from a JWK set dictionary.

    The function expects the JWK set to be a dictionary that contains a
    ``keys`` list, as returned by typical JWKS endpoints.
    """
    # PyJWKClient expects a URL, but it also accepts a dict via the
    # ``client`` parameter. We create a dummy URL and override the client
    # attribute with our own JWK set.
    dummy_url = "https://example.com/.well-known/jwks.json"
    client = PyJWKClient(dummy_url)
    client._client = jwk_set  # type: ignore[attr-defined]
    return client


def verify_jwt_with_jwk(token: str, jwk_set: Dict[str, Any]) -> Dict[str, Any]:
    """Verify a JWT token using a JWK set.

    Parameters
    ----------
    token:
        The JWT token string.
    jwk_set:
        A dictionary representing the JWK set. It must contain a ``keys``
        list with JWK objects.

    Returns
    -------
    dict
        The decoded JWT payload.

    Raises
    ------
    InvalidJWKSignature
        If the token cannot be verified with the provided JWK set.
    """
    kid = _get_kid_from_token(token)

    # Build a client that can fetch the key by ``kid``.
    client = _build_jwk_client(jwk_set)

    try:
        signing_key = client.get_signing_key_from_jwt(token)
    except Exception as exc:  # pragma: no cover - defensive
        raise InvalidJWKSignature("Failed to retrieve signing key from JWK set") from exc

    try:
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=[signing_key.algorithm],
            options={"verify_signature": True, "verify_aud": False, "verify_exp": True},
        )
    except InvalidSignatureError as exc:
        raise InvalidJWKSignature("Signature verification failed") from exc
    except PyJWTError as exc:
        raise InvalidJWKSignature("JWT decoding error") from exc

    return payload
