"""
Utility functions for validating JSON Web Tokens (JWT) using a JSON Web Key (JWK).

The module focuses on signature verification and basic claim checks (exp, aud, iss). It
raises custom exceptions to make error handling explicit for callers.

Dependencies
------------
- PyJWT (``pip install PyJWT``)
- cryptography (installed as a dependency of PyJWT)

Example usage
-------------
>>> from jwt_utils import verify_jwt_with_jwk
>>> jwk = {
...     "kty": "RSA",
...     "e": "AQAB",
...     "n": "...",
... }
>>> token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
>>> payload = verify_jwt_with_jwk(jwk, token, audience="my-audience", issuer="https://issuer.example.com")
>>> print(payload)
{'sub': '1234567890', 'name': 'John Doe', 'iat': 1516239022}
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import jwt
from jwt import PyJWKClient, PyJWTError
from jwt.exceptions import InvalidSignatureError as _PyJWTInvalidSignatureError

__all__ = [
    "InvalidSignatureError",
    "InvalidTokenError",
    "verify_jwt_with_jwk",
]


class InvalidSignatureError(RuntimeError):
    """Raised when the JWT signature does not match the provided JWK."""

    def __init__(self, message: str = "Invalid JWT signature.") -> None:
        super().__init__(message)


class InvalidTokenError(RuntimeError):
    """Raised for any other token validation error (e.g., expired, audience mismatch)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)


def _load_public_key_from_jwk(jwk: Dict[str, Any]) -> Any:
    """Return a public key object usable by PyJWT.

    Parameters
    ----------
    jwk:
        A dictionary representing a JWK. The function supports RSA keys (kty="RSA").

    Returns
    -------
    Any
        A public key object (e.g., ``RSAPublicKey``) that can be passed to ``jwt.decode``.

    Raises
    ------
    ValueError
        If the JWK is missing required fields or uses an unsupported key type.
    """
    if jwk.get("kty") != "RSA":
        raise ValueError("Only RSA JWKs are supported in this utility.")

    # PyJWT can load the key directly from the JWK dict
    try:
        return jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
    except Exception as exc:  # pragma: no cover - defensive
        raise ValueError(f"Failed to load RSA key from JWK: {exc}") from exc


def verify_jwt_with_jwk(
    jwk: Dict[str, Any] | str,
    token: str,
    audience: Optional[str] = None,
    issuer: Optional[str] = None,
    leeway: int = 0,
) -> Dict[str, Any]:
    """Verify a JWT against a JWK and return its payload.

    The function performs the following steps:

    1. Load the public key from the provided JWK.
    2. Decode the token using ``jwt.decode`` with the key and the RS256 algorithm.
    3. Validate standard claims: ``exp`` (expiration), ``aud`` (audience), and ``iss`` (issuer).

    Parameters
    ----------
    jwk:
        The JWK as a dictionary or JSON string.
    token:
        The JWT string to validate.
    audience:
        Optional expected audience claim.
    issuer:
        Optional expected issuer claim.
    leeway:
        Optional leeway in seconds for time‑based claim validation.

    Returns
    -------
    Dict[str, Any]
        The decoded JWT payload.

    Raises
    ------
    InvalidSignatureError
        If the token signature does not match the JWK.
    InvalidTokenError
        For any other validation failure (expired, audience/issuer mismatch, etc.).
    """

    # Normalise JWK input
    if isinstance(jwk, str):
        try:
            jwk_dict = json.loads(jwk)
        except json.JSONDecodeError as exc:  # pragma: no cover - defensive
            raise ValueError("JWK string is not valid JSON.") from exc
    else:
        jwk_dict = jwk

    # Load the public key
    try:
        public_key = _load_public_key_from_jwk(jwk_dict)
    except ValueError as exc:  # pragma: no cover - defensive
        raise InvalidTokenError(str(exc)) from exc

    # Prepare options for jwt.decode
    options = {
        "verify_signature": True,
        "verify_exp": True,
        "verify_aud": audience is not None,
        "verify_iss": issuer is not None,
    }

    try:
        payload = jwt.decode(
            token,
            key=public_key,
            algorithms=["RS256"],
            audience=audience,
            issuer=issuer,
            leeway=leeway,
            options=options,
        )
    except _PyJWTInvalidSignatureError as exc:
        raise InvalidSignatureError("JWT signature verification failed.") from exc
    except PyJWTError as exc:  # pragma: no cover - covers all other PyJWT errors
        raise InvalidTokenError(f"JWT validation error: {exc}") from exc

    return payload
