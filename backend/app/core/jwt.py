from datetime import datetime, timedelta, timezone
from typing import Dict, Any, Optional
import jwt
from fastapi import HTTPException, status
from app.core.config import settings
from app.core.logging import logger

class JWTService:
    """Encapsulates creation, decoding, and cryptographic validation of JWT access tokens."""

    # Set of revoked token identifiers (jti) or raw tokens for immediate revocation
    _revoked_tokens: set[str] = set()

    @classmethod
    def revoke_token(cls, token: str) -> None:
        """Adds a token to the revoked token blacklist."""
        if token:
            cls._revoked_tokens.add(token)

    @classmethod
    def is_token_revoked(cls, token: str) -> bool:
        """Checks if a token has been explicitly revoked."""
        return token in cls._revoked_tokens

    @staticmethod
    def create_access_token(
        subject: str,
        claims: Optional[Dict[str, Any]] = None,
        expires_delta: Optional[timedelta] = None
    ) -> str:
        """Creates a signed JWT with standard subject, issued_at, and expiration claims."""
        now = datetime.now(timezone.utc)
        if expires_delta:
            expire = now + expires_delta
        else:
            expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

        payload: Dict[str, Any] = {
            "sub": str(subject),
            "iat": int(now.timestamp()),
            "exp": int(expire.timestamp()),
            "type": "access_token"
        }
        if claims:
            # Prevent overriding standard RFC 7519 registered claims
            for k, v in claims.items():
                if k not in ["sub", "iat", "exp"]:
                    payload[k] = v

        encoded_jwt = jwt.encode(
            payload,
            settings.JWT_SECRET_KEY,
            algorithm=settings.JWT_ALGORITHM
        )
        return encoded_jwt

    @staticmethod
    def decode_access_token(token: str) -> Dict[str, Any]:
        """
        Decodes and validates a JWT token signature and expiration.
        Raises HTTPException(401) on invalid or expired token.
        """
        if JWTService.is_token_revoked(token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication token has been revoked. Please log in again.",
                headers={"WWW-Authenticate": "Bearer"}
            )
        try:
            payload = jwt.decode(
                token,
                settings.JWT_SECRET_KEY,
                algorithms=[settings.JWT_ALGORITHM]
            )
            return payload
        except jwt.ExpiredSignatureError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication token has expired. Please log in again.",
                headers={"WWW-Authenticate": "Bearer"}
            )
        except jwt.PyJWTError as e:
            logger.warning(f"JWT signature verification failed: {e}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials or invalid token signature.",
                headers={"WWW-Authenticate": "Bearer"}
            )
