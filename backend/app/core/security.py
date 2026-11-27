import re
from typing import Optional
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from app.core.config import settings

# Initialize Argon2id password hasher with secure defaults
_ph = PasswordHasher(
    time_cost=2,        # 2 iterations
    memory_cost=65536,  # 64 MB
    parallelism=2,      # 2 parallel threads
    hash_len=32,
    salt_len=16
)

class PasswordSecurity:
    """Argon2id-based secure password hashing, verification, and policy enforcement."""

    @staticmethod
    def hash_password(plain_password: str) -> str:
        """Hashes a plaintext password using Argon2id."""
        return _ph.hash(plain_password)

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """Verifies a plaintext password against an Argon2id hash safely without timing leaks."""
        try:
            return _ph.verify(hashed_password, plain_password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
        except Exception:
            return False

    @staticmethod
    def validate_password_strength(password: str) -> Optional[str]:
        """
        Validates password strength according to forensic platform security standards:
        - At least 8 characters long
        - Contains at least one digit
        - Contains at least one lowercase letter
        - Contains at least one uppercase letter
        - Contains at least one special character
        Returns error message string if invalid, None if valid.
        """
        if not password or len(password) < settings.PASSWORD_MIN_LENGTH:
            return f"Password must be at least {settings.PASSWORD_MIN_LENGTH} characters long."
        if not re.search(r"\d", password):
            return "Password must contain at least one digit."
        if not re.search(r"[a-z]", password):
            return "Password must contain at least one lowercase letter."
        if not re.search(r"[A-Z]", password):
            return "Password must contain at least one uppercase letter."
        if not re.search(r"[!@#$%^&*(),.?\":{}|<>\-_=+\\\/~`\[\]]", password):
            return "Password must contain at least one special character."
        return None
