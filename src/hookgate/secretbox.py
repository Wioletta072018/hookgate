from __future__ import annotations

import hashlib

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from .config import Settings


class SecretKeyError(ValueError):
    pass


def generate_key() -> str:
    return Fernet.generate_key().decode()


class SecretBox:
    def __init__(self, keys: list[str]) -> None:
        if not keys:
            raise SecretKeyError(
                "HOOKGATE_SECRET_KEY не задано: згенеруйте ключ командою "
                "`hookgate gen-secret-key` і додайте його в .env"
            )
        try:
            self._fernets = [Fernet(key.encode()) for key in keys]
        except ValueError:
            raise SecretKeyError(
                "HOOKGATE_SECRET_KEY: кожен ключ — 32 байти в base64, як їх дає "
                "`hookgate gen-secret-key`"
            ) from None
        self._multi = MultiFernet(self._fernets)
        self._first_key = keys[0].encode()

    @classmethod
    def from_settings(cls, settings: Settings) -> SecretBox:
        raw = settings.secret_key.get_secret_value() if settings.secret_key else ""
        return cls([key.strip() for key in raw.split(",") if key.strip()])

    def encrypt(self, plaintext: str) -> str:
        return self._multi.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._multi.decrypt(token.encode()).decode()
        except InvalidToken:
            raise SecretKeyError(
                "не вдалося розшифрувати збережений секрет: у HOOKGATE_SECRET_KEY немає ключа, "
                "яким його зашифровано"
            ) from None

    def rotate(self, token: str) -> str:
        """The same secret encrypted with the first key."""
        try:
            return self._multi.rotate(token.encode()).decode()
        except InvalidToken:
            raise SecretKeyError("секрет зашифровано ключем, якого немає в списку") from None

    def derive(self, purpose: str) -> bytes:
        """A separate key for another use (session cookies), so the encryption key itself is
        never used for anything else."""
        return hashlib.sha256(b"hookgate:" + purpose.encode() + b":" + self._first_key).digest()
