"""Create one local-only viewer account for the ADIS dashboard demo."""

import hashlib
import json
import secrets
import sys
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / ".verification" / "demo"
AUTH = DEMO / "auth.json"
CREDENTIALS = DEMO / "credentials.txt"
FRONTEND_ENV = ROOT / "frontend" / ".env.local"
EMAIL = "demo.viewer@adis.invalid"


def main() -> None:
    """Generate secrets once and keep them out of version control."""
    if AUTH.exists() or CREDENTIALS.exists():
        raise SystemExit("Local demo already configured; existing credentials were preserved")
    if FRONTEND_ENV.exists():
        raise SystemExit("frontend/.env.local already exists; refusing to replace it")
    DEMO.mkdir(parents=True, exist_ok=True)
    password = secrets.token_urlsafe(18)
    salt = secrets.token_bytes(16)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    AUTH.write_text(
        json.dumps(
            {
                "subject": str(uuid4()),
                "email": EMAIL,
                "password_salt": salt.hex(),
                "password_hash": hashlib.pbkdf2_hmac(
                    "sha256", password.encode(), salt, 600_000
                ).hex(),
                "private_key_pem": private_pem.decode(),
                "kid": secrets.token_hex(8),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    CREDENTIALS.write_text(f"Email: {EMAIL}\nPassword: {password}\n", encoding="utf-8")
    FRONTEND_ENV.write_text(
        "NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:54321\n"
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=public-local-demo-only\n"
        "NEXT_PUBLIC_OPERATOR_API_URL=http://127.0.0.1:8001\n"
        "NEXT_PUBLIC_DEMO_MODE=true\n",
        encoding="utf-8",
    )
    AUTH.chmod(0o600)
    CREDENTIALS.chmod(0o600)
    sys.stdout.write(f"Created local viewer account {EMAIL}\n")
    sys.stdout.write(f"Credentials: {CREDENTIALS}\n")


if __name__ == "__main__":
    main()
