"""Demo users for the login application.

Passwords are NOT stored in plaintext: only salted PBKDF2-SHA256 hashes.
These are publicly documented demo credentials (see README), not secrets.
"""
import hashlib
import hmac

DEMO_USERS = {
    "alice": "pbkdf2_sha256$100000$121c6564db29c5a73b15ccf52f1b2af6$c174f40b24e92ad31c01ec99d57ed0f619ed497670f644036af11f7d2774940f",
    "bob": "pbkdf2_sha256$100000$23501bb837e7c704b0f1f749a162f354$8b0d2fa9919d8beedf8b66f09e11c8100c5c570b5bb5567220f19c28fb03e791",
    "charlie": "pbkdf2_sha256$100000$13bec01ea1cfbdc38bf30e104370e0f2$a7bce3be2712d9a3ac3448e6d554cb58cd0ad09a6f3be028ee70f39932e44a45",
    "diana": "pbkdf2_sha256$100000$4286d9e1ea902020e72c809456d2ef15$497aaaceb379cb1732d3e4fa9903cf2817eb273b0dc889f65400df6fd4b264ee",
}

# Used for unknown usernames so the response time does not reveal
# whether an account exists.
_DUMMY_HASH = DEMO_USERS["alice"]


def _check(password: str, stored: str) -> bool:
    _algo, iterations, salt_hex, hash_hex = stored.split("$")
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
    )
    return hmac.compare_digest(candidate.hex(), hash_hex)


def verify_credentials(username: str, password: str) -> bool:
    stored = DEMO_USERS.get(username)
    if stored is None:
        _check(password, _DUMMY_HASH)
        return False
    return _check(password, stored)
