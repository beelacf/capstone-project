import os
import hmac
import hashlib
import secrets
import bcrypt  # pip install bcrypt

# Load static pepper from .env, OR generate secret if not present 
# (write to .env after generation in production)
APP_PEPPER = os.getenv("APP_PEPPER", secrets.token_hex(32)).encode("utf-8")
users_db: dict[str, bytes] = {}
api_keys_db: dict[str, str] = {}  # Maps sha256_digest -> username


def pepper_password(raw_password: str) -> bytes:
    """
    Mixes password with server pepper via HMAC-SHA256 
    to stay under bcrypt's 72-byte limit.
    """
    return hmac.new(APP_PEPPER,
                    raw_password.encode('utf-8'),
                    hashlib.sha256
                ).hexdigest().encode('utf-8')


def register_user(username: str, raw_password: str) -> None:
    """
    Registers a new user by hashing their password with a pepper and bcrypt.
    """
    peppered = pepper_password(raw_password)
    hashed = bcrypt.hashpw(peppered, bcrypt.gensalt(rounds=12))
    users_db[username] = hashed
    print(f"[DB] Registered '{username}' | Stored Hashed: {hashed.decode('utf-8')}")
    pass


def login_and_issue_key(username: str, raw_password: str) -> str | None:
    """
    Verifies a user's login credentials and issues a new API key if successful.
    """
    stored_hash = users_db.get(username)
    if not stored_hash:
        return None
    if bcrypt.checkpw(pepper_password(raw_password), stored_hash):
        raw_api_key = f"cs218_{secrets.token_urlsafe(24)}"
        key_digest = hashlib.sha256(raw_api_key.encode('utf-8')).hexdigest()
        api_keys_db[key_digest] = username
        return raw_api_key
    return None


def authenticate_request(provided_key: str) -> str:
    """
    Hash the incoming token and compare digests 
    (using compare_digest prevents timing attacks)
    """
    incoming_digest = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()
    for stored_digest, owner in api_keys_db.items():
        if secrets.compare_digest(incoming_digest, stored_digest):
            return f"200 OK: Authenticated as '{owner}'"
    return "401 Unauthorized: Invalid API key"


if __name__ == "__main__":
    # Users with identical passwords should have different hashes due to unique salts
    register_user("alice", "CompSci218!")
    register_user("bob", "CompSci218!")

    # Authenticate and issue a one-time API key, simulate API request
    print("\n===== Login =====")
    for _ in range(3):
        issued_key = login_and_issue_key("alice", input("Enter Alice's password: "))

        if issued_key:
            print(f"Login successful! Copy your key (shown once): {issued_key}")
            print(f"[DB] Stored Key Digest: {list(api_keys_db.keys())[-1][:24]}...")

            print("\n--- API Request Check ---")
            print(authenticate_request(issued_key))
            print(authenticate_request(issued_key + "tampered"))
            break

        print("Login failed: Invalid credentials.")
    else:
        print("Login failed: Maximum number of attempts reached.")