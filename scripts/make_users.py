"""Write idp/users.json with two lab users. Passwords are stored only as salted scrypt hashes.

The plain passwords below are throwaway lab values, listed in the README so the project can be marked.
"""
import json
from pathlib import Path

from werkzeug.security import generate_password_hash

USERS = {
    "alice": ("Alice-Lab-722", "alice@example.com", "Alice Rahman", "student"),
    "bob": ("Bob-Lab-722", "bob@example.com", "Bob Karim", "faculty"),
}

if __name__ == "__main__":
    out = {u: {"password_hash": generate_password_hash(p, "scrypt"), "email": e, "displayName": d, "role": r}
           for u, (p, e, d, r) in USERS.items()}
    path = Path(__file__).resolve().parent.parent / "idp" / "users.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print("wrote", path)
