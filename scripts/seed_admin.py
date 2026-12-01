"""Cross-platform CLI to seed the initial Admin account.

Usage (Linux / Windows PowerShell):
    python scripts/seed_admin.py --username admin --email admin@local.test
    python scripts/seed_admin.py --username admin --email admin@local.test --password MyAdminPass1
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import SessionLocal, init_db  # noqa: E402
from app.services.seed_admin import seed_admin_user  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed an initial Admin user account")
    parser.add_argument(
        "--username",
        default=os.getenv("ADMIN_USERNAME", "admin"),
        help="Admin username (default: ADMIN_USERNAME env var or 'admin')",
    )
    parser.add_argument(
        "--email",
        default=os.getenv("ADMIN_EMAIL", "admin@local.test"),
        help="Admin email (default: ADMIN_EMAIL env var or 'admin@local.test')",
    )
    parser.add_argument(
        "--password",
        default=os.getenv("ADMIN_PASSWORD"),
        help="Admin password (if omitted, prompts interactively)",
    )
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("Admin password (min 8 chars, letters + digits): ")
        confirm = getpass.getpass("Confirm admin password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            sys.exit(1)

    init_db()
    with SessionLocal() as db:
        user, created = seed_admin_user(
            db,
            username=args.username,
            email=args.email,
            password=password,
        )
        if created:
            print(f"Created Admin user '{user.username}' ({user.email}) with id={user.id}.")
        else:
            print(
                f"User '{user.username}' ({user.email}) already exists with role='{user.role}'. No changes made."
            )


if __name__ == "__main__":
    main()
