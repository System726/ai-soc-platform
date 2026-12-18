"""
create_user.py - add or update a SOC analyst account.

Usage:
    python create_user.py analyst01

You type the password (hidden). Only its hash is saved in data/soc.db.
"""

import getpass   # reads a password without showing it on screen
import sys       # reads command-line arguments (sys.argv)

from werkzeug.security import generate_password_hash  # turns password -> salted hash

from db import init_db, save_analyst   # our database helpers


def main():
    # Expect exactly one argument: the analyst ID
    if len(sys.argv) != 2:
        print("Usage: python create_user.py <analyst_id>")
        sys.exit(1)

    analyst_id = sys.argv[1].strip()

    # Ask for the password twice, hidden
    password = getpass.getpass("Password: ")
    confirm = getpass.getpass("Confirm password: ")

    # Basic checks before saving
    if password != confirm:
        print("Passwords do not match.")
        sys.exit(1)
    if len(password) < 8:
        print("Password must be at least 8 characters.")
        sys.exit(1)

    init_db()                                                 # make sure the table exists
    save_analyst(analyst_id, generate_password_hash(password))  # store ID + hash only

    print(f"Analyst '{analyst_id}' saved.")


if __name__ == "__main__":   # only run main() when this file is executed directly
    main()
