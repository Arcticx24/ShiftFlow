import os
import mysql.connector
from dotenv import load_dotenv
from app import build_db_config, hash_password, init_db

load_dotenv()

ADMIN_NAME = os.getenv("ADMIN_NAME", "System Owner").strip()
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@shiftflow.local").strip().lower()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "ChangeMe@1234")


def main():
    init_db()
    db = mysql.connector.connect(**build_db_config())
    cur = db.cursor()
    try:
        pw_hash = hash_password(ADMIN_PASSWORD)
        cur.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, is_active)
            VALUES (%s, %s, %s, 'admin', 1)
            ON DUPLICATE KEY UPDATE
                full_name = VALUES(full_name),
                password_hash = VALUES(password_hash),
                role = 'admin',
                is_active = 1
            """,
            (ADMIN_NAME, ADMIN_EMAIL, pw_hash),
        )
        db.commit()
        print(f"Admin ready on {os.getenv('DB_HOST', 'localhost')}: {ADMIN_EMAIL}")
    finally:
        cur.close()
        db.close()


if __name__ == "__main__":
    main()