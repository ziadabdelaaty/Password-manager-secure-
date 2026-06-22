#!/usr/bin/env python3

import sqlite3
import secrets
import hmac
import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# ── Constants ───────────────────────────────────────────────
DB_PATH      = "vault.db"
KEY_LEN      = 32
SALT_LEN     = 16
NONCE_LEN    = 12
ITERATIONS   = 600_000
TEST_VALUE   = b"vault-auth-check"


# ── DB ──────────────────────────────────────────────────────
def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS meta (
            id         INTEGER PRIMARY KEY CHECK (id = 1),
            salt       BLOB NOT NULL,
            auth_check BLOB,
            auth_nonce BLOB
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS vault (
            id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            site               TEXT NOT NULL,
            username           TEXT NOT NULL,
            encrypted_password BLOB NOT NULL,
            iv                 BLOB NOT NULL
        )
    """)

    # Migration: add auth columns if running against an old database
    columns = [row[1] for row in conn.execute("PRAGMA table_info(meta)").fetchall()]
    if "auth_check" not in columns:
        conn.execute("ALTER TABLE meta ADD COLUMN auth_check BLOB")
        conn.execute("ALTER TABLE meta ADD COLUMN auth_nonce BLOB")
        print("[!] Database migrated. Your master password will be registered on next login.")

    conn.commit()


# ── Key ─────────────────────────────────────────────────────
def get_or_create_salt(conn):
    row = conn.execute("SELECT salt FROM meta WHERE id = 1").fetchone()
    if row:
        return bytes(row["salt"])

    salt = secrets.token_bytes(SALT_LEN)
    conn.execute("INSERT INTO meta (id, salt) VALUES (1, ?)", (salt,))
    conn.commit()
    return salt


def derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode())


# ── Auth check (encrypt known value instead of storing hash) ─
def store_auth_check(conn, key):
    nonce = secrets.token_bytes(NONCE_LEN)
    aes   = AESGCM(key)
    ct    = aes.encrypt(nonce, TEST_VALUE, None)
    conn.execute("UPDATE meta SET auth_check=?, auth_nonce=? WHERE id=1", (ct, nonce))
    conn.commit()


def verify_by_decryption(conn, key):
    row = conn.execute("SELECT auth_check, auth_nonce FROM meta WHERE id=1").fetchone()

    # First run — nothing stored yet, so register and pass
    if not row or row["auth_check"] is None:
        return True

    try:
        aes    = AESGCM(key)
        result = aes.decrypt(bytes(row["auth_nonce"]), bytes(row["auth_check"]), None)
        return result == TEST_VALUE
    except:
        return False


# ── Crypto ──────────────────────────────────────────────────
def encrypt(key, text):
    nonce = secrets.token_bytes(NONCE_LEN)
    aes   = AESGCM(key)
    return aes.encrypt(nonce, text.encode(), None), nonce


def decrypt(key, ciphertext, nonce):
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext, None).decode()


# ── Vault ops ───────────────────────────────────────────────
def add_entry(conn, key, site, username, password):
    ct, nonce = encrypt(key, password)
    conn.execute(
        "INSERT INTO vault (site, username, encrypted_password, iv) VALUES (?,?,?,?)",
        (site, username, ct, nonce)
    )
    conn.commit()
    print(f"[+] Saved for '{site}'")


def list_all(conn):
    rows = conn.execute("SELECT * FROM vault").fetchall()
    if not rows:
        print("[-] No entries found.")
        return
    for row in rows:
        print(f"Site: {row['site']} | Username: {row['username']} | Password: ******")


def get_entry(conn, key, site):
    rows = conn.execute(
        "SELECT * FROM vault WHERE site=?",
        (site,)
    ).fetchall()

    if not rows:
        print("[-] No entries found.")
        return []

    results = []
    for row in rows:
        try:
            aes = AESGCM(key)
            pw  = aes.decrypt(row["iv"], row["encrypted_password"], None).decode()
        except:
            pw = "[ERROR]"

        results.append({
            "site":     row["site"],
            "username": row["username"],
            "password": pw
        })

    return results


# ── Delete ───────────────────────────────────────────────────
def delete_entry(conn, site):
    rows = conn.execute(
        "SELECT * FROM vault WHERE site=?",
        (site,)
    ).fetchall()

    if not rows:
        print("[-] No entries found.")
        return

    conn.execute("DELETE FROM vault WHERE site=?", (site,))
    conn.commit()
    print(f"[+] Deleted all entries for '{site}'")


# ── Change Master Password ───────────────────────────────────
def change_master_password(conn, old_key, salt):
    old_master = input("Enter old master password: ")
    old_try    = derive_key(old_master, salt)

    if not verify_by_decryption(conn, old_try):
        print("[-] Wrong password.")
        return old_key

    new_master = input("Enter new master password: ")
    confirm    = input("Confirm new master password: ")

    if new_master != confirm:
        print("[-] Passwords do not match.")
        return old_key

    new_key = derive_key(new_master, salt)

    # Re-encrypt every stored password with the new key
    rows = conn.execute("SELECT * FROM vault").fetchall()
    for row in rows:
        try:
            old_aes   = AESGCM(old_key)
            plaintext = old_aes.decrypt(row["iv"], row["encrypted_password"], None).decode()
        except:
            print(f"[-] Could not re-encrypt entry for '{row['site']}', skipping.")
            continue

        new_ct, new_nonce = encrypt(new_key, plaintext)
        conn.execute(
            "UPDATE vault SET encrypted_password=?, iv=? WHERE id=?",
            (new_ct, new_nonce, row["id"])
        )

    # Store new auth check
    store_auth_check(conn, new_key)
    conn.commit()

    print("[+] Master password changed successfully.")
    return new_key


# ── Menu ────────────────────────────────────────────────────
def menu(conn, key, salt):
    while True:
        print("""
1) Add
2) Retrieve
3) List (hidden passwords)
4) Delete
5) Change Master Password
6) Exit
""")

        choice = input("> ")

        if choice == "1":
            site = input("Site: ")
            user = input("Username: ")
            pw   = input("Password: ")
            add_entry(conn, key, site, user, pw)

        elif choice == "2":
            site = input("Site: ")
            for e in get_entry(conn, key, site):
                print(f"Site: {e['site']} | Username: {e['username']} | Password: {e['password']}")

        elif choice == "3":
            list_all(conn)

        elif choice == "4":
            site = input("Site to delete: ")
            delete_entry(conn, site)

        elif choice == "5":
            key = change_master_password(conn, key, salt)

        elif choice == "6":
            break


# ── Main ────────────────────────────────────────────────────
def main():
    conn = get_connection()
    init_db(conn)

    salt = get_or_create_salt(conn)

    master = input("Master password: ")
    key    = derive_key(master, salt)

    # First run: register the auth check, then enter
    row = conn.execute("SELECT auth_check FROM meta WHERE id=1").fetchone()
    if not row or row["auth_check"] is None:
        store_auth_check(conn, key)
        print("[+] Master password registered. Vault unlocked.")
    else:
        if not verify_by_decryption(conn, key):
            print("[-] Wrong password. Access denied.")
            return
        print("[+] Vault unlocked.")

    menu(conn, key, salt)


if __name__ == "__main__":
    main()