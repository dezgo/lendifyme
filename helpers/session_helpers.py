"""
Session and user lookup helpers.

Single source of truth for "given the current session, get X from the user record."
"""
from flask import session
from helpers.db import get_db_connection


def get_current_user_id():
    """Get the current logged-in user's ID from session."""
    return session.get('user_id')


# Flask's session is a signed but readable cookie, so secrets in it are
# encrypted with the server key. Each lives under "<name>_enc"; a plain
# "<name>" left by a session from before this change is upgraded on first read.
def set_session_secret(name, value):
    from services.encryption import server_fernet
    session.pop(name, None)
    session[name + "_enc"] = server_fernet().encrypt(value.encode()).decode()


def get_session_secret(name):
    from cryptography.fernet import InvalidToken
    from services.encryption import server_fernet
    blob = session.get(name + "_enc")
    if blob:
        try:
            return server_fernet().decrypt(blob.encode()).decode()
        except InvalidToken:
            return None
    plain = session.get(name)
    if plain:
        set_session_secret(name, plain)
    return plain


def pop_session_secret(name):
    value = get_session_secret(name)
    session.pop(name + "_enc", None)
    session.pop(name, None)
    return value


def has_session_secret(name):
    return (name + "_enc") in session or name in session


def set_session_password(password):
    set_session_secret('user_password', password)


def get_user_password_from_session():
    """Get the user's password from session (needed for decryption)."""
    return get_session_secret('user_password')


def is_user_admin():
    """Check if current user has admin role."""
    user_id = get_current_user_id()
    if not user_id:
        return False

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT role FROM users WHERE id = ?", (user_id,))
    result = c.fetchone()
    conn.close()

    return bool(result and result[0] == 'admin')


def is_email_verified():
    """Check if current user has verified their email."""
    user_id = get_current_user_id()
    if not user_id:
        return False

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT email_verified FROM users WHERE id = ?", (user_id,))
    result = c.fetchone()
    conn.close()

    return bool(result and result[0] == 1)


def get_unverified_loan_count():
    """Get the number of loans an unverified user has created."""
    user_id = get_current_user_id()
    if not user_id:
        return 0

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM loans WHERE user_id = ?", (user_id,))
    count = c.fetchone()[0]
    conn.close()

    return count


def get_user_encryption_salt():
    """Get the current user's encryption salt from database."""
    user_id = get_current_user_id()
    if not user_id:
        return None

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT encryption_salt FROM users WHERE id = ?", (user_id,))
    result = c.fetchone()
    conn.close()

    return result[0] if result else None
