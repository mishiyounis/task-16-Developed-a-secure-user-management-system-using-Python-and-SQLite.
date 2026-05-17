import hashlib
import secrets
from datetime import datetime, timedelta

MAX_LOGIN_ATTEMPTS = 5
LOCK_DURATION_MINUTES = 15

def hash_password(password):
    """Hash password using SHA-256 with salt"""
    salt = secrets.token_hex(16)
    password_hash = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{password_hash}"

def check_password(password, stored_hash):
    """Verify password against stored hash"""
    salt, original_hash = stored_hash.split(':')
    computed_hash = hashlib.sha256((salt + password).encode()).hexdigest()
    return secrets.compare_digest(computed_hash, original_hash)

def is_account_locked(user):
    """Check if account is locked due to too many attempts"""
    if user['locked_until']:
        lock_until = datetime.fromisoformat(user['locked_until'])
        if lock_until > datetime.now():
            return True
    return False

def increment_attempts(conn, username):
    """Increment login attempts and lock if exceeded"""
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    attempts = user['login_attempts'] + 1
    locked_until = None
    
    if attempts >= MAX_LOGIN_ATTEMPTS:
        locked_until = (datetime.now() + timedelta(minutes=LOCK_DURATION_MINUTES)).isoformat()
        attempts = 0  # Reset after lock
    
    conn.execute(
        "UPDATE users SET login_attempts = ?, locked_until = ? WHERE username = ?",
        (attempts, locked_until, username)
    )

def reset_attempts(conn, username):
    conn.execute("UPDATE users SET login_attempts = 0, locked_until = NULL WHERE username = ?", (username,))