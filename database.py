import sqlite3
from datetime import datetime
from contextlib import contextmanager

DB_NAME = "users.db"

@contextmanager
def get_db_connection():
    """Context manager for database connection"""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row  # Access columns by name
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise e
    finally:
        conn.close()

def init_database():
    """Create users table if not exists"""
    with get_db_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                phone TEXT,
                role TEXT DEFAULT 'User',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                login_attempts INTEGER DEFAULT 0,
                locked_until TIMESTAMP
            )
        ''')
        # Create admin user if not exists
        admin = conn.execute("SELECT * FROM users WHERE username = ?", ("admin",)).fetchone()
        if not admin:
            from auth import hash_password
            conn.execute('''
                INSERT INTO users (username, email, password_hash, phone, role)
                VALUES (?, ?, ?, ?, ?)
            ''', ("admin", "admin@system.com", hash_password("admin123"), "0000000000", "Admin"))

def register_user(username, email, password, phone):
    """Register a new user"""
    from auth import hash_password
    with get_db_connection() as conn:
        conn.execute('''
            INSERT INTO users (username, email, password_hash, phone, role)
            VALUES (?, ?, ?, ?, ?)
        ''', (username, email, hash_password(password), phone, "User"))
        return True

def authenticate_user(username, password):
    """Authenticate user and return user data if valid"""
    from auth import check_password, is_account_locked, increment_attempts, reset_attempts
    with get_db_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user:
            return None
        
        if is_account_locked(user):
            return "locked"
        
        if check_password(password, user['password_hash']):
            reset_attempts(conn, username)
            return dict(user)
        else:
            increment_attempts(conn, username)
            return None

def get_user_by_id(user_id):
    with get_db_connection() as conn:
        return dict(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone() or {})

def get_user_by_username(username):
    with get_db_connection() as conn:
        return dict(conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone() or {})

def update_user(user_id, email=None, phone=None, password=None):
    """Update user profile"""
    from auth import hash_password
    with get_db_connection() as conn:
        if email:
            conn.execute("UPDATE users SET email = ? WHERE id = ?", (email, user_id))
        if phone:
            conn.execute("UPDATE users SET phone = ? WHERE id = ?", (phone, user_id))
        if password:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user_id))
        return True

def delete_user(user_id):
    with get_db_connection() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return True

def get_all_users():
    with get_db_connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM users")]

def search_users(keyword):
    with get_db_connection() as conn:
        query = "SELECT * FROM users WHERE username LIKE ? OR email LIKE ? OR phone LIKE ?"
        keyword = f"%{keyword}%"
        return [dict(row) for row in conn.execute(query, (keyword, keyword, keyword))]

def get_users_by_role(role):
    with get_db_connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM users WHERE role = ?", (role,))]

def export_users_to_csv(filename="users_export.csv"):
    import csv
    users = get_all_users()
    if not users:
        return False
    with open(filename, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=users[0].keys())
        writer.writeheader()
        writer.writerows(users)
    return True

def update_user_role(user_id, role):
    with get_db_connection() as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        return True