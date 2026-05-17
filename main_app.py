import sqlite3
import hashlib
import secrets
import csv
from datetime import datetime, timedelta
from tkinter import messagebox, ttk
import customtkinter as ctk

# ==================== CONFIGURATION ====================
ctk.set_appearance_mode("light")
ctk.set_default_color_theme("blue")

DB_NAME = "users.db"
MAX_LOGIN_ATTEMPTS = 5
LOCK_DURATION_MINUTES = 15

# ==================== AUTHENTICATION MODULE ====================
def hash_password(password):
    salt = secrets.token_hex(16)
    password_hash = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{password_hash}"

def check_password(password, stored_hash):
    salt, original_hash = stored_hash.split(':')
    computed_hash = hashlib.sha256((salt + password).encode()).hexdigest()
    return secrets.compare_digest(computed_hash, original_hash)

# ==================== DATABASE MODULE ====================
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_database():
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
        admin = conn.execute("SELECT * FROM users WHERE username = ?", ("admin",)).fetchone()
        if not admin:
            conn.execute('''
                INSERT INTO users (username, email, password_hash, phone, role)
                VALUES (?, ?, ?, ?, ?)
            ''', ("admin", "admin@system.com", hash_password("admin123"), "+1 (555) 000-0000", "Admin"))

def register_user(username, email, password, phone):
    with get_db_connection() as conn:
        conn.execute('''
            INSERT INTO users (username, email, password_hash, phone, role)
            VALUES (?, ?, ?, ?, ?)
        ''', (username, email, hash_password(password), phone, "User"))
        return True

def authenticate_user(username, password):
    with get_db_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user:
            return None
        
        if user['locked_until']:
            lock_until = datetime.fromisoformat(user['locked_until'])
            if lock_until > datetime.now():
                return "locked"
        
        if check_password(password, user['password_hash']):
            conn.execute("UPDATE users SET login_attempts = 0, locked_until = NULL WHERE username = ?", (username,))
            return dict(user)
        else:
            attempts = user['login_attempts'] + 1
            locked_until = None
            if attempts >= MAX_LOGIN_ATTEMPTS:
                locked_until = (datetime.now() + timedelta(minutes=LOCK_DURATION_MINUTES)).isoformat()
                attempts = 0
            conn.execute("UPDATE users SET login_attempts = ?, locked_until = ? WHERE username = ?",
                        (attempts, locked_until, username))
            return None

def get_user_by_id(user_id):
    with get_db_connection() as conn:
        return dict(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone() or {})

def get_user_by_username(username):
    with get_db_connection() as conn:
        return dict(conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone() or {})

def update_user(user_id, email=None, phone=None, password=None):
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
        keyword = f"%{keyword}%"
        return [dict(row) for row in conn.execute(
            "SELECT * FROM users WHERE username LIKE ? OR email LIKE ? OR phone LIKE ?",
            (keyword, keyword, keyword))]

def get_users_by_role(role):
    with get_db_connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM users WHERE role = ?", (role,))]

def export_users_to_csv(filename="users_export.csv"):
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

# ==================== MODERN LIGHT GUI CLASS ====================
class ModernUserSystem:
    def __init__(self):
        self.root = ctk.CTk()
        self.root.title("  User Management System ")
        self.root.geometry("1300x750")
        
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() // 2) - (1300 // 2)
        y = (self.root.winfo_screenheight() // 2) - (750 // 2)
        self.root.geometry(f"1300x750+{x}+{y}")
        
        self.current_user = None
        init_database()
        
        self.main_container = ctk.CTkFrame(self.root, fg_color="#f0f2f5")
        self.main_container.pack(fill="both", expand=True)
        
        self.show_login_screen()
        self.root.mainloop()
    
    def clear_window(self):
        for widget in self.main_container.winfo_children():
            widget.destroy()
    
    def show_login_screen(self):
        self.clear_window()
        
        left_frame = ctk.CTkFrame(self.main_container, width=500, corner_radius=0, fg_color="white")
        left_frame.pack(side="left", fill="both", expand=True)
        
        right_frame = ctk.CTkFrame(self.main_container, width=800, corner_radius=0, fg_color="#f0f2f5")
        right_frame.pack(side="right", fill="both", expand=True)
        
        welcome_label = ctk.CTkLabel(left_frame, text="", 
                                     font=ctk.CTkFont(size=48, weight="bold"),
                                     text_color="#4A90E2")
        welcome_label.pack(pady=(100, 20))
        
        ctk.CTkLabel(left_frame, text="User Management System", 
                    font=ctk.CTkFont(size=28, weight="bold"),
                    text_color="#2C3E50").pack()
        
        ctk.CTkLabel(left_frame, text="Secure • Modern • Efficient", 
                    font=ctk.CTkFont(size=14),
                    text_color="#7F8C8D").pack(pady=10)
        
        features_frame = ctk.CTkFrame(left_frame, fg_color="transparent")
        features_frame.pack(pady=50)
        
        features = [" Secure Authentication", " User Management", " Fast Performance", " Admin Dashboard"]
        for feature in features:
            feature_card = ctk.CTkFrame(features_frame, fg_color="#F8F9FA", corner_radius=10, height=40)
            feature_card.pack(pady=5, fill="x")
            ctk.CTkLabel(feature_card, text=feature, 
                        font=ctk.CTkFont(size=13, weight="bold"),
                        text_color="#4A90E2").pack(pady=8, padx=15)
        
        login_card = ctk.CTkFrame(right_frame, width=500, height=550, corner_radius=25, 
                                  fg_color="white", border_width=1, border_color="#E0E0E0")
        login_card.pack(expand=True, pady=80)
        
        ctk.CTkLabel(login_card, text="Welcome Back! ", 
                    font=ctk.CTkFont(size=32, weight="bold"),
                    text_color="#2C3E50").pack(pady=(50, 10))
        
        ctk.CTkLabel(login_card, text="Please login to your account", 
                    font=ctk.CTkFont(size=14),
                    text_color="#7F8C8D").pack(pady=(0, 40))
        
        self.login_username = ctk.CTkEntry(login_card, width=300, height=45, 
                                           placeholder_text="Username",
                                           font=ctk.CTkFont(size=14),
                                           fg_color="#F8F9FA", border_color="#E0E0E0")
        self.login_username.pack(pady=8)
        
        self.login_password = ctk.CTkEntry(login_card, width=300, height=45, 
                                           placeholder_text="Password",
                                           show="*",
                                           font=ctk.CTkFont(size=14),
                                           fg_color="#F8F9FA", border_color="#E0E0E0")
        self.login_password.pack(pady=8)
        
        ctk.CTkButton(login_card, text="Login", width=300, height=48,
                     fg_color="#4A90E2", hover_color="#357ABD",
                     font=ctk.CTkFont(size=15, weight="bold"),
                     corner_radius=12,
                     command=self.login).pack(pady=30)
        
        button_frame = ctk.CTkFrame(login_card, fg_color="transparent")
        button_frame.pack(pady=10)
        
        ctk.CTkButton(button_frame, text="Create Account", width=165, height=42,
                     fg_color="transparent", border_width=2, border_color="#50C878",
                     text_color="#50C878", hover_color="#E8F8F0",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     corner_radius=10,
                     command=self.show_register_screen).pack(side="left", padx=5)
        
        ctk.CTkButton(button_frame, text="Forgot Password?", width=165, height=42,
                     fg_color="transparent", border_width=2, border_color="#FF6B6B",
                     text_color="#FF6B6B", hover_color="#FEE8E8",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     corner_radius=10,
                     command=self.show_forgot_password).pack(side="left", padx=5)
        
        self.login_username.bind('<Return>', lambda e: self.login())
        self.login_password.bind('<Return>', lambda e: self.login())
    
    def show_register_screen(self):
        self.clear_window()
        
        bg_frame = ctk.CTkFrame(self.main_container, fg_color="#f0f2f5")
        bg_frame.pack(fill="both", expand=True)
        
        reg_card = ctk.CTkFrame(bg_frame, width=550, height=700, corner_radius=25, 
                                fg_color="white", border_width=1, border_color="#E0E0E0")
        reg_card.pack(expand=True, pady=40)
        
        ctk.CTkLabel(reg_card, text="Create Account ", 
                    font=ctk.CTkFont(size=32, weight="bold"),
                    text_color="#2C3E50").pack(pady=(40, 10))
        
        ctk.CTkLabel(reg_card, text="Join us and manage users efficiently", 
                    font=ctk.CTkFont(size=13),
                    text_color="#7F8C8D").pack(pady=(0, 30))
        
        self.reg_username = ctk.CTkEntry(reg_card, width=350, height=42, 
                                         placeholder_text="Username",
                                         font=ctk.CTkFont(size=13),
                                         fg_color="#F8F9FA", border_color="#E0E0E0")
        self.reg_username.pack(pady=8)
        
        self.reg_email = ctk.CTkEntry(reg_card, width=350, height=42, 
                                      placeholder_text="Email Address",
                                      font=ctk.CTkFont(size=13),
                                      fg_color="#F8F9FA", border_color="#E0E0E0")
        self.reg_email.pack(pady=8)
        
        self.reg_phone = ctk.CTkEntry(reg_card, width=350, height=42, 
                                      placeholder_text="Phone Number",
                                      font=ctk.CTkFont(size=13),
                                      fg_color="#F8F9FA", border_color="#E0E0E0")
        self.reg_phone.pack(pady=8)
        
        self.reg_password = ctk.CTkEntry(reg_card, width=350, height=42, 
                                         placeholder_text="Password",
                                         show="*",
                                         font=ctk.CTkFont(size=13),
                                         fg_color="#F8F9FA", border_color="#E0E0E0")
        self.reg_password.pack(pady=8)
        
        self.reg_confirm = ctk.CTkEntry(reg_card, width=350, height=42, 
                                        placeholder_text="Confirm Password",
                                        show="*",
                                        font=ctk.CTkFont(size=13),
                                        fg_color="#F8F9FA", border_color="#E0E0E0")
        self.reg_confirm.pack(pady=8)
        
        ctk.CTkButton(reg_card, text="Register Now", width=400, height=48,
                     fg_color="#50C878", hover_color="#45B069",
                     font=ctk.CTkFont(size=15, weight="bold"),
                     corner_radius=12,
                     command=self.register).pack(pady=30)
        
        ctk.CTkButton(reg_card, text="← Back to Login", width=400, height=42,
                     fg_color="transparent", border_width=2, border_color="#4A90E2",
                     text_color="#4A90E2", hover_color="#E8F0FE",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     corner_radius=10,
                     command=self.show_login_screen).pack()
    
    def register(self):
        username = self.reg_username.get().strip()
        email = self.reg_email.get().strip()
        password = self.reg_password.get()
        confirm = self.reg_confirm.get()
        phone = self.reg_phone.get().strip()
        
        if not all([username, email, password, phone]):
            messagebox.showerror("Error", "All fields are required!")
            return
        
        if password != confirm:
            messagebox.showerror("Error", "Passwords do not match!")
            return
        
        if len(password) < 4:
            messagebox.showerror("Error", "Password must be at least 4 characters!")
            return
        
        try:
            register_user(username, email, password, phone)
            messagebox.showinfo("Success", "Account created successfully!\nPlease login.")
            self.show_login_screen()
        except sqlite3.IntegrityError:
            messagebox.showerror("Error", "Username or Email already exists!")
    
    def login(self):
        username = self.login_username.get().strip()
        password = self.login_password.get()
        
        if not username or not password:
            messagebox.showerror("Error", "Please enter username and password!")
            return
        
        result = authenticate_user(username, password)
        
        if result == "locked":
            messagebox.showerror("Error", f"Account locked! Try after {LOCK_DURATION_MINUTES} minutes.")
        elif result:
            self.current_user = result
            self.show_dashboard()
        else:
            messagebox.showerror("Error", "Invalid username or password!")
    
    def show_forgot_password(self):
        dialog = ctk.CTkInputDialog(text="Enter your email address:", title="Reset Password")
        email = dialog.get_input()
        if email:
            messagebox.showinfo("Info", f"Reset link sent to {email}\n(Contact admin: admin@system.com)")
    
    def show_dashboard(self):
        self.clear_window()
        
        # Sidebar
        sidebar = ctk.CTkFrame(self.main_container, width=280, corner_radius=0, fg_color="white")
        sidebar.pack(side="left", fill="y")
        sidebar.configure(border_width=1, border_color="#E0E0E0")
        
        logo_frame = ctk.CTkFrame(sidebar, fg_color="transparent", height=100)
        logo_frame.pack(fill="x", pady=(30, 20))
        ctk.CTkLabel(logo_frame, text="✨ NEXUS", font=ctk.CTkFont(size=24, weight="bold"),
                    text_color="#4A90E2").pack()
        
        profile_frame = ctk.CTkFrame(sidebar, fg_color="#F8F9FA", corner_radius=15)
        profile_frame.pack(pady=20, padx=15, fill="x")
        
        ctk.CTkLabel(profile_frame, text="👤", font=ctk.CTkFont(size=52)).pack(pady=(20, 5))
        ctk.CTkLabel(profile_frame, text=self.current_user['username'], 
                    font=ctk.CTkFont(size=18, weight="bold"),
                    text_color="#2C3E50").pack()
        
        role_color = "#50C878" if self.current_user['role'] == "Admin" else "#FF6B6B"
        ctk.CTkLabel(profile_frame, text=self.current_user['role'], 
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color=role_color,
                    fg_color=role_color, corner_radius=10).pack(pady=(5, 20))
        
        nav_buttons = [
            (" Dashboard", self.show_welcome),
            (" My Profile", self.view_profile),
            (" Update Profile", self.update_profile),
            (" Delete Account", self.delete_account),
        ]
        
        if self.current_user['role'] == 'Admin':
            nav_buttons.extend([
                (" Admin Panel", self.admin_panel),
                (" Export Users", self.export_users),
            ])
        
        nav_buttons.append((" Logout", self.logout))
        
        for text, command in nav_buttons:
            btn = ctk.CTkButton(sidebar, text=text, command=command,
                               fg_color="transparent", text_color="#2C3E50",
                               hover_color="#E8F0FE", anchor="w", height=45,
                               font=ctk.CTkFont(size=14, weight="bold"),
                               corner_radius=10)
            btn.pack(pady=5, padx=15, fill="x")
        
        self.main_content = ctk.CTkFrame(self.main_container, fg_color="#f0f2f5", corner_radius=0)
        self.main_content.pack(side="right", fill="both", expand=True)
        
        self.show_welcome()
    
    def show_welcome(self):
        self.clear_content()
        
        header = ctk.CTkFrame(self.main_content, height=120, fg_color="#4A90E2", corner_radius=0)
        header.pack(fill="x")
        
        ctk.CTkLabel(header, text=f"Welcome back, {self.current_user['username']}! ", 
                    font=ctk.CTkFont(size=28, weight="bold"),
                    text_color="white").pack(pady=40)
        
        stats_frame = ctk.CTkFrame(self.main_content, fg_color="transparent")
        stats_frame.pack(pady=40, padx=40, fill="x")
        
        total_users = len(get_all_users())
        
        cards = [
            (" Total Users", str(total_users), "#4A90E2"),
            (" Your Role", self.current_user['role'], "#50C878"),
            (" Security", "Active", "#FF6B6B"),
        ]
        
        for i, (title, value, color) in enumerate(cards):
            card = ctk.CTkFrame(stats_frame, fg_color="white", corner_radius=15, border_width=1, border_color="#E0E0E0")
            card.grid(row=0, column=i, padx=10, pady=10, sticky="nsew")
            stats_frame.grid_columnconfigure(i, weight=1)
            
            ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=14, weight="bold"),
                        text_color="#7F8C8D").pack(pady=(20, 5))
            ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=32, weight="bold"),
                        text_color=color).pack(pady=(5, 20))
    
    def clear_content(self):
        for widget in self.main_content.winfo_children():
            widget.destroy()
    
    def view_profile(self):
        self.clear_content()
        
        user = get_user_by_id(self.current_user['id'])
        
        header = ctk.CTkFrame(self.main_content, height=100, fg_color="#9B59B6", corner_radius=0)
        header.pack(fill="x")
        ctk.CTkLabel(header, text="My Profile", font=ctk.CTkFont(size=28, weight="bold"),
                    text_color="white").pack(pady=35)
        
        card = ctk.CTkFrame(self.main_content, corner_radius=20, fg_color="white", 
                           border_width=1, border_color="#E0E0E0")
        card.pack(expand=True, fill="both", padx=40, pady=40)
        
        ctk.CTkLabel(card, text="👤", font=ctk.CTkFont(size=80)).pack(pady=(30, 10))
        
        fields = [
            ("Username", user['username']),
            ("Email", user['email']),
            ("Phone", user['phone']),
            ("Role", user['role']),
            ("Member Since", user['created_at'][:10]),
        ]
        
        for i, (label, value) in enumerate(fields):
            row_frame = ctk.CTkFrame(card, fg_color="transparent")
            row_frame.pack(fill="x", padx=40, pady=12)
            
            ctk.CTkLabel(row_frame, text=f"{label}:", font=ctk.CTkFont(size=14, weight="bold"),
                        text_color="#2C3E50", width=120).pack(side="left")
            ctk.CTkLabel(row_frame, text=value, font=ctk.CTkFont(size=14),
                        text_color="#7F8C8D").pack(side="left", padx=20)
    
    def update_profile(self):
        self.clear_content()
        
        user = get_user_by_id(self.current_user['id'])
        
        header = ctk.CTkFrame(self.main_content, height=100, fg_color="#F39C12", corner_radius=0)
        header.pack(fill="x")
        ctk.CTkLabel(header, text="Update Profile", font=ctk.CTkFont(size=28, weight="bold"),
                    text_color="white").pack(pady=35)
        
        card = ctk.CTkFrame(self.main_content, corner_radius=20, fg_color="white", 
                           border_width=1, border_color="#E0E0E0")
        card.pack(expand=True, fill="both", padx=40, pady=40)
        
        ctk.CTkLabel(card, text="Email Address:", font=ctk.CTkFont(size=14, weight="bold"), 
                    text_color="#2C3E50").pack(anchor="w", padx=40, pady=(30, 5))
        email_entry = ctk.CTkEntry(card, width=450, height=45, font=ctk.CTkFont(size=14),
                                   fg_color="#F8F9FA", border_color="#E0E0E0")
        email_entry.insert(0, user['email'])
        email_entry.pack(padx=40, pady=5)
        
        ctk.CTkLabel(card, text="Phone Number:", font=ctk.CTkFont(size=14, weight="bold"),
                    text_color="#2C3E50").pack(anchor="w", padx=40, pady=(15, 5))
        phone_entry = ctk.CTkEntry(card, width=450, height=45, font=ctk.CTkFont(size=14),
                                   fg_color="#F8F9FA", border_color="#E0E0E0")
        phone_entry.insert(0, user['phone'])
        phone_entry.pack(padx=40, pady=5)
        
        ctk.CTkLabel(card, text="New Password (optional):", font=ctk.CTkFont(size=14, weight="bold"),
                    text_color="#2C3E50").pack(anchor="w", padx=40, pady=(15, 5))
        password_entry = ctk.CTkEntry(card, width=450, height=45, show="*", font=ctk.CTkFont(size=14),
                                      fg_color="#F8F9FA", border_color="#E0E0E0")
        password_entry.pack(padx=40, pady=5)
        
        def do_update():
            update_user(self.current_user['id'], 
                       email_entry.get().strip(),
                       phone_entry.get().strip(),
                       password_entry.get() if password_entry.get() else None)
            messagebox.showinfo("Success", "Profile updated successfully! ✨")
            self.view_profile()
        
        ctk.CTkButton(card, text="Save Changes", width=450, height=48,
                     fg_color="#50C878", hover_color="#45B069",
                     font=ctk.CTkFont(size=15, weight="bold"),
                     corner_radius=12,
                     command=do_update).pack(pady=35)
    
    def delete_account(self):
        dialog = ctk.CTkInputDialog(text="Type 'DELETE' to confirm account deletion:", title="Confirm Delete")
        confirmation = dialog.get_input()
        if confirmation == "DELETE":
            delete_user(self.current_user['id'])
            messagebox.showinfo("Deleted", "Your account has been deleted. ")
            self.logout()
        elif confirmation:
            messagebox.showerror("Error", "Confirmation text didn't match!")
    
    def admin_panel(self):
        self.clear_content()
        
        header = ctk.CTkFrame(self.main_content, height=100, fg_color="#1ABC9C", corner_radius=0)
        header.pack(fill="x")
        ctk.CTkLabel(header, text="Admin Dashboard", font=ctk.CTkFont(size=28, weight="bold"),
                    text_color="white").pack(pady=35)
        
        # Search Frame
        control_frame = ctk.CTkFrame(self.main_content, fg_color="white", corner_radius=15, 
                                     border_width=1, border_color="#E0E0E0")
        control_frame.pack(pady=20, padx=30, fill="x")
        
        search_frame = ctk.CTkFrame(control_frame, fg_color="transparent")
        search_frame.pack(pady=15, padx=20, fill="x")
        
        ctk.CTkLabel(search_frame, text=" Search:", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=(0, 10))
        search_entry = ctk.CTkEntry(search_frame, width=250, height=35, 
                                   placeholder_text="Username/Email/Phone",
                                   fg_color="#F8F9FA", border_color="#E0E0E0")
        search_entry.pack(side="left", padx=10)
        
        ctk.CTkLabel(search_frame, text="Filter Role:", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=(20, 10))
        role_filter = ctk.CTkComboBox(search_frame, values=["All", "Admin", "User"], width=120,
                                      fg_color="#F8F9FA", border_color="#E0E0E0")
        role_filter.pack(side="left", padx=10)
        
        def refresh_users():
            for item in tree.get_children():
                tree.delete(item)
            
            search_term = search_entry.get()
            role = role_filter.get()
            
            if search_term:
                users = search_users(search_term)
            elif role != "All":
                users = get_users_by_role(role)
            else:
                users = get_all_users()
            
            for user in users:
                tree.insert('', 'end', values=(
                    user['id'], user['username'], user['email'], 
                    user['phone'], user['role'], user['created_at'][:10]
                ))
        
        ctk.CTkButton(search_frame, text="Search", width=100, command=refresh_users,
                     fg_color="#4A90E2", hover_color="#357ABD",
                     font=ctk.CTkFont(size=13, weight="bold")).pack(side="left", padx=5)
        
        ctk.CTkButton(search_frame, text="Reset", width=100, 
                     command=lambda: [search_entry.delete(0, 'end'), role_filter.set("All"), refresh_users()],
                     fg_color="#95A5A6", hover_color="#7F8C8D",
                     font=ctk.CTkFont(size=13, weight="bold")).pack(side="left", padx=5)
        
        # Table Frame
        table_frame = ctk.CTkFrame(self.main_content, fg_color="white", corner_radius=15,
                                   border_width=1, border_color="#E0E0E0")
        table_frame.pack(expand=True, fill="both", padx=30, pady=(0, 20))
        
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="white", foreground="#2C3E50", 
                       rowheight=35, fieldbackground="white", font=('Segoe UI', 11))
        style.configure("Treeview.Heading", background="#F8F9FA", foreground="#2C3E50",
                       font=('Segoe UI', 12, 'bold'))
        style.map('Treeview', background=[('selected', '#4A90E2')])
        
        columns = ('ID', 'Username', 'Email', 'Phone', 'Role', 'Created')
        tree = ttk.Treeview(table_frame, columns=columns, show='headings', height=18, style="Treeview")
        
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=180, anchor='center')
        
        scrollbar = ttk.Scrollbar(table_frame, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        
        tree.pack(side='left', fill='both', expand=True, padx=10, pady=10)
        scrollbar.pack(side='right', fill='y', pady=10)
        
        # Action Buttons
        action_frame = ctk.CTkFrame(self.main_content, fg_color="transparent")
        action_frame.pack(pady=15)
        
        def delete_selected():
            selected = tree.selection()
            if not selected:
                messagebox.showwarning("Warning", "Please select a user to delete!")
                return
            
            user_id = tree.item(selected[0])['values'][0]
            if user_id == self.current_user['id']:
                messagebox.showerror("Error", "You cannot delete your own account!")
                return
            
            if messagebox.askyesno("Confirm", "Delete this user?"):
                delete_user(user_id)
                refresh_users()
                messagebox.showinfo("Success", "User deleted!")
        
        def change_role():
            selected = tree.selection()
            if not selected:
                messagebox.showwarning("Warning", "Please select a user!")
                return
            
            user_id = tree.item(selected[0])['values'][0]
            if user_id == self.current_user['id']:
                messagebox.showerror("Error", "You cannot change your own role!")
                return
            
            dialog = ctk.CTkInputDialog(text="Enter new role (Admin/User):", title="Change Role")
            new_role = dialog.get_input()
            if new_role in ["Admin", "User"]:
                update_user_role(user_id, new_role)
                refresh_users()
                messagebox.showinfo("Success", f"Role changed to {new_role}!")
        
        ctk.CTkButton(action_frame, text=" Delete Selected", width=160, height=40,
                     command=delete_selected,
                     fg_color="#E74C3C", hover_color="#C0392B",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     corner_radius=10).pack(side="left", padx=10)
        
        ctk.CTkButton(action_frame, text=" Change Role", width=160, height=40,
                     command=change_role,
                     fg_color="#F39C12", hover_color="#E67E22",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     corner_radius=10).pack(side="left", padx=10)
        
        ctk.CTkButton(action_frame, text=" Refresh", width=160, height=40,
                     command=refresh_users,
                     fg_color="#3498DB", hover_color="#2980B9",
                     font=ctk.CTkFont(size=13, weight="bold"),
                     corner_radius=10).pack(side="left", padx=10)
        
        refresh_users()
    
    def export_users(self):
        if export_users_to_csv():
            messagebox.showinfo("Success", "Users exported to 'users_export.csv'! ")
        else:
            messagebox.showerror("Error", "No users to export!")
    
    def logout(self):
        self.current_user = None
        self.show_login_screen()

# ==================== RUN ====================
if __name__ == "__main__":
    app = ModernUserSystem()