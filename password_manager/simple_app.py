from flask import Flask, render_template_string, request, redirect, session, flash, url_for
import sqlite3
import hashlib
import secrets
import os

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DATABASE_PATH = 'password_manager.db'

def init_db():
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            kdf_salt BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            site TEXT NOT NULL,
            username TEXT NOT NULL,
            ciphertext BLOB NOT NULL,
            nonce BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.commit()
    conn.close()

def hash_password(password):
    salt = secrets.token_bytes(32)
    password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    return password_hash.hex(), salt

def verify_password(password, stored_hash, salt):
    password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    return password_hash.hex() == stored_hash

def encrypt_password(password, key):
    nonce = secrets.token_bytes(12)
    key_bytes = key[:len(password)]
    encrypted = bytes(a ^ b for a, b in zip(password.encode(), key_bytes))
    return encrypted, nonce

def decrypt_password(ciphertext, nonce, key):
    key_bytes = key[:len(ciphertext)]
    decrypted = bytes(a ^ b for a, b in zip(ciphertext, key_bytes))
    return decrypted.decode()

def generate_password(length=16):
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    return ''.join(secrets.choice(chars) for _ in range(length))

@app.route('/')
def index():
    return redirect('/login')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        
        if len(password) < 8:
            flash('Password must be at least 8 characters')
            return render_template_string(REGISTER_TEMPLATE)
        
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        
        if cursor.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone():
            flash('Email already registered')
            conn.close()
            return render_template_string(REGISTER_TEMPLATE)
        
        password_hash, kdf_salt = hash_password(password)
        cursor.execute('INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)',
                      (email, password_hash, kdf_salt))
        conn.commit()
        conn.close()
        
        flash('Registration successful! Please log in.')
        return redirect('/login')
    
    return render_template_string(REGISTER_TEMPLATE)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        user = cursor.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        conn.close()
        
        if user and verify_password(password, user[2], user[3]):
            session['user_id'] = user[0]
            session['user_email'] = user[1]
            session['encryption_key'] = hashlib.pbkdf2_hmac('sha256', password.encode(), user[3], 100000)
            return redirect('/dashboard')
        else:
            flash('Invalid email or password')
    
    return render_template_string(LOGIN_TEMPLATE)

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect('/login')
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    entries = cursor.execute('SELECT * FROM vault WHERE user_id = ?', (session['user_id'],)).fetchall()
    conn.close()
    
    return render_template_string(DASHBOARD_TEMPLATE, entries=entries)

@app.route('/add', methods=['GET', 'POST'])
def add_credential():
    if 'user_id' not in session:
        return redirect('/login')
    
    if request.method == 'POST':
        site = request.form['site'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        
        if not all([site, username, password]):
            flash('All fields are required')
            return render_template_string(ADD_TEMPLATE)
        
        encryption_key = session['encryption_key']
        ciphertext, nonce = encrypt_password(password, encryption_key)
        
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute('INSERT INTO vault (user_id, site, username, ciphertext, nonce) VALUES (?, ?, ?, ?, ?)',
                      (session['user_id'], site, username, ciphertext, nonce))
        conn.commit()
        conn.close()
        
        flash('Credential added successfully')
        return redirect('/dashboard')
    
    return render_template_string(ADD_TEMPLATE)

@app.route('/view/<int:entry_id>')
def view_credential(entry_id):
    if 'user_id' not in session:
        return redirect('/login')
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    entry = cursor.execute('SELECT * FROM vault WHERE id = ? AND user_id = ?', 
                          (entry_id, session['user_id'])).fetchone()
    conn.close()
    
    if not entry:
        flash('Credential not found')
        return redirect('/dashboard')
    
    encryption_key = session['encryption_key']
    decrypted_password = decrypt_password(entry[4], entry[5], encryption_key)
    
    return render_template_string(VIEW_TEMPLATE, entry=entry, password=decrypted_password)

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully')
    return redirect('/login')

# Templates
LOGIN_TEMPLATE = '''{% extends "base_new.html" %}
{% block title %}Login - Secure Vault{% endblock %}
{% block auth_content %}
<div class="card">
    <div class="text-center mb-2">
        <h1 style="font-size: 1.5rem; font-weight: 600; margin-bottom: 0.5rem;">Welcome Back</h1>
        <p class="security-hint">Enter your master password to unlock your vault</p>
    </div>
    <form method="POST">
        <div class="form-group">
            <label class="form-label" for="email">Email</label>
            <input type="email" id="email" name="email" class="form-input" placeholder="your@email.com" required>
        </div>
        <div class="form-group">
            <label class="form-label" for="password">Master Password</label>
            <input type="password" id="password" name="password" class="form-input" placeholder="Enter your master password" required>
        </div>
        <button type="submit" class="btn btn-primary" style="width: 100%; margin-bottom: 1rem;">Unlock Vault</button>
    </form>
    <div class="text-center">
        <p class="security-hint">Don't have an account? <a href="/register" style="color: var(--accent-blue);">Create one</a></p>
    </div>
</div>
{% endblock %}'''

REGISTER_TEMPLATE = '''{% extends "base_new.html" %}
{% block title %}Create Account - Secure Vault{% endblock %}
{% block auth_content %}
<div class="card">
    <div class="text-center mb-2">
        <h1 style="font-size: 1.5rem; font-weight: 600; margin-bottom: 0.5rem;">Create Your Vault</h1>
        <p class="security-hint">Your master password encrypts everything - choose wisely</p>
    </div>
    <form method="POST">
        <div class="form-group">
            <label class="form-label" for="email">Email</label>
            <input type="email" id="email" name="email" class="form-input" placeholder="your@email.com" required>
        </div>
        <div class="form-group">
            <label class="form-label" for="password">Master Password</label>
            <input type="password" id="password" name="password" class="form-input" placeholder="Create a strong master password" required minlength="8">
            <div class="security-hint mt-1">Minimum 8 characters. This cannot be recovered if lost.</div>
        </div>
        <div class="form-group">
            <label class="form-label" for="confirm_password">Confirm Password</label>
            <input type="password" id="confirm_password" name="confirm_password" class="form-input" placeholder="Confirm your master password" required>
        </div>
        <button type="submit" class="btn btn-primary" style="width: 100%; margin-bottom: 1rem;">Create Vault</button>
    </form>
    <div class="text-center">
        <p class="security-hint">Already have an account? <a href="/login" style="color: var(--accent-blue);">Sign in</a></p>
    </div>
</div>
{% endblock %}'''

DASHBOARD_TEMPLATE = '''{% extends "base_new.html" %}
{% block title %}Vault Dashboard - Secure Vault{% endblock %}
{% block content %}
<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
    <h1 style="font-size: 1.75rem; font-weight: 600;">Your Vault</h1>
    <div class="security-hint">{{ entries|length }} credential{{ 's' if entries|length != 1 else '' }} stored</div>
</div>
{% if entries %}
<div class="vault-grid">
    {% for entry in entries %}
    <div class="vault-item">
        <div class="vault-info">
            <h3>{{ entry[2] }}</h3>
            <p>{{ entry[3] }}</p>
            <div class="security-hint">Added {{ entry[6][:10] }}</div>
        </div>
        <div class="vault-actions">
            <a href="/view/{{ entry[0] }}" class="btn btn-secondary btn-small">View</a>
        </div>
    </div>
    {% endfor %}
</div>
{% else %}
<div class="card text-center" style="margin-top: 4rem;">
    <h2 style="margin-bottom: 0.5rem;">Your vault is empty</h2>
    <p class="security-hint" style="margin-bottom: 1.5rem;">Add your first credential to get started</p>
    <a href="/add" class="btn btn-primary">Add First Credential</a>
</div>
{% endif %}
{% endblock %}'''

ADD_TEMPLATE = '''{% extends "base_new.html" %}
{% block title %}Add Credential - Secure Vault{% endblock %}
{% block content %}
<h1 style="font-size: 1.75rem; font-weight: 600; margin-bottom: 2rem;">Add New Credential</h1>
<div class="card">
    <form method="POST">
        <div class="form-group">
            <label class="form-label" for="site">Website or Service</label>
            <input type="text" id="site" name="site" class="form-input" placeholder="github.com" required>
        </div>
        <div class="form-group">
            <label class="form-label" for="username">Username or Email</label>
            <input type="text" id="username" name="username" class="form-input" placeholder="your-username" required>
        </div>
        <div class="form-group">
            <label class="form-label" for="password">Password</label>
            <input type="password" id="password" name="password" class="form-input" placeholder="Enter password" required>
        </div>
        <div style="display: flex; gap: 1rem;">
            <button type="submit" class="btn btn-primary" style="flex: 1;">Save Credential</button>
            <a href="/dashboard" class="btn btn-secondary">Cancel</a>
        </div>
    </form>
</div>
{% endblock %}'''

VIEW_TEMPLATE = '''{% extends "base_new.html" %}
{% block title %}View Credential - Secure Vault{% endblock %}
{% block content %}
<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
    <h1 style="font-size: 1.75rem; font-weight: 600;">Credential Details</h1>
    <a href="/dashboard" class="btn btn-secondary">← Back</a>
</div>
<div class="card">
    <div class="form-group">
        <label class="form-label">Website</label>
        <div class="password-field" style="color: var(--text-primary);">{{ entry[2] }}</div>
    </div>
    <div class="form-group">
        <label class="form-label">Username</label>
        <div class="password-field" style="color: var(--text-primary);">{{ entry[3] }}</div>
    </div>
    <div class="form-group">
        <label class="form-label">Password</label>
        <div class="password-field">{{ password }}</div>
        <div class="security-hint mt-1">⚠️ Password is visible - handle with care</div>
    </div>
</div>
{% endblock %}'''

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='127.0.0.1', port=5000)