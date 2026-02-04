from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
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

def generate_password(length=16, uppercase=True, lowercase=True, digits=True, symbols=True):
    chars = ""
    if uppercase: chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if lowercase: chars += "abcdefghijklmnopqrstuvwxyz"
    if digits: chars += "0123456789"
    if symbols: chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    if not chars:
        raise ValueError("At least one character type must be selected")
    
    return ''.join(secrets.choice(chars) for _ in range(length))

def calculate_entropy(length, charset_size):
    import math
    return length * math.log2(charset_size)

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        if password != confirm_password:
            flash('Passwords do not match')
            return render_template('register_new.html')
        
        if len(password) < 8:
            flash('Password must be at least 8 characters')
            return render_template('register_new.html')
        
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        
        if cursor.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone():
            flash('Email already registered')
            conn.close()
            return render_template('register_new.html')
        
        password_hash, kdf_salt = hash_password(password)
        cursor.execute('INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)',
                      (email, password_hash, kdf_salt))
        conn.commit()
        conn.close()
        
        flash('Registration successful! Please log in.')
        return redirect(url_for('login'))
    
    return render_template('register_new.html')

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
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password')
    
    return render_template('login_new.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    entries = cursor.execute('SELECT * FROM vault WHERE user_id = ? ORDER BY site', (session['user_id'],)).fetchall()
    conn.close()
    
    return render_template('dashboard_new.html', entries=entries)

@app.route('/add', methods=['GET', 'POST'])
def add_credential():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        site = request.form['site'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        
        if not all([site, username, password]):
            flash('All fields are required')
            return render_template('add_credential_new.html')
        
        encryption_key = session['encryption_key']
        ciphertext, nonce = encrypt_password(password, encryption_key)
        
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute('INSERT INTO vault (user_id, site, username, ciphertext, nonce) VALUES (?, ?, ?, ?, ?)',
                      (session['user_id'], site, username, ciphertext, nonce))
        conn.commit()
        conn.close()
        
        flash('Credential added successfully')
        return redirect(url_for('dashboard'))
    
    return render_template('add_credential_new.html')

@app.route('/view/<int:entry_id>')
def view_credential(entry_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    entry = cursor.execute('SELECT * FROM vault WHERE id = ? AND user_id = ?', 
                          (entry_id, session['user_id'])).fetchone()
    conn.close()
    
    if not entry:
        flash('Credential not found')
        return redirect(url_for('dashboard'))
    
    encryption_key = session['encryption_key']
    decrypted_password = decrypt_password(entry[4], entry[5], encryption_key)
    
    credential = {
        'id': entry[0],
        'site': entry[2],
        'username': entry[3],
        'password': decrypted_password,
        'created_at': entry[6]
    }
    
    return render_template('view_credential_new.html', credential=credential)

@app.route('/edit/<int:entry_id>', methods=['GET', 'POST'])
def edit_credential(entry_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    entry = cursor.execute('SELECT * FROM vault WHERE id = ? AND user_id = ?', 
                          (entry_id, session['user_id'])).fetchone()
    
    if not entry:
        flash('Credential not found')
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        site = request.form['site'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        
        encryption_key = session['encryption_key']
        ciphertext, nonce = encrypt_password(password, encryption_key)
        
        cursor.execute('UPDATE vault SET site = ?, username = ?, ciphertext = ?, nonce = ? WHERE id = ? AND user_id = ?',
                      (site, username, ciphertext, nonce, entry_id, session['user_id']))
        conn.commit()
        conn.close()
        
        flash('Credential updated successfully')
        return redirect(url_for('dashboard'))
    
    # Decrypt for editing
    encryption_key = session['encryption_key']
    decrypted_password = decrypt_password(entry[4], entry[5], encryption_key)
    
    credential = {
        'id': entry[0],
        'site': entry[2],
        'username': entry[3],
        'password': decrypted_password
    }
    
    conn.close()
    return render_template('edit_credential_new.html', credential=credential)

@app.route('/delete/<int:entry_id>', methods=['POST'])
def delete_credential(entry_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    cursor.execute('DELETE FROM vault WHERE id = ? AND user_id = ?', (entry_id, session['user_id']))
    conn.commit()
    conn.close()
    
    flash('Credential deleted successfully')
    return redirect(url_for('dashboard'))

@app.route('/api/generate-password', methods=['POST'])
def generate_password_api():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        length = int(request.form.get('length', 16))
        uppercase = request.form.get('uppercase') == 'on'
        lowercase = request.form.get('lowercase') == 'on'
        digits = request.form.get('digits') == 'on'
        symbols = request.form.get('symbols') == 'on'
        
        if length < 4 or length > 128:
            return jsonify({'error': 'Length must be between 4 and 128'}), 400
        
        password = generate_password(length, uppercase, lowercase, digits, symbols)
        
        # Calculate entropy
        charset_size = 0
        if uppercase: charset_size += 26
        if lowercase: charset_size += 26
        if digits: charset_size += 10
        if symbols: charset_size += 21
        
        entropy = calculate_entropy(length, charset_size)
        
        return jsonify({
            'password': password,
            'entropy': round(entropy, 1)
        })
        
    except Exception as e:
        return jsonify({'error': 'Failed to generate password'}), 500

@app.route('/api/password/<int:entry_id>')
def get_password_api(entry_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    entry = cursor.execute('SELECT * FROM vault WHERE id = ? AND user_id = ?', 
                          (entry_id, session['user_id'])).fetchone()
    conn.close()
    
    if not entry:
        return jsonify({'error': 'Credential not found'}), 404
    
    encryption_key = session['encryption_key']
    decrypted_password = decrypt_password(entry[4], entry[5], encryption_key)
    
    return jsonify({'password': decrypted_password})

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully')
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='127.0.0.1', port=5000)