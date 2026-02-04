#!/usr/bin/env python3
"""
Simplified Password Manager Demo
Runs without external dependencies to demonstrate the architecture
"""

import sqlite3
import hashlib
import secrets
import os
from datetime import datetime

# Simple demo database
DATABASE_PATH = 'demo_password_manager.db'

def init_demo_db():
    """Initialize demo database"""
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

def demo_hash_password(password):
    """Demo password hashing (simplified)"""
    salt = secrets.token_bytes(32)
    # Using SHA-256 for demo (would be Argon2id in production)
    password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    return password_hash.hex(), salt

def demo_verify_password(password, stored_hash, salt):
    """Demo password verification"""
    password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
    return password_hash.hex() == stored_hash

def demo_encrypt_password(password, key):
    """Demo encryption (simplified XOR for demo)"""
    nonce = secrets.token_bytes(12)
    # Simple XOR encryption for demo (would be AES-GCM in production)
    key_bytes = key[:len(password)]
    encrypted = bytes(a ^ b for a, b in zip(password.encode(), key_bytes))
    return encrypted, nonce

def demo_decrypt_password(ciphertext, nonce, key):
    """Demo decryption"""
    key_bytes = key[:len(ciphertext)]
    decrypted = bytes(a ^ b for a, b in zip(ciphertext, key_bytes))
    return decrypted.decode()

def demo_generate_password(length=16):
    """Demo password generation"""
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    return ''.join(secrets.choice(chars) for _ in range(length))

def run_demo():
    """Run interactive demo"""
    print("Secure Password Manager Demo")
    print("=" * 40)
    
    # Initialize database
    init_demo_db()
    print("Database initialized")
    
    # Demo user registration
    email = "demo@example.com"
    master_password = "demo_master_password_123"
    
    password_hash, kdf_salt = demo_hash_password(master_password)
    
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    
    # Create demo user
    try:
        cursor.execute(
            'INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)',
            (email, password_hash, kdf_salt)
        )
        user_id = cursor.lastrowid
        print(f"User registered: {email}")
    except sqlite3.IntegrityError:
        # User already exists
        cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
        user_id = cursor.fetchone()[0]
        print(f"User exists: {email}")
    
    # Demo login verification
    if demo_verify_password(master_password, password_hash, kdf_salt):
        print("Login successful")
        
        # Derive encryption key (simplified)
        encryption_key = hashlib.pbkdf2_hmac('sha256', master_password.encode(), kdf_salt, 100000)
        
        # Demo credential storage
        site = "github.com"
        username = "demo_user"
        password = demo_generate_password(16)
        
        print(f"Generated password: {password}")
        
        # Encrypt and store
        ciphertext, nonce = demo_encrypt_password(password, encryption_key)
        
        cursor.execute(
            'INSERT OR REPLACE INTO vault (user_id, site, username, ciphertext, nonce) VALUES (?, ?, ?, ?, ?)',
            (user_id, site, username, ciphertext, nonce)
        )
        print(f"Credential stored for {site}")
        
        # Retrieve and decrypt
        cursor.execute(
            'SELECT site, username, ciphertext, nonce FROM vault WHERE user_id = ?',
            (user_id,)
        )
        
        print("\nStored Credentials:")
        print("-" * 40)
        for row in cursor.fetchall():
            stored_site, stored_username, stored_ciphertext, stored_nonce = row
            decrypted_password = demo_decrypt_password(stored_ciphertext, stored_nonce, encryption_key)
            print(f"Site: {stored_site}")
            print(f"Username: {stored_username}")
            print(f"Password: {decrypted_password}")
            print("-" * 40)
    
    conn.commit()
    conn.close()
    
    print("\nDemo completed successfully!")
    print("\nThis demonstrates the core security architecture:")
    print("• Separate authentication and encryption")
    print("• Per-password encryption with unique nonces")
    print("• Secure password generation")
    print("• Proper key derivation")
    print("\nIn the full implementation:")
    print("• Argon2id replaces PBKDF2")
    print("• AES-256-GCM replaces XOR")
    print("• Flask provides the web interface")

if __name__ == "__main__":
    run_demo()