import sqlite3
from datetime import datetime
import os

DATABASE_PATH = 'password_manager.db'

def init_db():
    """Initialize database with required schema"""
    conn = sqlite3.connect(DATABASE_PATH)
    cursor = conn.cursor()
    
    # Users table - stores authentication data only
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            kdf_salt BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Vault table - stores encrypted credentials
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

def get_db_connection():
    """Get database connection"""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

class User:
    @staticmethod
    def create(email, password_hash, kdf_salt):
        """Create new user with hashed password and salt"""
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO users (email, password_hash, kdf_salt) VALUES (?, ?, ?)',
            (email, password_hash, kdf_salt)
        )
        user_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return user_id
    
    @staticmethod
    def get_by_email(email):
        """Get user by email for authentication"""
        conn = get_db_connection()
        user = conn.execute(
            'SELECT * FROM users WHERE email = ?', (email,)
        ).fetchone()
        conn.close()
        return user

class VaultEntry:
    @staticmethod
    def create(user_id, site, username, ciphertext, nonce):
        """Store encrypted credential"""
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO vault (user_id, site, username, ciphertext, nonce) VALUES (?, ?, ?, ?, ?)',
            (user_id, site, username, ciphertext, nonce)
        )
        entry_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return entry_id
    
    @staticmethod
    def get_by_user(user_id):
        """Get all vault entries for user"""
        conn = get_db_connection()
        entries = conn.execute(
            'SELECT * FROM vault WHERE user_id = ? ORDER BY site, username',
            (user_id,)
        ).fetchall()
        conn.close()
        return entries
    
    @staticmethod
    def get_by_id(entry_id, user_id):
        """Get specific entry for user"""
        conn = get_db_connection()
        entry = conn.execute(
            'SELECT * FROM vault WHERE id = ? AND user_id = ?',
            (entry_id, user_id)
        ).fetchone()
        conn.close()
        return entry
    
    @staticmethod
    def update(entry_id, user_id, site, username, ciphertext, nonce):
        """Update encrypted credential"""
        conn = get_db_connection()
        conn.execute(
            'UPDATE vault SET site = ?, username = ?, ciphertext = ?, nonce = ? WHERE id = ? AND user_id = ?',
            (site, username, ciphertext, nonce, entry_id, user_id)
        )
        conn.commit()
        conn.close()
    
    @staticmethod
    def delete(entry_id, user_id):
        """Delete credential"""
        conn = get_db_connection()
        conn.execute(
            'DELETE FROM vault WHERE id = ? AND user_id = ?',
            (entry_id, user_id)
        )
        conn.commit()
        conn.close()