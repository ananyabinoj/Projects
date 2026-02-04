# Secure Password Manager MVP

A minimal, secure password manager built with Flask, SQLite, and industry-standard cryptography. This implementation prioritizes correctness, clarity, and security over features.

## 🔒 Security Architecture

### Threat Model

**What this protects against:**
- ✅ Database compromise (all passwords encrypted)
- ✅ Password reuse across sites
- ✅ Weak password generation
- ✅ Brute force attacks (Argon2id + rate limiting)
- ✅ Timing attacks (constant-time comparisons)
- ✅ Session hijacking (secure cookies)

**Known limitations:**
- ❌ No protection against malware on user's machine
- ❌ No protection if master password is compromised
- ❌ No multi-factor authentication
- ❌ No protection against physical access to unlocked session
- ❌ Limited protection against advanced persistent threats

### Cryptographic Design

#### 1. Password Hashing (Authentication)
- **Algorithm**: Argon2id
- **Purpose**: Verify user login attempts
- **Parameters**: 3 iterations, 64MB memory, 32-byte output
- **Why Argon2id**: Winner of Password Hashing Competition, resistant to GPU/ASIC attacks

#### 2. Key Derivation (Encryption)
- **Algorithm**: Argon2id (separate instance)
- **Purpose**: Derive encryption key from master password
- **Parameters**: 4 iterations, 128MB memory, 32-byte key
- **Why separate**: Authentication and encryption serve different purposes

#### 3. Symmetric Encryption
- **Algorithm**: AES-256-GCM
- **Key size**: 256 bits (32 bytes)
- **Nonce**: 96 bits (12 bytes), randomly generated per encryption
- **Why AES-GCM**: Provides both confidentiality and authenticity

### Security Flows

```
Registration:
Master Password → Argon2id Hash → Store in DB
                ↓
              Generate Salt → Store in DB

Login:
Master Password + Stored Hash → Argon2id Verify → Success/Fail
Master Password + Stored Salt → Argon2id KDF → Encryption Key (memory only)

Encrypt Password:
Plaintext + Encryption Key → AES-256-GCM → Ciphertext + Nonce → Store in DB

Decrypt Password:
Ciphertext + Nonce + Encryption Key → AES-256-GCM → Plaintext (temporary)
```

## 🚀 Installation & Setup

### Prerequisites
- Python 3.8+
- pip

### Installation

1. **Clone and setup:**
```bash
cd password_manager
pip install -r requirements.txt
```

2. **Run the application:**
```bash
python app.py
```

3. **Access the application:**
Open http://127.0.0.1:5000 in your browser

### Production Deployment

**⚠️ CRITICAL: This is a development setup. For production:**

1. **Set environment variables:**
```bash
export SECRET_KEY="your-secret-key-here"
export FLASK_ENV="production"
```

2. **Enable HTTPS and update session config:**
```python
app.config['SESSION_COOKIE_SECURE'] = True  # Requires HTTPS
```

3. **Use a production WSGI server:**
```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:8000 app:app
```

4. **Secure the database file:**
```bash
chmod 600 password_manager.db
```

## 📁 Project Structure

```
password_manager/
├── app.py                 # Main Flask application
├── models.py              # Database models and schema
├── requirements.txt       # Python dependencies
│
├── auth/
│   ├── routes.py         # Authentication routes (register/login/logout)
│   └── security.py       # Argon2id hashing and key derivation
│
├── vault/
│   ├── routes.py         # Vault CRUD operations
│   └── crypto.py         # AES-256-GCM encryption/decryption
│
├── utils/
│   └── password_generator.py  # Cryptographically secure password generation
│
└── templates/            # Jinja2 HTML templates
    ├── base.html
    ├── login.html
    ├── register.html
    ├── dashboard.html
    ├── add_credential.html
    ├── view_credential.html
    └── edit_credential.html
```

## 🔧 Usage

### 1. Register Account
- Create account with email and strong master password
- Master password is hashed with Argon2id and never stored in plaintext

### 2. Add Credentials
- Store website credentials with automatic AES-256-GCM encryption
- Use built-in password generator for strong passwords

### 3. View/Edit Credentials
- Passwords are decrypted only when explicitly requested
- Automatic security warnings for sensitive operations

### 4. Password Generator
- Cryptographically secure random generation
- Configurable length and character sets
- Entropy calculation for strength assessment

## 🛡️ Security Features

### Authentication Security
- **Argon2id hashing**: Resistant to rainbow table and brute force attacks
- **Rate limiting**: 5 failed attempts per IP, 5-minute lockout
- **Secure sessions**: HTTPOnly, SameSite cookies
- **Session timeout**: 1-hour automatic logout

### Encryption Security
- **AES-256-GCM**: Industry standard authenticated encryption
- **Unique nonces**: Random 96-bit nonce per encryption operation
- **Key derivation**: Separate Argon2id instance for encryption keys
- **Memory protection**: Keys cleared on logout (best effort)

### Application Security
- **CSRF protection**: Flask's built-in CSRF handling
- **XSS prevention**: Template auto-escaping, security headers
- **SQL injection**: Parameterized queries throughout
- **Input validation**: Server-side validation for all inputs

## 🔍 Code Security Review

### Critical Security Decisions

1. **Separate Authentication and Encryption**
   ```python
   # Authentication hash (stored)
   password_hash = AUTH_HASHER.hash(password)
   
   # Encryption key (memory only)
   encryption_key = derive_encryption_key(password, salt)
   ```

2. **Per-Password Encryption**
   ```python
   # Each password gets unique nonce
   nonce = secrets.token_bytes(12)
   ciphertext = aesgcm.encrypt(nonce, password.encode(), None)
   ```

3. **Constant-Time Comparisons**
   ```python
   # Prevents timing attacks
   AUTH_HASHER.verify(stored_hash, password)  # Uses constant-time internally
   ```

### Security Assumptions

- **Master password strength**: Users choose strong master passwords
- **Secure environment**: Application runs in trusted environment
- **HTTPS in production**: All traffic encrypted in transit
- **Database security**: Database file has appropriate permissions

## 🧪 Testing

### Manual Security Testing

1. **Authentication bypass attempts**
2. **SQL injection testing**
3. **Session manipulation**
4. **Brute force testing**
5. **Encryption verification**

### Automated Testing
```bash
# Install test dependencies
pip install pytest pytest-flask

# Run tests (when implemented)
pytest tests/
```

## 📚 Dependencies

- **Flask 2.3.3**: Web framework
- **argon2-cffi 23.1.0**: Argon2id password hashing
- **cryptography 41.0.7**: AES-256-GCM encryption

## 🤝 Contributing

This is an educational/interview project. For production use, consider:

1. **Multi-factor authentication**
2. **Hardware security modules**
3. **Professional security audit**
4. **Comprehensive test suite**
5. **Backup and recovery procedures**

## ⚖️ License

Educational use only. Not recommended for production without professional security review.

## 🔗 References

- [Argon2 Specification](https://tools.ietf.org/html/rfc9106)
- [AES-GCM Security](https://tools.ietf.org/html/rfc5116)
- [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [Flask Security Best Practices](https://flask.palletsprojects.com/en/2.3.x/security/)