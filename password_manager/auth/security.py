import os
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Argon2id configuration for authentication hashing
# Using conservative parameters suitable for authentication
AUTH_HASHER = PasswordHasher(
    time_cost=3,      # 3 iterations
    memory_cost=65536, # 64 MB
    parallelism=1,     # Single thread
    hash_len=32,       # 32 byte hash
    salt_len=16        # 16 byte salt
)

def generate_salt():
    """Generate cryptographically secure random salt"""
    return secrets.token_bytes(32)  # 32 bytes for key derivation

def hash_master_password(password):
    """Hash master password for authentication storage
    
    This is separate from key derivation - used only for login verification.
    Returns (hash_string, salt_bytes) where salt is for key derivation.
    """
    # Generate salt for key derivation (separate from auth hash salt)
    kdf_salt = generate_salt()
    
    # Hash password for authentication (Argon2 handles its own salt internally)
    password_hash = AUTH_HASHER.hash(password)
    
    return password_hash, kdf_salt

def verify_master_password(password, stored_hash):
    """Verify master password against stored hash
    
    Uses constant-time comparison via Argon2's verify method.
    """
    try:
        AUTH_HASHER.verify(stored_hash, password)
        return True
    except VerifyMismatchError:
        return False

def derive_encryption_key(password, salt):
    """Derive 32-byte encryption key from master password
    
    Uses Argon2id with higher parameters than authentication hashing
    since this key protects the entire vault.
    """
    from argon2 import low_level
    
    # Higher security parameters for key derivation
    key = low_level.hash_secret_raw(
        secret=password.encode('utf-8'),
        salt=salt,
        time_cost=4,        # More iterations for key derivation
        memory_cost=131072, # 128 MB for key derivation
        parallelism=1,
        hash_len=32,        # 256-bit key for AES-256
        type=low_level.Type.ID  # Argon2id variant
    )
    
    return key

def clear_sensitive_data(*variables):
    """Attempt to clear sensitive data from memory
    
    Note: Python's garbage collection makes this best-effort only.
    """
    for var in variables:
        if isinstance(var, (str, bytes)):
            # Overwrite with zeros (limited effectiveness in Python)
            try:
                if hasattr(var, '__setitem__'):
                    for i in range(len(var)):
                        var[i] = 0
            except (TypeError, AttributeError):
                pass
        # Set to None to help GC
        var = None