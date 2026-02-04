import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def encrypt_password(plaintext_password, encryption_key):
    """Encrypt password using AES-256-GCM
    
    Args:
        plaintext_password: Password to encrypt (string)
        encryption_key: 32-byte encryption key derived from master password
    
    Returns:
        tuple: (ciphertext, nonce) both as bytes
    """
    # Generate random 96-bit nonce (12 bytes) for GCM
    nonce = secrets.token_bytes(12)
    
    # Initialize AES-GCM with 256-bit key
    aesgcm = AESGCM(encryption_key)
    
    # Encrypt password - GCM provides both confidentiality and authenticity
    ciphertext = aesgcm.encrypt(nonce, plaintext_password.encode('utf-8'), None)
    
    return ciphertext, nonce

def decrypt_password(ciphertext, nonce, encryption_key):
    """Decrypt password using AES-256-GCM
    
    Args:
        ciphertext: Encrypted password (bytes)
        nonce: 12-byte nonce used for encryption (bytes)
        encryption_key: 32-byte encryption key
    
    Returns:
        str: Decrypted password
    
    Raises:
        InvalidTag: If ciphertext has been tampered with
    """
    try:
        # Initialize AES-GCM with same key
        aesgcm = AESGCM(encryption_key)
        
        # Decrypt and verify authenticity
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
        
        # Convert back to string
        plaintext_password = plaintext_bytes.decode('utf-8')
        
        # Clear plaintext from memory (best effort)
        plaintext_bytes = b'\x00' * len(plaintext_bytes)
        
        return plaintext_password
        
    except InvalidTag:
        # Ciphertext has been tampered with or key is wrong
        raise ValueError("Failed to decrypt password - data may be corrupted")

def secure_compare(a, b):
    """Constant-time comparison to prevent timing attacks"""
    if len(a) != len(b):
        return False
    
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    
    return result == 0