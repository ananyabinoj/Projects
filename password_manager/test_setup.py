#!/usr/bin/env python3
"""
Simple test to verify the password manager code structure and logic
"""

def test_imports():
    """Test that our modules can be imported"""
    try:
        # Test security functions
        import sys
        import os
        sys.path.append(os.path.dirname(__file__))
        
        from auth.security import generate_salt, hash_master_password
        from vault.crypto import encrypt_password, decrypt_password
        from utils.password_generator import generate_password
        
        print("✅ All imports successful")
        return True
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False

def test_crypto_functions():
    """Test core cryptographic functions"""
    try:
        # Test password generation
        from utils.password_generator import generate_password
        password = generate_password(16, True, True, True, True)
        assert len(password) == 16
        print(f"✅ Password generation: {password}")
        
        # Test salt generation
        from auth.security import generate_salt
        salt = generate_salt()
        assert len(salt) == 32
        print(f"✅ Salt generation: {len(salt)} bytes")
        
        # Test password hashing
        from auth.security import hash_master_password, verify_master_password
        test_password = "test_master_password_123"
        password_hash, kdf_salt = hash_master_password(test_password)
        assert verify_master_password(test_password, password_hash)
        print("✅ Password hashing and verification")
        
        # Test key derivation and encryption
        from auth.security import derive_encryption_key
        from vault.crypto import encrypt_password, decrypt_password
        
        encryption_key = derive_encryption_key(test_password, kdf_salt)
        assert len(encryption_key) == 32
        
        test_plaintext = "secret_password_to_encrypt"
        ciphertext, nonce = encrypt_password(test_plaintext, encryption_key)
        decrypted = decrypt_password(ciphertext, nonce, encryption_key)
        
        assert decrypted == test_plaintext
        print("✅ Encryption/decryption cycle")
        
        return True
        
    except Exception as e:
        print(f"❌ Crypto test error: {e}")
        return False

def test_database_schema():
    """Test database schema creation"""
    try:
        from models import init_db, User, VaultEntry
        
        # Initialize database
        init_db()
        print("✅ Database schema created")
        
        return True
        
    except Exception as e:
        print(f"❌ Database test error: {e}")
        return False

if __name__ == "__main__":
    print("🔒 Testing Secure Password Manager Components")
    print("=" * 50)
    
    all_tests_passed = True
    
    # Run tests
    all_tests_passed &= test_imports()
    all_tests_passed &= test_crypto_functions()
    all_tests_passed &= test_database_schema()
    
    print("=" * 50)
    if all_tests_passed:
        print("🎉 All tests passed! The password manager is ready to use.")
        print("\nTo run the application:")
        print("1. Install dependencies: pip install -r requirements.txt")
        print("2. Run the app: python app.py")
        print("3. Open http://127.0.0.1:5000 in your browser")
    else:
        print("❌ Some tests failed. Please check the error messages above.")