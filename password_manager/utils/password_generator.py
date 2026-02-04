import secrets
import string

def generate_password(length=16, uppercase=True, lowercase=True, digits=True, symbols=True):
    """Generate cryptographically secure random password
    
    Args:
        length: Password length (default 16)
        uppercase: Include uppercase letters
        lowercase: Include lowercase letters  
        digits: Include digits
        symbols: Include symbols
    
    Returns:
        str: Generated password
    """
    if length < 1:
        raise ValueError("Password length must be at least 1")
    
    # Build character set based on options
    charset = ""
    
    if uppercase:
        charset += string.ascii_uppercase
    if lowercase:
        charset += string.ascii_lowercase
    if digits:
        charset += string.digits
    if symbols:
        charset += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    if not charset:
        raise ValueError("At least one character type must be selected")
    
    # Generate password using cryptographically secure random
    password = ''.join(secrets.choice(charset) for _ in range(length))
    
    return password

def estimate_entropy(length, charset_size):
    """Estimate password entropy in bits"""
    import math
    return length * math.log2(charset_size)

def get_charset_size(uppercase=True, lowercase=True, digits=True, symbols=True):
    """Calculate total character set size"""
    size = 0
    if uppercase:
        size += 26
    if lowercase:
        size += 26
    if digits:
        size += 10
    if symbols:
        size += 21  # Number of symbols in our set
    return size