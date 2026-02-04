from flask import Blueprint, render_template, request, redirect, url_for, session, flash
from models import User
from auth.security import hash_master_password, verify_master_password, derive_encryption_key
import time

auth_bp = Blueprint('auth', __name__)

# Simple rate limiting - track failed attempts per IP
failed_attempts = {}
RATE_LIMIT_ATTEMPTS = 5
RATE_LIMIT_WINDOW = 300  # 5 minutes

def is_rate_limited(ip):
    """Check if IP is rate limited"""
    if ip not in failed_attempts:
        return False
    
    attempts, last_attempt = failed_attempts[ip]
    
    # Reset if window expired
    if time.time() - last_attempt > RATE_LIMIT_WINDOW:
        del failed_attempts[ip]
        return False
    
    return attempts >= RATE_LIMIT_ATTEMPTS

def record_failed_attempt(ip):
    """Record failed login attempt"""
    current_time = time.time()
    
    if ip in failed_attempts:
        attempts, _ = failed_attempts[ip]
        failed_attempts[ip] = (attempts + 1, current_time)
    else:
        failed_attempts[ip] = (1, current_time)

def clear_failed_attempts(ip):
    """Clear failed attempts on successful login"""
    if ip in failed_attempts:
        del failed_attempts[ip]

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        # Basic validation
        if not email or not password:
            flash('Email and password are required')
            return render_template('register.html')
        
        if password != confirm_password:
            flash('Passwords do not match')
            return render_template('register.html')
        
        if len(password) < 8:
            flash('Password must be at least 8 characters')
            return render_template('register.html')
        
        # Check if user exists
        if User.get_by_email(email):
            flash('Email already registered')
            return render_template('register.html')
        
        try:
            # Hash password and generate salt for key derivation
            password_hash, kdf_salt = hash_master_password(password)
            
            # Create user
            User.create(email, password_hash, kdf_salt)
            
            flash('Registration successful! Please log in.')
            return redirect(url_for('auth.login'))
            
        except Exception as e:
            flash('Registration failed')
            return render_template('register.html')
    
    return render_template('register.html')

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        client_ip = request.environ.get('REMOTE_ADDR', 'unknown')
        
        # Check rate limiting
        if is_rate_limited(client_ip):
            flash('Too many failed attempts. Please try again later.')
            return render_template('login.html')
        
        email = request.form['email'].strip().lower()
        password = request.form['password']
        
        if not email or not password:
            flash('Email and password are required')
            return render_template('login.html')
        
        # Get user
        user = User.get_by_email(email)
        
        if user and verify_master_password(password, user['password_hash']):
            # Successful login
            clear_failed_attempts(client_ip)
            
            # Derive encryption key and store in session
            encryption_key = derive_encryption_key(password, user['kdf_salt'])
            
            # Store user session
            session['user_id'] = user['id']
            session['user_email'] = user['email']
            session['encryption_key'] = encryption_key  # In memory only
            
            # Clear password from memory (best effort)
            password = None
            
            return redirect(url_for('vault.dashboard'))
        else:
            # Failed login
            record_failed_attempt(client_ip)
            flash('Invalid email or password')
    
    return render_template('login.html')

@auth_bp.route('/logout')
def logout():
    # Clear encryption key from session
    if 'encryption_key' in session:
        # Overwrite key in memory (best effort)
        session['encryption_key'] = b'\x00' * 32
        
    # Clear entire session
    session.clear()
    
    flash('Logged out successfully')
    return redirect(url_for('auth.login'))

def login_required(f):
    """Decorator to require login for routes"""
    from functools import wraps
    
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or 'encryption_key' not in session:
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated_function