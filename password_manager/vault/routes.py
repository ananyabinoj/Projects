from flask import Blueprint, render_template, request, redirect, url_for, session, flash, jsonify
from models import VaultEntry
from vault.crypto import encrypt_password, decrypt_password
from utils.password_generator import generate_password, get_charset_size, estimate_entropy
from auth.routes import login_required

vault_bp = Blueprint('vault', __name__)

@vault_bp.route('/dashboard')
@login_required
def dashboard():
    """Main vault dashboard showing all credentials"""
    user_id = session['user_id']
    entries = VaultEntry.get_by_user(user_id)
    
    # Convert to list of dicts for template
    vault_entries = []
    for entry in entries:
        vault_entries.append({
            'id': entry['id'],
            'site': entry['site'],
            'username': entry['username'],
            'created_at': entry['created_at']
        })
    
    return render_template('dashboard.html', entries=vault_entries)

@vault_bp.route('/add', methods=['GET', 'POST'])
@login_required
def add_credential():
    """Add new encrypted credential"""
    if request.method == 'POST':
        site = request.form['site'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        
        if not site or not username or not password:
            flash('All fields are required')
            return render_template('add_credential.html')
        
        try:
            # Encrypt password
            encryption_key = session['encryption_key']
            ciphertext, nonce = encrypt_password(password, encryption_key)
            
            # Store encrypted credential
            VaultEntry.create(session['user_id'], site, username, ciphertext, nonce)
            
            # Clear password from memory
            password = None
            
            flash('Credential added successfully')
            return redirect(url_for('vault.dashboard'))
            
        except Exception as e:
            flash('Failed to add credential')
            return render_template('add_credential.html')
    
    return render_template('add_credential.html')

@vault_bp.route('/view/<int:entry_id>')
@login_required
def view_credential(entry_id):
    """View and decrypt specific credential"""
    user_id = session['user_id']
    entry = VaultEntry.get_by_id(entry_id, user_id)
    
    if not entry:
        flash('Credential not found')
        return redirect(url_for('vault.dashboard'))
    
    try:
        # Decrypt password
        encryption_key = session['encryption_key']
        decrypted_password = decrypt_password(entry['ciphertext'], entry['nonce'], encryption_key)
        
        credential = {
            'id': entry['id'],
            'site': entry['site'],
            'username': entry['username'],
            'password': decrypted_password,
            'created_at': entry['created_at']
        }
        
        return render_template('view_credential.html', credential=credential)
        
    except Exception as e:
        flash('Failed to decrypt credential')
        return redirect(url_for('vault.dashboard'))

@vault_bp.route('/edit/<int:entry_id>', methods=['GET', 'POST'])
@login_required
def edit_credential(entry_id):
    """Edit existing credential"""
    user_id = session['user_id']
    entry = VaultEntry.get_by_id(entry_id, user_id)
    
    if not entry:
        flash('Credential not found')
        return redirect(url_for('vault.dashboard'))
    
    if request.method == 'POST':
        site = request.form['site'].strip()
        username = request.form['username'].strip()
        password = request.form['password']
        
        if not site or not username or not password:
            flash('All fields are required')
            return render_template('edit_credential.html', entry=entry)
        
        try:
            # Encrypt new password
            encryption_key = session['encryption_key']
            ciphertext, nonce = encrypt_password(password, encryption_key)
            
            # Update credential
            VaultEntry.update(entry_id, user_id, site, username, ciphertext, nonce)
            
            # Clear password from memory
            password = None
            
            flash('Credential updated successfully')
            return redirect(url_for('vault.dashboard'))
            
        except Exception as e:
            flash('Failed to update credential')
    
    # For GET request, decrypt current password
    try:
        encryption_key = session['encryption_key']
        current_password = decrypt_password(entry['ciphertext'], entry['nonce'], encryption_key)
        
        credential = {
            'id': entry['id'],
            'site': entry['site'],
            'username': entry['username'],
            'password': current_password
        }
        
        return render_template('edit_credential.html', credential=credential)
        
    except Exception as e:
        flash('Failed to decrypt credential')
        return redirect(url_for('vault.dashboard'))

@vault_bp.route('/delete/<int:entry_id>', methods=['POST'])
@login_required
def delete_credential(entry_id):
    """Delete credential"""
    user_id = session['user_id']
    
    try:
        VaultEntry.delete(entry_id, user_id)
        flash('Credential deleted successfully')
    except Exception as e:
        flash('Failed to delete credential')
    
    return redirect(url_for('vault.dashboard'))

@vault_bp.route('/generate-password', methods=['POST'])
@login_required
def generate_password_api():
    """API endpoint to generate secure password"""
    try:
        length = int(request.form.get('length', 16))
        uppercase = request.form.get('uppercase') == 'on'
        lowercase = request.form.get('lowercase') == 'on'
        digits = request.form.get('digits') == 'on'
        symbols = request.form.get('symbols') == 'on'
        
        # Validate length
        if length < 4 or length > 128:
            return jsonify({'error': 'Length must be between 4 and 128'}), 400
        
        # Generate password
        password = generate_password(length, uppercase, lowercase, digits, symbols)
        
        # Calculate entropy for display
        charset_size = get_charset_size(uppercase, lowercase, digits, symbols)
        entropy = estimate_entropy(length, charset_size)
        
        return jsonify({
            'password': password,
            'entropy': round(entropy, 1)
        })
        
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': 'Failed to generate password'}), 500