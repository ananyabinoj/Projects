from flask import Flask, redirect, url_for
import secrets
import os
from models import init_db
from auth.routes import auth_bp
from vault.routes import vault_bp

def create_app():
    app = Flask(__name__)
    
    # Secure session configuration
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
    app.config['SESSION_COOKIE_SECURE'] = False  # Set to True in production with HTTPS
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 hour
    
    # Initialize database
    init_db()
    
    # Register blueprints
    app.register_blueprint(auth_bp, url_prefix='/auth')
    app.register_blueprint(vault_bp, url_prefix='/vault')
    
    @app.route('/')
    def index():
        return redirect(url_for('auth.login'))
    
    return app

if __name__ == '__main__':
    app = create_app()
    
    # Development server - DO NOT use in production
    app.run(debug=False, host='127.0.0.1', port=5000)