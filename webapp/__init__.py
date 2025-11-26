import os
from flask import Flask
from dotenv import load_dotenv
from .config import Config
from .extensions import db, migrate, login_manager
from .models import User

# Load .env only once
load_dotenv()

def create_app(config_class=Config):

    app = Flask(__name__)
    app.config.from_object(config_class)

    # ------------------------------
    # Initialize Flask-Caching here
    # ------------------------------
    from .main.routes import cache   # import the SAME cache instance
    app.config['CACHE_TYPE'] = 'simple'
    app.config['CACHE_DEFAULT_TIMEOUT'] = 300
    cache.init_app(app)              # <--- CRITICAL LINE

    # Init extensions
    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)

    # User loader for Flask-Login
    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))

    # Redirect unauthenticated users
    @login_manager.unauthorized_handler
    def unauthorized():
        from flask import redirect, url_for, flash
        flash("Please log in to access this page.", "warning")
        return redirect(url_for('auth.login'))

    # Blueprints
    from .auth.routes import auth_bp
    from .main.routes import main_bp, dashboard_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(dashboard_bp)

    return app
