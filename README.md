# Flask Auth App

A clean Flask starter with user registration, login, logout, protected routes, Bootstrap 5 styling, CSRF protection, and migrations.

## Quick Start

```bash
# 1) Create & activate a virtualenv
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

# 2) Install dependencies
pip install -r requirements.txt

# 3) (Optional) Configure environment
cp .env.example .env
# then edit .env to set a strong SECRET_KEY

# 4) Initialize the database (SQLite by default)
export FLASK_APP=run.py  # Windows PowerShell: $env:FLASK_APP="run.py"
flask db init
flask db migrate -m "Create users table"
flask db upgrade

# 5) Run the app
flask run
# Visit: http://127.0.0.1:5000

# 6) Register a new user
# Go to: http://127.0.0.1:5000/auth/register
```

## Notes
- Default DB is `sqlite:///app.db` in the project folder. Override with `DATABASE_URL` in `.env`.
- Change `SECRET_KEY` in `.env` for production use.
