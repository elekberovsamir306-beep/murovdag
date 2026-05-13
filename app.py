import os
import secrets
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'murovdag-secret-key-2026')
DATABASE = os.path.join(app.root_path, 'database.db')


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(e=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


app.teardown_appcontext(close_db)


def init_db():
    db = get_db()
    db.execute(
        '''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        '''
    )
    db.execute(
        '''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            subject TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        '''
    )
    db.commit()


@app.before_request
def before_request():
    if not os.path.exists(DATABASE):
        open(DATABASE, 'a').close()
    init_db()
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(16)


def verify_csrf():
    token = request.form.get('csrf_token')
    if not token or token != session.get('csrf_token'):
        flash('Form validation failed. Please try again.', 'danger')
        return False
    return True


@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        if not verify_csrf():
            return redirect(url_for('index'))

        name = request.form.get('contact_name', '').strip()
        email = request.form.get('contact_email', '').strip()
        subject = request.form.get('contact_subject', '').strip()
        message = request.form.get('contact_message', '').strip()

        if not all([name, email, subject, message]):
            flash('Please fill in every field before sending your message.', 'warning')
            return redirect(url_for('index'))

        db = get_db()
        db.execute(
            'INSERT INTO messages (name, email, subject, message, created_at) VALUES (?, ?, ?, ?, ?)',
            (name, email, subject, message, datetime.utcnow().isoformat())
        )
        db.commit()
        flash('Message sent. Our team will review it and get back to you soon.', 'success')
        return redirect(url_for('index'))

    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        if not verify_csrf():
            return redirect(url_for('register'))

        fullname = request.form.get('fullname', '').strip()
        email = request.form.get('email', '').strip().lower()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        if not all([fullname, email, username, password, confirm]):
            flash('Please fill in all registration fields.', 'warning')
            return redirect(url_for('register'))

        if password != confirm:
            flash('Passwords do not match. Check and try again.', 'warning')
            return redirect(url_for('register'))

        db = get_db()
        existing_user = db.execute('SELECT id FROM users WHERE username = ? OR email = ?', (username, email)).fetchone()
        if existing_user:
            flash('Email or username already registered. Choose another one.', 'danger')
            return redirect(url_for('register'))

        password_hash = generate_password_hash(password)
        db.execute(
            'INSERT INTO users (fullname, email, username, password_hash, created_at) VALUES (?, ?, ?, ?, ?)',
            (fullname, email, username, password_hash, datetime.utcnow().isoformat())
        )
        db.commit()

        flash('Congratulations! You are pre-registered for MUROVDAĞ. Launch rewards reserved.', 'success')
        return redirect(url_for('register'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if not verify_csrf():
            return redirect(url_for('login'))

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if username == 'admin' and password == 'admin123':
            session.clear()
            session['admin'] = True
            session['username'] = 'admin'
            flash('Admin access granted.', 'success')
            return redirect(url_for('admin_dashboard'))

        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash('Thanks for supporting MUROVDAĞ. Your founder rewards are waiting.', 'success')
            return redirect(url_for('login'))

        flash('Invalid username or password. Please try again.', 'danger')
        return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/admin', methods=['GET', 'POST'])
def admin_dashboard():
    if not session.get('admin'):
        flash('Admin login required to access the dashboard.', 'warning')
        return redirect(url_for('login'))

    query = request.args.get('query', '').strip()
    db = get_db()

    if query:
        users = db.execute(
            "SELECT * FROM users WHERE fullname LIKE ? OR email LIKE ? OR username LIKE ? ORDER BY created_at DESC",
            (f'%{query}%', f'%{query}%', f'%{query}%')
        ).fetchall()
        messages = db.execute(
            "SELECT * FROM messages WHERE name LIKE ? OR email LIKE ? OR subject LIKE ? OR message LIKE ? ORDER BY created_at DESC",
            (f'%{query}%', f'%{query}%', f'%{query}%', f'%{query}%')
        ).fetchall()
    else:
        users = db.execute('SELECT * FROM users ORDER BY created_at DESC').fetchall()
        messages = db.execute('SELECT * FROM messages ORDER BY created_at DESC').fetchall()

    return render_template('admin.html', users=users, messages=messages, query=query)


@app.route('/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    if not session.get('admin'):
        flash('Permission denied.', 'danger')
        return redirect(url_for('login'))

    if not verify_csrf():
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    db.execute('DELETE FROM users WHERE id = ?', (user_id,))
    db.commit()
    flash('User deleted successfully.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/delete_message/<int:message_id>', methods=['POST'])
def delete_message(message_id):
    if not session.get('admin'):
        flash('Permission denied.', 'danger')
        return redirect(url_for('login'))

    if not verify_csrf():
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    db.execute('DELETE FROM messages WHERE id = ?', (message_id,))
    db.commit()
    flash('Message removed from inbox.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(debug=True)
