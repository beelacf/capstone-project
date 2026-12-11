from flask import Flask, render_template, request, session, redirect, url_for, flash
import os
from dotenv import load_dotenv
import sqlite3
from capstone_project import DB, create_user, user_login, create_library, add_anime_to_library, get_library, remove_anime_from_library, get_anime_from_library, count_anime_per_library

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise ValueError("Missing SECRET_KEY in .env")

SORT_OPTIONS = {
    'rating': 'rating DESC, title COLLATE NOCASE, mal_id',
    'title': "COALESCE(NULLIF(title_eng, ''), title) COLLATE NOCASE, mal_id",
}

PER_PAGE = 24

def get_database():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    return conn

@app.route('/')
def home():

    conn = get_database()
    anime_cards = conn.execute("SELECT * FROM anime WHERE rating IS NOT NULL " 
                         "ORDER BY rating DESC LIMIT 12").fetchall()
    conn.close()

    return render_template('index.html', anime_cards=anime_cards)


@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/contact')
def contact():
    return render_template('contact.html')


@app.route('/join', methods=['GET', 'POST'])
def join():

    error = None

    if request.method == 'POST':

        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not username or not email or not password or not confirm_password:
            error = "Please fill out all fields."
        elif password != confirm_password:
            error = "Passwords do not match."

        else:
            conn = get_database()

            try:
                user_id = create_user(conn, username, email, password)

                create_library(conn, user_id, "My Anime")

                conn.commit()

                session['user_id'] = user_id

                return redirect(url_for('home'))

            except ValueError as e:
                conn.rollback()
                error = str(e)

            finally:
                conn.close()

    return render_template('join.html', error=error)

@app.route('/login', methods=['GET', 'POST'])
def login():

    error = None

    if request.method == 'POST':

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        conn = get_database()

        try:
            user_id = user_login(conn, username, password)

            if user_id is None:
                error = "Invalid username or password."

            else:
                session['user_id'] = user_id
                return redirect(url_for('home'))

        finally:
            conn.close()

    return render_template('login.html', error=error)

@app.route('/dashboard')
def dashboard():

    user_id = session.get('user_id')

    if not user_id:
        return redirect(url_for('login'))

    conn = get_database()

    try:
        user = conn.execute("""
            SELECT username
            FROM user
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        libraries = get_library(conn, user_id)

        library_data = []

        for library in libraries:
            library_data.append({
                'library_id': library['library_id'],
                'name': library['name'],
                'count': count_anime_per_library(
                    conn, library['library_id']
                )
            })

    finally:
        conn.close()

    return render_template('dashboard.html', username=user['username'], libraries=library_data)

@app.route('/library/<int:library_id>')
def view_library(library_id):

    user_id = session.get('user_id')

    if not user_id:
        return redirect(url_for('login'))

    conn = get_database()

    try:
        libraries = get_library(conn, user_id)

        library = None

        for lib in libraries:
            if lib['library_id'] == library_id:
                library = lib

        if library is None:
            return redirect(url_for('dashboard'))

        anime_list = get_anime_from_library(conn, library_id)

    finally:
        conn.close()

    return render_template('library.html', library=library, anime_list=anime_list)

@app.route('/library/create', methods=['POST'])
def create_library_dashboad():

    user_id = session.get('user_id')

    if not user_id:
        return redirect(url_for('login'))

    name = request.form.get('name', '').strip()

    if not name:
        flash("Please enter a library name.")
        return redirect(url_for('dashboard'))

    conn = get_database()

    try:
        create_library(conn, user_id, name)
        conn.commit()
    except ValueError:
        flash("You already have a library with that name.")
    finally:
        conn.close()

    return redirect(url_for('dashboard'))

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return redirect(url_for('home'))


@app.route('/anime')
def anime():

    search_query = request.args.get('q', '').strip()

    conn = get_database()

    try:
        libraries = get_library(conn, session['user_id']) if session.get('user_id') else []

        if search_query:
            search_pattern = f"%{search_query}%"

            anime_results = conn.execute("""
                SELECT *
                FROM anime
                WHERE title LIKE ?
                   OR title_eng LIKE ?
                ORDER BY rating DESC
            """, (search_pattern, search_pattern)).fetchall()

        else:
            anime_results = []

    finally:
        conn.close()

    return render_template('anime.html', anime_results=anime_results, search_query=search_query, libraries=libraries)

@app.post('/add_anime')
def add_anime():
    user_id = session.get('user_id')
    if not user_id:
        flash("Must be signed in to add anime to library!")

    mal_id = request.form.get('mal_id', type=int)
    library_id = request.form.get('library_id', type=int)
    new_name = request.form.get('new_name', '').strip()

    with get_database() as conn:
        if new_name:
            library_id = create_library(conn, user_id, new_name)
        elif not any(lib['library_id'] == library_id
                     for lib in get_library(conn, user_id)):
            return "Invalid library", 400
        add_anime_to_library(conn, library_id, mal_id)

    return "Success"

@app.post('/remove_anime')
def remove_anime():

    user_id = session.get('user_id')

    if not user_id:
        return "Unauthorized", 401

    library_id = request.form.get('library_id', type=int)
    mal_id = request.form.get('mal_id', type=int)

    conn = get_database()

    try:
        libraries = get_library(conn, user_id)

        if not any(lib['library_id'] == library_id for lib in libraries):
            return "Unauthorized", 403

        remove_anime_from_library(conn, library_id, mal_id)
        conn.commit()

    finally:
        conn.close()

    return redirect(url_for('view_library', library_id=library_id))

if __name__ == '__main__':
    app.run(debug=True)