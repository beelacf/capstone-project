import sqlite3
import json
import requests
import os
from dotenv import load_dotenv
import time
import hmac
import hashlib
import bcrypt

load_dotenv()
BASE_URL = "https://api.tenrai.org/v1"
DB = "anime.db"
APP_PEPPER = os.getenv("APP_PEPPER").encode("utf-8")

session = requests.Session()
anime_cache = {}

def init_database(conn) -> None:

    cursor = conn.cursor()

    cursor.execute("PRAGMA foreign_keys = ON;")

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS anime (
            mal_id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            title_eng TEXT,
            episodes INTEGER,
            seasons INTEGER,
            description TEXT,
            rating REAL,
            release_year INTEGER,
            image_url TEXT,
            genres TEXT
        );

        CREATE TABLE IF NOT EXISTS genres (
            genre_id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            mal_id INTEGER NOT NULL UNIQUE
        );

        CREATE TABLE IF NOT EXISTS user (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS library (
            library_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,

            FOREIGN KEY (user_id)
                REFERENCES user(user_id),

            UNIQUE (user_id, name)
        );

        CREATE TABLE IF NOT EXISTS user_library (
            mal_id INTEGER NOT NULL,
            library_id INTEGER NOT NULL,

            PRIMARY KEY (mal_id, library_id),

            FOREIGN KEY (mal_id)
                REFERENCES anime(mal_id),

            FOREIGN KEY (library_id)
                REFERENCES library(library_id)
        );
    """)

    conn.commit()

def get_anime_data(mal_id: int) -> dict:

    if mal_id in anime_cache:
        return anime_cache[mal_id]

    response = session.get(f"{BASE_URL}/anime/{mal_id}/full", timeout=20)

    if response.status_code == 429:
        print("Rate limit. 15 seconds of wait")
        time.sleep(15)

    response.raise_for_status()


    data = response.json()["data"]
    anime_cache[mal_id] = data

    return data

def get_anime_per_page(page: int, api_key: str):

    header = {'X-Server-Key': api_key}
    query_params = {'page': page}


    response = session.get(f"{BASE_URL}/anime", headers=header, params=query_params, timeout=15)
    if response.status_code == 429:
        print("Too Many Requests. Sleep for 15 seconds")
        time.sleep(15)

    response.raise_for_status()

    return response.json()

def get_all_catalog(conn, api_key: str):

    page = 405

    while True:

        response = get_anime_per_page(page, api_key)

        for item in response['data']:
            save_anime(conn, item)

        conn.commit()

        print(f"Saved page {page}: {len(response['data'])} anime")

        has_next_page = response['pagination']['has_next_page']
            
        if not has_next_page:
            break

        page += 1


def load_api_key():

    load_dotenv()

    key = os.getenv("TENRAI_API_KEY")

    if not key:
        raise ValueError("Missing TENRAI_API_KEY in env configuration.")

    return key


def get_season_count(mal_id: int) -> int:
    visited = set()
    pending = [mal_id]
    tv_entries = set()

    while pending:
        current_id = pending.pop()

        if current_id in visited:
            continue

        if len(visited) >= 40:
            raise RuntimeError("Season traversal exceeded 40 entries")

        visited.add(current_id)

        data = get_anime_data(current_id)

        if data.get("type") == "TV":
            tv_entries.add(current_id)

        for relation in data.get("relations") or []:
            if relation.get("relation") not in ("Prequel", "Sequel"):
                continue

            for entry in relation.get("entry", []):
                if entry.get("type") != "anime":
                    continue

                related_id = entry["mal_id"]

                if related_id not in visited:
                    pending.append(related_id)

    return len(tv_entries)


def save_genres(conn, genre_data: list) -> str:
    genre_ids = []

    for genre in genre_data:
        mal_id = genre["mal_id"]
        name = genre["name"]

        conn.execute("""
            INSERT INTO genres (
                mal_id, name
            )
            VALUES (?, ?)
            ON CONFLICT(mal_id)
            DO UPDATE SET name = excluded.name
        """, (mal_id, name))

        row = conn.execute("""
            SELECT genre_id
            FROM genres
            WHERE mal_id = ?
        """, (mal_id,)).fetchone()

        genre_ids.append(row[0])

    return json.dumps(genre_ids)


def save_anime(conn, anime: dict):

    mal_id = anime['mal_id']
    img = anime.get("images", "N/A").get("jpg", "N/A")
    # seasons = get_season_count(mal_id)

    seed_data = {
        "mal_id": anime["mal_id"],
        "title": anime.get("title") or anime.get("title_english") or "Unknown",
        "title_eng": anime.get("title_english"),
        "seasons": None,
        "episodes": anime.get("episodes"),
        "release_year": anime.get("year"),
        "description": anime.get("synopsis"),
        "rating": anime.get("score"),
        "image_url": img.get("image_url"),
        "genres": save_genres(conn, anime.get("genres") or []),
    }

    conn.execute("""
        INSERT INTO anime (
            mal_id,
            title,
            title_eng,
            seasons,
            episodes,
            release_year,
            description,
            rating,
            image_url,
            genres
        )
        VALUES (
            :mal_id,
            :title,
            :title_eng,
            :seasons,
            :episodes,
            :release_year,
            :description,
            :rating,
            :image_url,
            :genres
        )
        ON CONFLICT(mal_id)
        DO UPDATE SET
            title = excluded.title,
            title_eng = excluded.title_eng,
            seasons = excluded.seasons,
            episodes = excluded.episodes,
            release_year = excluded.release_year,
            description = excluded.description,
            rating = excluded.rating,
            image_url = excluded.image_url,
            genres = excluded.genres
    """, seed_data)

    return seed_data

## hashing password (for testing) ##

def pepper_password(raw_password: str) -> bytes:
    """
    Mixes password with server pepper via HMAC-SHA256 
    to stay under bcrypt's 72-byte limit.
    """
    return hmac.new(APP_PEPPER,
                    raw_password.encode('utf-8'),
                    hashlib.sha256
                ).hexdigest().encode('utf-8')

def hash_password(raw_password: str) -> str:
    """
    Registers a new user by hashing their password with a pepper and bcrypt.
    """
    peppered = pepper_password(raw_password)
    hashed = bcrypt.hashpw(peppered, bcrypt.gensalt(rounds=12))
    stored_hash = hashed.decode('utf-8')
    
    return stored_hash

def verirfy_password(raw_password: str, stored_hash: str) -> bool:

    peppered = pepper_password(raw_password)

    return bcrypt.checkpw(peppered, stored_hash.encode('utf-8'))


## User login portion ##

def create_user(conn, username: str, email: str, password: str) -> int:

    existing_user = conn.execute("""
        SELECT user_id
        FROM user
        WHERE username = ? OR email = ?
    """, (username, email)).fetchone()

    if existing_user:
        raise ValueError("Username or email already in use.")

    hashed = hash_password(password)

    cursor = conn.execute("""
        INSERT INTO user (username, email, password)
        VALUES (?, ?, ?)
    """, (username, email, hashed))

    return cursor.lastrowid

def user_login(conn, username: str, password: str) -> int:

    existing_user = conn.execute("""
        SELECT user_id, password
        FROM user
        WHERE username = ?
        """, (username,)).fetchone()

    if not existing_user:
        return None

    user_id, stored_hash = existing_user

    if verirfy_password(password, stored_hash):
        return user_id

    return None

    ## Library queries portion ##

def create_library(conn, user_id: int, lib_name: str) -> int:

    lib_name = lib_name.strip()

    if not lib_name:
        raise ValueError("Library must have a name.")

    conn.execute("""
        INSERT INTO library (user_id, name)
        VALUES (?, ?)
        ON CONFLICT(user_id, name) DO NOTHING
    """, (user_id, lib_name))

    row = conn.execute("""
        SELECT library_id
        FROM library
        WHERE user_id = ? AND name = ?
    """, (user_id, lib_name)).fetchone()

    return row[0]

def add_anime_to_library(conn, library_id: int, mal_id: int) -> None:

    conn.execute(""" 
        INSERT OR IGNORE INTO user_library (library_id, mal_id)
        VALUES (?, ?)
    """, (library_id, mal_id))

def remove_anime_from_library(conn, library_id: int, mal_id: int) -> None:
    conn.execute("""
        DELETE FROM user_library
        WHERE library_id = ? AND mal_id = ?
    """, (library_id, mal_id))

def get_library(conn, user_id: int) -> list:

    rows = conn.execute("""
        SELECT library_id, name
        FROM library
        WHERE user_id = ?
        ORDER BY name
    """, (user_id,)).fetchall()

    return rows

def get_anime_from_library(conn, library_id: int) -> list:

    rows = conn.execute("""
        SELECT anime.mal_id, anime.title, anime.episodes, anime.rating, anime.image_url
        FROM anime
        JOIN user_library 
            ON anime.mal_id = user_library.mal_id
        WHERE user_library.library_id = ?
        ORDER BY anime.title
    """, (library_id,)).fetchall()

    return rows

def count_anime_per_library(conn, library_id: int) -> int:

    row = conn.execute("""
        SELECT COUNT(*)
        FROM user_library
        WHERE library_id = ?
    """, (library_id,)).fetchone()

    return row[0]

if __name__ == "__main__":

    with sqlite3.connect(DB) as conn:
        init_database(conn)
        conn.execute("PRAGMA foreign_keys = ON")

        api_key = load_api_key()
        # get_all_catalog(conn, api_key)

        # user_id = create_user(conn, "bebela", "bebela123@gmail.com", "uashduashuasdsahu")
        # print(f"User created. User ID: {user_id}")
        
        # lib_id = create_library(conn, 2, "Goat")
        # print(f"User {2} created library with ID {lib_id}")

        # add_anime_to_library(conn, lib_id, 6)

        # count = count_anime_per_library(conn, lib_id)
        # print(f"Library ID: {lib_id} has {count} animes.")

        # lib = get_library(conn, 1)

        # for _ in lib:
        #     print(f"User {1} has libraries named: {_[1]}")
        #     print(_)