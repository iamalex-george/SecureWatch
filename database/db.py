
import sqlite3
import os
import sys

# Add the main SecureWatch project directory to Python's import path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from config import DATABASE_DIR, DATABASE_PATH


def get_connection():
    """
    Create and return a connection to the SecureWatch database.
    """

    os.makedirs(DATABASE_DIR, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    """
    Initialize the SecureWatch SQLite database.
    """

    connection = get_connection()

    try:
        print("SecureWatch database connection successful.")

    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()
