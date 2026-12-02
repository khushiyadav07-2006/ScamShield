
import os
import sqlite3
import ipaddress

from urllib.parse import urlparse
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Secret key
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "local-development-key-change-before-deployment"
)

# Database path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_FOLDER = os.path.join(BASE_DIR, "database")
DATABASE_PATH = os.path.join(DATABASE_FOLDER, "users.db")

# Create database folder if it does not exist
os.makedirs(DATABASE_FOLDER, exist_ok=True)


# Database connection
def get_db():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# Create database table
def create_table():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


# Initialize database when application starts
create_table()


# Home page
@app.route("/")
def home():
    return render_template("index.html")


# Registration page
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form["name"]
        email = request.form["email"]
        password = request.form["password"]

        hashed_password = generate_password_hash(password)

        conn = get_db()

        try:
            conn.execute(
                "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                (name, email, hashed_password)
            )

            conn.commit()
            flash("Registration successful! Please login.")

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Email already registered!")

        finally:
            conn.close()

    return render_template("register.html")


# Login page
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):

            session["user_id"] = user["id"]
            session["user_name"] = user["name"]

            flash("Login successful!")
            return redirect(url_for("home"))

        else:
            flash("Invalid email or password!")

    return render_template("login.html")


# Logout
@app.route("/logout")
def logout():
    session.clear()
    flash("You have logged out.")
    return redirect(url_for("home"))


# URL Checker
@app.route("/check_url", methods=["GET", "POST"])
def check_url():

    result = ""
    message = ""

    if request.method == "POST":

        url = request.form.get("url", "").strip()

        if not url:
            result = "Invalid URL"
            message = "Please enter a website URL."

        else:

            if not url.startswith(("http://", "https://")):
                url = "https://" + url

            parsed = urlparse(url)
            domain = parsed.hostname

            if not domain:
                result = "Invalid URL"
                message = "Please enter a valid website address."

            else:

                reasons = []

                if parsed.scheme != "https":
                    reasons.append("Website does not use HTTPS")

                if "@" in url:
                    reasons.append("URL contains an @ symbol")

                try:
                    ipaddress.ip_address(domain)
                    reasons.append("Website uses an IP address")
                except ValueError:
                    pass

                suspicious_words = [
                    "login", "verify", "free",
                    "claim", "password", "bank"
                ]

                if any(word in url.lower() for word in suspicious_words):
                    reasons.append("URL contains suspicious keywords")

                if len(domain.split(".")) > 4:
                    reasons.append("Domain has too many subdomains")

                if reasons:
                    result = "Suspicious URL"
                    message = "Warning signs: " + ", ".join(reasons)

                else:
                    result = "No obvious warning signs"
                    message = (
                        "Basic scan completed. "
                        "This does not guarantee that the website is safe."
                    )

    return render_template(
        "index.html",
        result=result,
        message=message
    )


# Message Scanner
@app.route("/check-message", methods=["POST"])
def check_message():

    message_text = request.form.get("message", "").lower()

    warnings = []

    suspicious_words = [
        "urgent", "immediately", "blocked",
        "free gift", "winner", "claim your prize",
        "verify your account", "click here",
        "otp", "password", "bank details"
    ]

    for word in suspicious_words:
        if word in message_text:
            warnings.append("Contains suspicious word: " + word)

    if "http://" in message_text or "https://" in message_text:
        warnings.append("Contains a website link")

    if warnings:
        result = "Suspicious Message"
        details = "Warning signs: " + ", ".join(warnings)
    else:
        result = "No obvious warning signs"
        details = "No common warning signs were detected."

    return render_template(
        "index.html",
        result=result,
        message=details
    )


# Email Scanner
@app.route("/check-email", methods=["POST"])
def check_email():

    email_text = request.form.get("email", "").lower()

    warnings = []

    suspicious_words = [
        "urgent", "immediately", "account blocked",
        "verify your account", "password",
        "otp", "bank details", "free prize",
        "claim reward", "click here"
    ]

    for word in suspicious_words:
        if word in email_text:
            warnings.append("Contains suspicious word: " + word)

    if "http://" in email_text or "https://" in email_text:
        warnings.append("Contains a website link")

    if warnings:
        result = "Suspicious Email"
        details = "Warning signs: " + ", ".join(warnings)
    else:
        result = "No obvious warning signs"
        details = "No common warning signs were detected."

    return render_template(
        "index.html",
        result=result,
        message=details
    )


# Run application locally
if __name__ == "__main__":
    app.run(debug=True)
