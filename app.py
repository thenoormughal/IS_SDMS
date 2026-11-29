
from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    request,
    flash,
    session,
    g
)

from flask_wtf.csrf import CSRFProtect
from functools import wraps
from datetime import timedelta
from config import Config

from services.auth import (
    validate_registration,
    register_user,
    authenticate_user,
    create_session,
    get_session_user,
    destroy_session
)


app = Flask(__name__)
app.config.from_object(Config)

app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
    hours=Config.SESSION_HOURS
)

app.config["SESSION_REFRESH_EACH_REQUEST"] = False

csrf = CSRFProtect(app)


@app.before_request
def load_current_user():

    g.user = None

    token = session.get("session_token")

    if token:
        g.user = get_session_user(token)

        if not g.user:
            session.clear()


@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "script-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'self'"
    )

    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"

    return response


def login_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if not g.user:
            flash("Please sign in to continue.", "error")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return decorated_function


@app.route("/")
def index():

    if g.user:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():

    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        error = validate_registration(
            username,
            email,
            password,
            confirm_password
        )

        if error:
            flash(error, "error")
            return render_template("register.html")

        success, message = register_user(
            username,
            email,
            password
        )

        if success:
            flash(message, "success")
            return redirect(url_for("login"))

        flash(message, "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = authenticate_user(email, password)

        if not user:
            flash("Invalid email or password.", "error")
            return render_template("login.html")

        destroy_session(session.get("session_token"))
        session.clear()

        session["session_token"] = create_session(user["id"])
        session.permanent = True

        flash("Successfully signed in.", "success")

        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        user=g.user
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    destroy_session(session.get("session_token"))
    session.clear()

    flash("You have been securely signed out.", "success")

    return redirect(url_for("login"))


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
