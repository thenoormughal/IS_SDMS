
import io

from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    request,
    flash,
    session,
    g,
    send_file,
    abort
)
from services.sharing import (
    share_document,
    get_shared_users,
    revoke_access
)
from services.admin import (
    is_admin,
    get_admin_statistics,
    get_users,
    set_user_status,
    AdminAccessError
)

from services.audit import (
    log_event,
    verify_audit_chain,
    get_audit_logs
)

from services.documents import update_document
from services.permissions import has_permission
from database.connection import get_db_connection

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

from services.documents import (
    upload_document,
    list_documents,
    download_document,
    delete_document,
    DocumentAccessError,
    DocumentIntegrityError
)


app = Flask(__name__)
app.config.from_object(Config)

# Allow multipart overhead while enforcing a
# strict 10 MiB file limit in validate_file.
app.config["MAX_CONTENT_LENGTH"] = 11 * 1024 * 1024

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

    documents = list_documents(g.user["id"])

    owned = [
        d for d in documents
        if d["access_role"] == "owner"
    ]

    shared = [
        d for d in documents
        if d["access_role"] != "owner"
    ]

    return render_template(
        "dashboard.html",
        user=g.user,
        documents=documents[:5],
        owned_count=len(owned),
        shared_count=len(shared)
    )


@app.route("/documents")
@login_required
def documents():

    all_documents = list_documents(g.user["id"])

    scope = request.args.get("scope", "all")

    if scope == "owned":

        all_documents = [
            d for d in all_documents
            if d["access_role"] == "owner"
        ]

    elif scope == "shared":

        all_documents = [
            d for d in all_documents
            if d["access_role"] != "owner"
        ]

    return render_template(
        "documents.html",
        user=g.user,
        documents=all_documents,
        scope=scope
    )


@app.route("/documents/upload", methods=["GET", "POST"])
@login_required
def upload():

    if request.method == "POST":

        try:

            upload_document(
                request.files.get("document"),
                g.user["id"]
            )

            flash(
                "Document encrypted and uploaded successfully.",
                "success"
            )

            return redirect(url_for("documents"))

        except ValueError as error:

            flash(str(error), "error")

        except Exception:

            app.logger.exception("Document upload failed.")
            flash("Document upload failed.", "error")

    return render_template("upload.html", user=g.user)


@app.route("/documents/<uuid:document_id>/download")
@login_required
def download(document_id):

    try:

        data, filename, mime_type = download_document(
            str(document_id),
            g.user["id"]
        )

        return send_file(
            io.BytesIO(data),
            mimetype=mime_type,
            as_attachment=True,
            download_name=filename,
            max_age=0
        )

    except DocumentAccessError:

        abort(404)

    except DocumentIntegrityError:

        app.logger.warning(
            "Document integrity failure: %s",
            document_id
        )

        abort(409, description="Document integrity verification failed.")


@app.route("/documents/<uuid:document_id>/delete", methods=["POST"])
@login_required
def delete(document_id):

    try:

        delete_document(
            str(document_id),
            g.user["id"]
        )

        flash("Document deleted successfully.", "success")

    except DocumentAccessError:

        abort(404)

    except Exception:

        app.logger.exception("Document deletion failed.")
        flash("Document deletion could not be completed.", "error")

    return redirect(url_for("documents"))


@app.errorhandler(413)
def file_too_large(error):

    return "Upload exceeds the permitted request size.", 413


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    destroy_session(session.get("session_token"))
    session.clear()

    flash("You have been securely signed out.", "success")

    return redirect(url_for("login"))


@app.route(
    "/documents/<uuid:document_id>/share",
    methods=["GET", "POST"]
)
@login_required
def share(document_id):

    document_id = str(document_id)

    try:

        if request.method == "POST":

            email = request.form.get("email", "")
            role = request.form.get("role", "")

            try:

                username = share_document(
                    document_id,
                    g.user["id"],
                    email,
                    role
                )

                flash(
                    f"Access granted to {username}.",
                    "success"
                )

                return redirect(
                    url_for("share", document_id=document_id)
                )

            except ValueError as error:

                flash(str(error), "error")

        document, shared_users = get_shared_users(
            document_id,
            g.user["id"]
        )

        return render_template(
            "share.html",
            document=document,
            shared_users=shared_users,
            user=g.user
        )

    except DocumentAccessError:

        abort(404)


@app.route(
    "/documents/<uuid:document_id>/revoke/<int:recipient_id>",
    methods=["POST"]
)
@login_required
def revoke(document_id, recipient_id):

    try:

        removed = revoke_access(
            str(document_id),
            g.user["id"],
            recipient_id
        )

        if removed:

            flash(
                "Document access revoked successfully.",
                "success"
            )

        else:

            flash("No matching permission found.", "error")

    except DocumentAccessError:

        abort(404)

    return redirect(
        url_for("share", document_id=document_id)
    )


@app.route(
    "/documents/<uuid:document_id>/update",
    methods=["GET", "POST"]
)
@login_required
def update(document_id):

    document_id = str(document_id)

    connection = get_db_connection()

    try:

        with connection.cursor() as cursor:

            allowed = has_permission(
                cursor,
                document_id,
                g.user["id"],
                "update"
            )

    finally:
        connection.close()

    if not allowed:
        abort(404)

    if request.method == "POST":

        try:

            version = update_document(
                document_id,
                g.user["id"],
                request.files.get("document")
            )

            flash(
                f"Document updated to version {version}.",
                "success"
            )

            return redirect(url_for("documents"))

        except DocumentAccessError:

            abort(404)

        except ValueError as error:

            flash(str(error), "error")

    return render_template(
        "update_document.html",
        document_id=document_id,
        user=g.user
    )


def record_security_event(
    action,
    outcome,
    target_id=None,
    details=None
):

    user = getattr(g, "user", None)

    try:

        log_event(
            action=action,
            outcome=outcome,
            actor_id=user["id"] if user else None,
            actor_username=user["username"] if user else None,
            target_id=target_id,
            ip_address=request.remote_addr,
            details=details
        )

        return True

    except Exception:

        app.logger.exception("Security audit logging failed.")
        return False


def admin_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if not g.user:
            return redirect(url_for("login"))

        if not is_admin(g.user):

            record_security_event(
                "ADMIN_ACCESS",
                "DENIED",
                details="Non-administrator attempted admin access."
            )

            abort(403)

        return function(*args, **kwargs)

    return decorated_function


@app.route("/admin")
@admin_required
def admin_dashboard():

    return render_template(
        "admin.html",
        user=g.user,
        stats=get_admin_statistics(),
        users=get_users(),
        integrity=verify_audit_chain()
    )


@app.route(
    "/admin/users/<int:user_id>/status",
    methods=["POST"]
)
@admin_required
def admin_user_status(user_id):

    status = request.form.get("active")

    if status not in ("0", "1"):
        abort(400)

    active = int(status)

    try:

        set_user_status(
            g.user["id"],
            user_id,
            active
        )

        logged = record_security_event(
            action=(
                "USER_ACTIVATED"
                if active
                else "USER_DEACTIVATED"
            ),
            outcome="SUCCESS",
            target_id=user_id
        )

        flash("User account status updated.", "success")

        if not logged:
            flash(
                "Warning: security audit logging failed.",
                "error"
            )

    except AdminAccessError:

        abort(403)

    except ValueError as error:

        record_security_event(
            "USER_STATUS_CHANGE",
            "DENIED",
            target_id=user_id,
            details=str(error)
        )

        flash(str(error), "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/audit")
@admin_required
def admin_audit():

    return render_template(
        "audit_logs.html",
        user=g.user,
        logs=get_audit_logs(200),
        integrity=verify_audit_chain()
    )

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
