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
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask import Request
from werkzeug.exceptions import HTTPException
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

from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.exceptions import HTTPException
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

class SecureUploadRequest(Request):

    def _get_file_stream(
        self,
        total_content_length,
        content_type,
        filename=None,
        content_length=None
    ):
        return io.BytesIO()
app = Flask(__name__)
app.config.from_object(Config)
app.request_class = SecureUploadRequest

app.config["MAX_FORM_MEMORY_SIZE"] = 512 * 1024
app.config["MAX_FORM_PARTS"] = 20

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)

# Allow multipart overhead while enforcing a
# strict 10 MiB file limit in validate_file.
app.config["MAX_CONTENT_LENGTH"] = 11 * 1024 * 1024

app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
    hours=Config.SESSION_HOURS
)

app.config["SESSION_REFRESH_EACH_REQUEST"] = False

csrf = CSRFProtect()


@app.before_request
def load_current_user():

    g.user = None

    token = session.get("session_token")

    if token:

        g.user = get_session_user(token)

        if not g.user:
            session.clear()


csrf.init_app(app)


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
            record_security_event("ACCESS_DENIED", "DENIED",
                                  target_id=(request.view_args or {}).get("document_id"),
                                  details="Authentication required.")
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
@limiter.limit("5 per minute", methods=["POST"])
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

            record_security_event("USER_REGISTERED", "FAILED", details="Validation rejected.")
            flash(error, "error")
            return render_template("register.html")

        success, message = register_user(
            username,
            email,
            password
        )

        if success:

            record_security_event("USER_REGISTERED", "SUCCESS", details="Account created.")
            flash(message, "success")
            return redirect(url_for("login"))

        record_security_event("USER_REGISTERED", "FAILED", details="Registration rejected.")
        flash(message, "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():

    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = authenticate_user(email, password)

        if not user:

            record_security_event("LOGIN_FAILED", "FAILED", details="Credentials rejected.")
            flash("Invalid email or password.", "error")
            return render_template("login.html")

        destroy_session(session.get("session_token"))
        session.clear()

        session["session_token"] = create_session(user["id"])
        session.permanent = True

        g.user = user
        record_security_event("LOGIN_SUCCESS", "SUCCESS", target_id=user["id"])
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

            document_id = upload_document(
                request.files.get("document"),
                g.user["id"]
            )

            record_security_event("DOCUMENT_UPLOAD", "SUCCESS", target_id=document_id)
            flash(
                "Document encrypted and uploaded successfully.",
                "success"
            )

            return redirect(url_for("documents"))

        except ValueError as error:
            record_security_event("DOCUMENT_UPLOAD", "FAILED", details="File validation rejected.")
            flash(str(error), "error")
        except HTTPException:
            raise

        except Exception:

            record_security_event("DOCUMENT_UPLOAD", "FAILED", details="Upload error.")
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

        response = send_file(
            io.BytesIO(data),
            mimetype=mime_type,
            as_attachment=True,
            download_name=filename,
            max_age=0
        )
        record_security_event("DOCUMENT_DOWNLOAD", "SUCCESS", target_id=document_id)
        return response

    except DocumentAccessError:

        record_security_event("ACCESS_DENIED", "DENIED", target_id=document_id, details=f"Endpoint: {request.endpoint}")
        abort(404)

    except DocumentIntegrityError:

        record_security_event("INTEGRITY_FAILURE", "TAMPER_ALERT", target_id=document_id)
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

        record_security_event("DOCUMENT_DELETE", "SUCCESS", target_id=document_id)
        flash("Document deleted successfully.", "success")

    except DocumentAccessError:

        record_security_event("ACCESS_DENIED", "DENIED", target_id=document_id, details=f"Endpoint: {request.endpoint}")
        abort(404)

    except Exception:

        record_security_event("DOCUMENT_DELETE", "FAILED", target_id=document_id)
        app.logger.exception("Document deletion failed.")
        flash("Document deletion could not be completed.", "error")

    return redirect(url_for("documents"))


@app.errorhandler(413)
def file_too_large(error):

    record_security_event("REQUEST_TOO_LARGE", "DENIED", details="Request size limit exceeded.")
    return "Upload exceeds the permitted request size.", 413


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    destroy_session(session.get("session_token"))
    session.clear()
    record_security_event("LOGOUT", "SUCCESS")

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

                result = share_document(
                    document_id,
                    g.user["id"],
                    email,
                    role,
                    return_details=True
                )
                username = result["username"]
                record_security_event(
                    result["action"], "SUCCESS", target_id=document_id,
                    details=f"Recipient ID: {result['recipient_id']}; previous: {result['previous_role']}; current: {role}"
                )

                flash(
                    f"Access granted to {username}.",
                    "success"
                )

                return redirect(
                    url_for("share", document_id=document_id)
                )

            except ValueError as error:
                record_security_event("ACCESS_GRANTED", "FAILED", target_id=document_id, details="Permission request rejected.")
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

        record_security_event("ACCESS_DENIED", "DENIED", target_id=document_id, details=f"Endpoint: {request.endpoint}")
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
            record_security_event("ACCESS_REVOKED", "SUCCESS", target_id=document_id, details=f"Recipient ID: {recipient_id}")

            flash(
                "Document access revoked successfully.",
                "success"
            )

        else:

            record_security_event("ACCESS_REVOKED", "FAILED", target_id=document_id, details="No matching permission.")
            flash("No matching permission found.", "error")

    except DocumentAccessError:

        record_security_event("ACCESS_DENIED", "DENIED", target_id=document_id, details=f"Endpoint: {request.endpoint}")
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
        record_security_event("ACCESS_DENIED", "DENIED", target_id=document_id, details=f"Endpoint: {request.endpoint}")
        abort(404)

    if request.method == "POST":

        try:

            version = update_document(
                document_id,
                g.user["id"],
                request.files.get("document")
            )

            record_security_event("DOCUMENT_UPDATE", "SUCCESS", target_id=document_id, details=f"Version: {version}")
            flash(
                f"Document updated to version {version}.",
                "success"
            )

            return redirect(url_for("documents"))

        except DocumentAccessError:

            record_security_event("ACCESS_DENIED", "DENIED", target_id=document_id, details=f"Endpoint: {request.endpoint}")
            abort(404)

        except ValueError as error:
            record_security_event("DOCUMENT_UPDATE", "FAILED", target_id=document_id, details="File validation rejected.")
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
            target_id=str(target_id) if target_id is not None else None,
            ip_address=request.remote_addr,
            details=details
        )

        return True

    except Exception:

        app.logger.exception("Security audit logging failed.")
        return False


@app.errorhandler(CSRFError)
def csrf_failure(error):
    record_security_event("CSRF_VALIDATION_FAILED", "DENIED", details="Invalid CSRF token.")
    return "Invalid or expired security token.", 400


@app.errorhandler(500)
def internal_failure(error):
    record_security_event("APPLICATION_ERROR", "FAILED", details=f"Endpoint: {request.endpoint}")
    return "Internal server error.", 500


def admin_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if not g.user:
            record_security_event("ADMIN_ACCESS", "DENIED", details="Authentication required.")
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
        record_security_event("USER_STATUS_CHANGE", "DENIED", target_id=user_id, details="Invalid status.")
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
        record_security_event("USER_STATUS_CHANGE", "DENIED", target_id=user_id)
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

@app.errorhandler(429)
def rate_limit_exceeded(error):

    record_security_event(
        action="RATE_LIMIT_EXCEEDED",
        outcome="DENIED",
        details="Request rate limit exceeded."
    )

    return render_template(
        "security_error.html",
        error_code=429,
        error_title="Too Many Requests",
        error_message=(
            "Too many attempts. "
            "Please wait before trying again."
        )
    ), 429
if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
