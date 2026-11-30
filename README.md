# Secure Document Management System (SDMS)

CS3002 — Information Security | FAST-NUCES, Chiniot-Faisalabad | Individual project: 22F-3634

A local Flask prototype demonstrating confidentiality, integrity, authentication, document-level authorization and accountability. Repository: https://github.com/thenoormughal/IS_SDMS

## Features and architecture

Python 3.14, Flask, Jinja2, MariaDB (XAMPP), PyMySQL and the Python cryptography library. MariaDB stores metadata, bcrypt password hashes, hashed session tokens, permissions and audit records. The non-public `encrypted_storage/` directory stores encrypted payloads. AES-256-GCM uses a fresh 32-byte document key and 12-byte nonce per upload/replacement, with document UUID as associated data; AES Key Wrap protects the document key. SHA-256 and GCM verify integrity. HMAC-SHA256 audit chaining and a signed local checkpoint detect record manipulation. CSRF protection, bounded in-memory uploads and login/registration rate limits supplement authorization.

| Action | Owner | Editor | Viewer | Admin without grant |
|---|---|---|---|---|
| List/read/download document | Yes | Yes | Yes | No |
| Replace document | Yes | Yes | No | No |
| Share/change/revoke/delete | Yes | No | No | No |

System administrators manage accounts and audit logs; they can also own documents or receive explicit grants like other users.

## Windows setup (fresh installation)

Install Python 3.14 and XAMPP with MariaDB. Start MySQL in XAMPP; Apache is optional for phpMyAdmin. Extract the ZIP or clone the repository, then open PowerShell in the project directory.

```powershell
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Adjust the MariaDB executable path below to your XAMPP installation. Run the schema on a fresh database using an authorized database administrator. Add `-p` if root has a password.

```powershell
cmd /c 'D:\XAMP\mysql\bin\mysql.exe -h 127.0.0.1 -P 3306 -u root < database\schema.sql'
& "D:\XAMP\mysql\bin\mysql.exe" -h 127.0.0.1 -P 3306 -u root
```

In the MariaDB console, replace the placeholder with a unique strong password before executing (do not reuse an existing account or password):

```sql
CREATE USER 'sdms_app'@'localhost' IDENTIFIED BY 'REPLACE_WITH_UNIQUE_PASSWORD';
GRANT SELECT, INSERT ON sdms_db.* TO 'sdms_app'@'localhost';
GRANT UPDATE, DELETE ON sdms_db.users TO 'sdms_app'@'localhost';
GRANT UPDATE, DELETE ON sdms_db.documents TO 'sdms_app'@'localhost';
GRANT UPDATE, DELETE ON sdms_db.document_permissions TO 'sdms_app'@'localhost';
GRANT UPDATE, DELETE ON sdms_db.user_sessions TO 'sdms_app'@'localhost';
SHOW GRANTS FOR 'sdms_app'@'localhost';
EXIT;
```

Create local configuration **only for a fresh installation**. Never overwrite keys on an existing installation.

```powershell
Copy-Item .env.example .env
python -c "import secrets; print('\n'.join(secrets.token_hex(32) for _ in range(3)))"
notepad .env
```

Set DB_PASSWORD to the chosen database password and replace SECRET_KEY, MASTER_KEY and AUDIT_KEY with the three distinct generated hex values. Keep `.env` private. Use COOKIE_SECURE=0 for loopback HTTP only; production requires HTTPS and secure cookies.

```powershell
python -m database.connection
python -c "from services.audit import initialize_audit; initialize_audit()"
python create_admin.py
python -m pytest tests -v
python app.py
```

Open http://127.0.0.1:5000/ and register two ordinary test accounts. Create an administrator using the interactive script above; no default credentials are supplied. Upload only dummy files for demonstrations (10 MiB maximum per file).

## Demonstration and validation

Use two separate browser sessions to demonstrate private access denial, identifier manipulation, encrypted storage, ciphertext tampering (restore a dummy-file backup afterward), privilege misuse, revocation and audit protection. Evidence is in `docs/attack_evidence/`. Historical project results: 45/45 automated tests passed; seven scenarios passed as reported; 41 audit records verified at the final recorded check. These are not a guarantee of overall security. Direct unauthorized Delete/Revoke POST tests remain unverified. Run tests again on your own installation.

```powershell
python -m pip check
python -m pytest tests -v
python -c "from services.audit import verify_audit_chain; print(verify_audit_chain())"
```

## Limitations and safe operation

Local development prototype, not production-ready. Host compromise can expose keys and plaintext in memory; metadata is not encrypted. Revocation cannot erase previously downloaded copies. Replacement increments a version counter without retaining old versions. Rate limiting uses process memory. Database/filesystem changes and audit checkpoint updates are not atomic across storage systems; recovery procedures are needed. Audit record IDs are ordered but not individually included in the HMAC. Keep protected backups of keys, database, ciphertext and checkpoint together. Never reset the checkpoint to hide an integrity failure. Do not commit `.env`, real documents, session tokens, database dumps or private keys.

## Source organization and acknowledgements

`app.py`: routes and request controls; `config.py`: environment configuration; `services/`: authentication, cryptography, documents, permissions, sharing, administration and audit; `database/`: schema and connection; `templates/` and `static/`: UI; `tests/`: automated checks.

Technical references: [Flask](https://flask.palletsprojects.com/), [cryptography](https://cryptography.io/), [bcrypt](https://github.com/pyca/bcrypt), [PyMySQL](https://pymysql.readthedocs.io/), [MariaDB](https://mariadb.com/kb/en/), [Flask-WTF](https://flask-wtf.readthedocs.io/), [Flask-Limiter](https://flask-limiter.readthedocs.io/), [pytest](https://docs.pytest.org/), [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/), [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394). ChatGPT assisted with implementation and documentation; the student should verify and understand all submitted work.
