# CWE-264: Permissions, Privileges, and Access Controls (OWASP A01:2021 Broken Access Control)

## Overview
Broken Access Control occurs when routes, API handlers, or internal actions omit authentication checks, fail to verify object-level ownership (IDOR), trust client-supplied role/admin flags, or assign overly permissive file permissions (`0o777`).

## Vulnerable Anti-Pattern
```python
@app.route("/admin/delete_user/<int:uid>", methods=["POST"])
def delete_user(uid):
    db.delete_user(uid)
    return {"status": "deleted"}
```

## Mitigation & Secure Python Pattern
1. Enforce server-side authentication and authorization decorators (`@login_required`, role/permission checks) on every sensitive endpoint.
2. Verify **object ownership** (`record.owner_id == current_user.id` or `current_user.is_admin`) using server-side session/token identity—never trust `user_id` or `is_admin` sent in request JSON/query parameters.
3. Use least-privilege file permissions (`0o600` or `0o700`) via `os.chmod` or `tempfile.mkstemp` instead of `0o777`.

```python
@app.route("/admin/delete_user/<int:uid>", methods=["POST"])
def delete_user(uid):
    user = get_authenticated_user()
    if not user or not user.is_admin:
        abort(403)
    db.delete_user(uid)
    return {"status": "deleted"}
```

