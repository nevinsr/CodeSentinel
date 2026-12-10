# CWE-200: Exposure of Sensitive Information to an Unauthorized Actor (OWASP A01/A02)

## Overview
Information Exposure happens when Python apps return raw stack traces (`traceback.format_exc()`), internal database exceptions, hardcoded API keys/passwords, or sensitive fields (`password_hash`, `secret_token`) in HTTP responses or logs.

## Vulnerable Anti-Pattern
```python
except Exception as exc:
    return {"error": traceback.format_exc(), "db_password": DB_PASS}, 500
```

## Mitigation & Secure Python Pattern
1. Log detailed exceptions internally using `logger.exception(...)` (redacting secrets/tokens), and return generic safe error messages to clients (`{"error": "Internal server error"}`).
2. Never hardcode credentials, JWT secrets, or API keys in source code—load them from environment variables (`os.environ.get(...)`).
3. Explicitly filter/serialize response fields (e.g., Pydantic response models or explicit dict allowlists) rather than returning raw ORM/database rows.
4. Ensure Flask/Django `DEBUG` mode is disabled in production (`debug=False`).

