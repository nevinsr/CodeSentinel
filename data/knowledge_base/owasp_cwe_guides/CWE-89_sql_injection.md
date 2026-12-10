# CWE-89: SQL Injection (OWASP A03:2021 Injection)

## Overview
SQL Injection occurs when untrusted user input is concatenated, interpolated (f-strings, `%`, `.format()`), or directly embedded into SQL statements passed to database drivers (`sqlite3`, `psycopg2`, `mysql.connector`, `SQLAlchemy text()`).

## Vulnerable Anti-Pattern
```python
cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")
cursor.execute("SELECT * FROM orders WHERE id = " + order_id)
```

## Mitigation & Secure Python Pattern
1. Always use **parameterized queries (prepared statements)** with placeholders (`?` for `sqlite3`, `%s` for `psycopg2`/`mysql`, `:param` for `sqlalchemy.text()`).
2. Never pass formatted SQL strings directly to `execute()`, `executemany()`, or ORM `.raw()`.
3. For dynamic identifiers (column/table names, `ORDER BY`), validate against a strict hardcoded allowlist dictionary or set.

```python
cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
```
For SQLAlchemy:
```python
from sqlalchemy import text
conn.execute(text("SELECT * FROM users WHERE username = :u"), {"u": username})
```

