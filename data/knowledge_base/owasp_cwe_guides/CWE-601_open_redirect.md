# CWE-601: URL Redirection to Untrusted Site / Open Redirect (OWASP A01:2021)

## Overview
Open Redirect occurs when a web endpoint reads a `next`, `redirect_url`, or `return_to` query/form parameter and passes it directly into `redirect()` without verifying that the destination is a safe relative path or an explicitly allowlisted host.

## Vulnerable Anti-Pattern
```python
next_url = request.args.get("next", "/")
return redirect(next_url)
```
Note: Attackers bypass naive `startswith("/")` checks using protocol-relative URLs like `//evil.com` or `\\evil.com`.

## Mitigation & Secure Python Pattern
1. Parse the URL with `urllib.parse.urlparse()` (rejecting backslashes and control characters).
2. Allow only **relative paths** where `parsed.scheme == ""` and `parsed.netloc == ""` and the path starts with a single `/`, OR validate `parsed.netloc` against an explicit `ALLOWED_HOSTS` set with `https`/`http` scheme.
3. Fall back safely to `"/"` if validation fails.

```python
from urllib.parse import urlparse
from flask import redirect

ALLOWED_HOSTS = {"app.example.com"}

def safe_redirect_target(raw_url: str) -> str:
    cleaned = (raw_url or "/").replace("\\", "")
    parsed = urlparse(cleaned)
    if not parsed.scheme and not parsed.netloc and cleaned.startswith("/") and not cleaned.startswith("//"):
        return cleaned
    if parsed.scheme in {"http", "https"} and parsed.netloc in ALLOWED_HOSTS:
        return cleaned
    return "/"
```

