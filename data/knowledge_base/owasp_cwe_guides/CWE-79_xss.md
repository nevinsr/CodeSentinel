# CWE-79: Cross-Site Scripting / XSS (OWASP A03:2021 Injection)

## Overview
XSS occurs in Python web apps when untrusted user input is rendered directly into HTML responses via string concatenation, f-strings, `markupsafe.Markup()`, `render_template_string()`, or `|safe` Jinja2 filters without contextual HTML escaping.

## Vulnerable Anti-Pattern
```python
return render_template_string(f"<h1>Hello {username}</h1>")
return f"<div class='msg'>{comment}</div>"
```

## Mitigation & Secure Python Pattern
1. Never construct HTML templates dynamically using user input with `render_template_string()`. Use static template files via **`render_template("page.html", username=username)`** with Jinja2 autoescaping enabled.
2. When building small HTML fragments in Python, escape all untrusted values using **`markupsafe.escape()`** or **`html.escape(val, quote=True)`**.
3. Validate URLs placed in `href`/`src` attributes to allow only `http://` or `https://` schemes (blocking `javascript:` URIs).

```python
from html import escape
from flask import render_template

safe_html = f"<div class='msg'>{escape(comment, quote=True)}</div>"
# Or in Flask:
# return render_template("hello.html", username=username)
```

