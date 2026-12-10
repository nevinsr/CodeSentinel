# CWE-20: Improper Input Validation (OWASP A03/A04)

## Overview
Improper Input Validation occurs when external request data, headers, XML, URLs (SSRF), or file uploads are processed without validating type, length, range, format, or safe structure—enabling downstream injection, denial of service, XXE, or SSRF.

## Vulnerable Anti-Pattern
```python
url = request.args.get("target")
resp = requests.get(url)  # Unvalidated SSRF & no timeout
count = int(request.args.get("count"))  # Unbounded allocation / crash
```

## Mitigation & Secure Python Pattern
1. Validate types, bounds, and formats at entry boundaries using strict schema validation (e.g., `pydantic`, explicit `isinstance`, range checks, regex allowlists).
2. Enforce explicit timeouts (`timeout=5`) and scheme/host allowlists on outbound `requests` / `httpx` calls, blocking private/loopback IP ranges (`ipaddress.ip_address(...).is_private`).
3. For XML parsing, replace `xml.etree.ElementTree` / `lxml` defaults with `defusedxml` or explicitly disable entity expansion.
4. Enforce size limits and safe defaults instead of trusting client-supplied sizes or counts.

