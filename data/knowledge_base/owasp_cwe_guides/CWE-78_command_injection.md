# CWE-78: OS Command Injection (OWASP A03:2021 Injection)

## Overview
OS Command Injection occurs when untrusted data is passed into system shell interpreters via `os.system()`, `os.popen()`, `subprocess.run(..., shell=True)`, `subprocess.Popen(..., shell=True)`, or `subprocess.call(..., shell=True)`.

## Vulnerable Anti-Pattern
```python
os.system(f"ping -c 1 {host}")
subprocess.run(f"tar -czf out.tar.gz {user_dir}", shell=True)
```

## Mitigation & Secure Python Pattern
1. Replace `os.system()` and `os.popen()` with `subprocess.run()` using an **argument list** and **`shell=False`** (the default).
2. Avoid invoking `/bin/sh -c` or `cmd.exe /c` with user-controlled strings.
3. Prefer pure-Python standard library APIs (`shutil`, `pathlib`, `tarfile`, `zipfile`) instead of spawning external shell utilities.
4. Validate input values against strict regex/allowlists (e.g., alphanumeric hostnames or allowed subcommands) before passing arguments.

```python
import re, subprocess
if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
    raise ValueError("Invalid host")
subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
```

