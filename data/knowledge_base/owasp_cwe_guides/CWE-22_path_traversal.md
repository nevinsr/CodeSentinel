# CWE-22: Path Traversal (OWASP A01:2021 Broken Access Control)

## Overview
Path Traversal (Directory Traversal) happens when user-controlled filenames or relative paths (`../`, absolute paths, symlinks) are joined or passed directly into `open()`, `os.path.join()`, `shutil`, or `send_file()`, allowing attackers to read or overwrite arbitrary files outside the intended root directory.

## Vulnerable Anti-Pattern
```python
target = os.path.join(UPLOAD_DIR, filename)
with open(target, "r") as f:
    return f.read()
```
Note: `os.path.join("/srv/uploads", "/etc/passwd")` silently discards `/srv/uploads`!

## Mitigation & Secure Python Pattern
1. Canonicalize both the base directory and the requested path using `Path.resolve()`.
2. Strip directory components with `Path(filename).name` when only flat filenames are expected.
3. Explicitly assert containment using `target.is_relative_to(base_dir)` (Python 3.9+) before opening or serving any file.

```python
from pathlib import Path

BASE_DIR = Path(UPLOAD_DIR).resolve()
safe_name = Path(filename).name
target = (BASE_DIR / safe_name).resolve()
if not target.is_relative_to(BASE_DIR):
    raise ValueError("Path traversal blocked")
with target.open("r", encoding="utf-8") as f:
    return f.read()
```

