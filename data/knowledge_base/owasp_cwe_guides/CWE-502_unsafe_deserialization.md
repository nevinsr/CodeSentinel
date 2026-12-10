# CWE-502: Deserialization of Untrusted Data (OWASP A08:2021 Software and Data Integrity Failures)

## Overview
Python `pickle`, `cPickle`, `marshal`, `shelve`, and unsafe `yaml.load()` (`Loader=Loader` / `UnsafeLoader`) execute arbitrary Python bytecode or instantiate arbitrary classes during deserialization, leading directly to Remote Code Execution (RCE).

## Vulnerable Anti-Pattern
```python
data = pickle.loads(user_bytes)
config = yaml.load(raw_yaml, Loader=yaml.Loader)
```

## Mitigation & Secure Python Pattern
1. Never call `pickle.loads()`, `pickle.load()`, or `marshal.loads()` on untrusted or network-supplied data; replace with structured data formats like **`json.loads()`**.
2. Always replace `yaml.load(...)` with **`yaml.safe_load(...)`** (or `SafeLoader`).
3. Validate deserialized dictionaries against an explicit schema (e.g., `pydantic` or explicit field/type checks).

```python
import json, yaml

data = json.loads(user_text)
config = yaml.safe_load(raw_yaml)
```

