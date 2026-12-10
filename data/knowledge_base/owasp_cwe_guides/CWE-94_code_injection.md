# CWE-94: Code Injection (OWASP A03:2021 Injection)

## Overview
Code Injection occurs when untrusted input is passed into dynamic Python execution primitives such as `eval()`, `exec()`, `compile()`, or dynamic `importlib.import_module()` without strict allowlists.

## Vulnerable Anti-Pattern
```python
result = eval(user_expression)
exec(f"x = {user_value}")
```

## Mitigation & Secure Python Pattern
1. Replace `eval()` for parsing Python literals (dicts, lists, numbers, strings) with **`ast.literal_eval()`**.
2. For math/expression evaluation, implement a restricted AST node whitelist parser or safe operator lookup dictionary—never raw `eval()` or `exec()`.
3. For dynamic plugin/handler dispatch, look up functions in an explicit hardcoded dictionary `ALLOWED_HANDLERS[name]`.

```python
import ast

parsed = ast.literal_eval(user_literal)
```

