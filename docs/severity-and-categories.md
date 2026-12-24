# Severity and categories

Implemented in `backend/app/scanning/normalize.py`. If you change one, change the other.

## Category: from the rule's CWE

| Category | CWE |
|---|---|
| sql_injection | 89, 564, 943 |
| xss | 79, 80 |
| hardcoded_secret | 798, 259, 321 |
| weak_password_hashing | 916, 759, 760, or a weak-hash CWE (326/327/328) when the rule id contains "password" |
| weak_crypto | 326, 327, 328 |
| unsafe_file_upload | 434 |
| path_traversal | 22, 23, 73, 98 (PHP file inclusion) |
| missing_csrf | 352 |
| vulnerable_dependency | 1104, 937, 1035 |
| command_injection | 77, 78 |
| code_injection | 94, 95 |
| ssrf | 918 |
| insecure_deserialization | 502 |
| open_redirect | 601 |
| other | anything else |

## Severity

| Semgrep level | CodeRakshak severity |
|---|---|
| ERROR | high, or **critical** if the category is sql_injection, command_injection or code_injection |
| WARNING | medium |
| INFO | low |

## Merging duplicates

Findings with the same category that start on the same line of the same file are merged into one.
The merged finding keeps every rule id and the highest severity.

## Fingerprint

`sha256(category + file path + code snippet with whitespace collapsed)`. It does not use line numbers,
so the same problem can be matched before and after a fix even when lines move.
