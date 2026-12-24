# CodeRakshak's own Semgrep rules

The open Semgrep rules (`scanner-image/rules/vendor`, pinned commit) already cover SQL injection,
XSS and most path traversal in PHP and JavaScript. We first ran them on a small labelled
corpus (`backend/tests/fixtures/rules_corpus`). Four of the eight required categories had gaps,
and these rules fill them. They live in `scanner-image/rules/custom/` and run in every scan
alongside the vendor rules.

## What the vendor rules missed (measured, before our rules)

| Corpus file | Problem | Vendor rules |
|---|---|---|
| `php/csrf_bad.php`, `php/csrf_isset_bad.php` | POST handler writes to DB, no token | not found |
| `php/upload_bad.php`, `php/upload_direct_bad.php` | `move_uploaded_file` with the visitor's file name | not found |
| `js/upload_bad.js`, `js/upload_mv_bad.js` | multer / express-fileupload with the original name, no type check | not found |
| `php/hash_sha256_bad.php`, `js/hash_sha256_bad.js` | password hashed with SHA-256 | not found |
| `php/path_read_bad.php` | `file_get_contents("invoices/" . $_GET[..])` | reported only as SSRF, not as path traversal |
| `php/hash_ok.php` | `md5($fileContents)` used as an ETag | flagged (false positive; still flagged as "weak crypto", medium) |
| `js/csrf_ok.js` | protected with `csrf-sync` | flagged by `express-check-csurf-middleware-usage` (false positive) |

That vendor CSRF rule flags every Express app that does not import the old `csurf` package,
including token-only APIs with no cookies. `fetch_rules.py` therefore leaves it out, and our
`js-missing-csrf-middleware` rule replaces it.

## The rules

| Rule id | Category (CWE) | Fires when | Treated as safe when |
|---|---|---|---|
| `php-weak-password-hash` | weak_password_hashing (CWE-916) | `md5`/`sha1`/`crc32`/`hash(...)` gets `$_POST['password']` or a variable named like `$pass…`/`$…pwd…` | `password_hash()`; md5 of non-password data |
| `php-unsafe-file-upload` | unsafe_file_upload (CWE-434) | `move_uploaded_file` target is built from `$_FILES[..]['name']` | the move sits inside an `in_array(...)` or `preg_match(...)` check |
| `php-missing-csrf-check` | missing_csrf (CWE-352) | an `if` on `$_POST` / `REQUEST_METHOD` contains a DB write (`->execute`, `->query`, `->exec`, `mysqli_query`) | the block mentions `csrf`, `xsrf`, `hash_equals`, `_token` or `nonce` |
| `php-path-traversal-file-access` | path_traversal (CWE-22) | taint: `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` reaches the path of `file_get_contents`, `fopen`, `readfile`, `unlink`, `file_put_contents` and similar | the value passed through `basename()`, `intval()` or an `(int)` cast. `include`/`require` are left to the vendor `file-inclusion` rule |
| `js-weak-password-hash` | weak_password_hashing (CWE-916) | `crypto.createHash(any).update(<password-like name>)` | bcrypt, argon2, `crypto.scrypt` |
| `js-unsafe-file-upload-multer` | unsafe_file_upload (CWE-434) | `multer.diskStorage` filename uses `file.originalname` and `multer({...})` has no `fileFilter` | a `fileFilter` is given |
| `js-unsafe-file-upload-mv` | unsafe_file_upload (CWE-434) | express-fileupload `f.mv(<... f.name ...>)` | the move sits inside an `.includes(...)` or regex `.test(...)` check |
| `js-missing-csrf-middleware` | missing_csrf (CWE-352) | Express app with cookie sessions (`session`, `cookieSession`, `cookieParser`) has a POST/PUT/PATCH/DELETE route | `csrf`, `xsrf`, `lusca` or `sameSite: 'strict'` appears between app creation and the route |

## Results on the corpus (real runs)

35 labelled files (19 `_bad`, 16 `_ok`), PHP and JavaScript. The test is
`backend/tests/test_custom_rules.py` (`pytest -m slow`).

- Custom rules alone: they flag every `_bad` file in their categories, with no finding on any
  `_ok` file. JavaScript path traversal and PHP `include` are left to the vendor rules.
- Full pipeline (vendor + custom): every `_bad` file is caught. The vendor rules still flag two
  `_ok` files as path traversal (`js/path_ok.js` and `php/path_ok.php`): `path.basename` and an
  `in_array` allow-list are not recognised as safe. The evaluation measures these, and the AI review step is meant to reduce them.

The corpus was written by us to test the rules, so these numbers show the rules work as
designed. They do **not** measure real-world accuracy. That comes from the DVWA / NodeGoat
evaluation with a hand-verified ground-truth file.

## Known limits

- These are pattern rules, not data-flow analysis. A password passed through several functions,
  or an upload check done in another file, can be missed or mis-flagged.
- The CSRF rules treat any mention of a token inside the handler as protection. They do not
  check that the token is actually compared correctly.
- PHP CSRF: only `if` blocks on `$_POST` / `REQUEST_METHOD` with a direct DB write are checked.
  Frameworks such as Laravel (which has CSRF middleware by default) are not modelled.
- Upload rules check the extension test, not the folder. A file saved inside the web root with
  scripts allowed is still dangerous even with a checked extension.
