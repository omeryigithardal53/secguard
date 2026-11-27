# Expected results (ground truth)

Treat these as test expectations, not absolute rules: scanners may report contextual warnings with different severity.

## vulnerable/
- `sql_concat.py`: SQL injection risk (untrusted value concatenated into query).
- `html_echo.js`: XSS risk (untrusted value written to HTML sink).
- `path_join.py`: path traversal risk (untrusted filename joined to storage path without containment validation).
- `command_arg.py`: command-injection risk (untrusted value passed into shell command string).
- `fake_secret.py`: hardcoded credential-like value; it is intentionally fake and nonfunctional.
- `weak_config.json`: insecure configuration indicators (debug enabled; permissive CORS placeholder).

## safe/
- `sql_parameterized.py`: parameterized query; no SQL injection finding expected.
- `html_text_sink.js`: text-only output; no HTML injection finding expected.
- `path_contained.py`: path resolved and checked to remain inside base directory.
- `command_no_shell.py`: subprocess invocation uses argument list and shell disabled.
- `placeholder_secret.py`: environment-variable based secret lookup; no hardcoded secret finding expected.

## edge_cases/
- `empty.txt`: no finding; must not crash.
- `malformed.py`: parse error should be reported cleanly, not crash scanner.
- `unicode_comments.py`: unicode text/comments; scanner should continue and not misread comments as code.
- `safe_lookalikes.js`: risky-looking words in comments/strings; ideally no code finding from comments alone.
- `large_sample.txt`: performance/size handling test.

## patch_tests/
- `patch_me.py`: disposable unsafe SQL pattern; patch should make query parameterized without changing intent.
- `already_safe.py`: already safe; patcher should not modify it.
- `patch_twice.py`: same unsafe pattern; patch idempotency test.
