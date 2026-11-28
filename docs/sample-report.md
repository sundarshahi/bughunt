# bughunt report: shop

2026-11-28 · bughunt 0.3.0 · `audit`

**15 findings: 11 high, 4 medium.**

## What ran

### Read the code

```text
12 raw flags in 3 files; 12 worth reading (8 from high-confidence rules)
left out: 0 style or housekeeping, 0 from broad rules (--broad), 0 in files that are not shipped, 0 already reviewed
A flag is a candidate, not a bug: read the code behind each line.
```

### Fuzz: Go (built in)

```text
clean   example.com/shop FuzzRoundTrip  1,755,604 inputs
FAILED  example.com/shop FuzzFirstField
```

### Attack the API

```text
4 operations tested with 22 generated cases
```

## Findings

### 1. HIGH · tainted-sql-string · `app/orders.py:13`

Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using the Django object-relational mappers (ORM) instead of raw SQL queries.

```text
return db.execute("SELECT * FROM orders WHERE customer = '%s'" % customer).fetchall()
```

**References:** CWE-915, OWASP A08:2021 - Software and Data Integrity Failures, <https://docs.djangoproject.com/en/3.0/topics/security/#sql-injection-protection>

Rule `python.django.security.injection.tainted-sql-string` · fingerprint `741a4360c77264b2`

### 2. HIGH · eval-injection · `app/orders.py:24`

Detected user data flowing into eval. This is code injection and should be avoided.

```text
return str(eval(request.args.get("sum")))
```

**References:** CWE-95, OWASP A03:2021 - Injection, <https://nedbatchelder.com/blog/201206/eval_really_is_dangerous.html>

Rule `python.flask.security.injection.eval-injection` · fingerprint `a6e62406d6a7df83`

### 3. HIGH · subprocess-injection · `app/orders.py:19`

Detected user input entering a \`subprocess\` call unsafely. This could result in a command injection vulnerability. An attacker could use this vulnerability to execute arbitrary commands on the host, which allows them to download malware, scan sensitive data, or run any command they wish on the server. Do not let users choose the command to run. In general, prefer to use Python API versions of system commands. If you must use subprocess, use a dictionary to allowlist a set of commands.

```text
return subprocess.check_output("tar czf ~/.cache/bughunt/out orders" % name, shell=True)
```

**References:** CWE-78, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://semgrep.dev/docs/cheat-sheets/python-command-injection/>

Rule `python.flask.security.injection.subprocess-injection` · fingerprint `aba8cf428c114f5a`

### 4. HIGH · tainted-sql-string · `app/orders.py:13`

Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using an object-relational mapper (ORM) such as SQLAlchemy which will protect your queries.

```text
return db.execute("SELECT * FROM orders WHERE customer = '%s'" % customer).fetchall()
```

**References:** CWE-704, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://docs.sqlalchemy.org/en/14/core/tutorial.html#using-textual-sql>, <https://www.tutorialspoint.com/sqlalchemy/sqlalchemy_quick_guide.htm>

Rule `python.flask.security.injection.tainted-sql-string` · fingerprint `c2ae49d7e9921186`

### 5. HIGH · dangerous-subprocess-use-audit · `app/orders.py:19`

Detected subprocess function 'check\_output' without a static string. If this data can be controlled by a malicious actor, it may be an instance of command injection. Audit the use of this call to ensure it is not controllable by an external resource. You may consider using 'shlex.escape()'.

```text
return subprocess.check_output("tar czf ~/.cache/bughunt/out orders" % name, shell=True)
```

**References:** CWE-78, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess>, <https://docs.python.org/3/library/subprocess.html>

Rule `python.lang.security.audit.dangerous-subprocess-use-audit` · fingerprint `1e4b7819976129b5`

### 6. HIGH · subprocess-shell-true · `app/orders.py:19`

Found 'subprocess' function 'check\_output' with 'shell=True'. This is dangerous because this call will spawn the command using a shell process. Doing so propagates current shell settings and variables, which makes it much easier for a malicious actor to execute commands. Use 'shell=False' instead.

```text
return subprocess.check_output("tar czf ~/.cache/bughunt/out orders" % name, shell=True)
```

**Fix:** The rule suggests replacing the flagged code with: False

**References:** CWE-78, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess>, <https://docs.python.org/3/library/subprocess.html>

Rule `python.lang.security.audit.subprocess-shell-true` · fingerprint `6a0b74fa8835e077`

### 7. HIGH · dangerous-subprocess-use · `app/orders.py:19`

Detected subprocess function 'check\_output' with user controlled data. A malicious actor could leverage this to perform command injection. You may consider using 'shlex.escape()'.

```text
return subprocess.check_output("tar czf ~/.cache/bughunt/out orders" % name, shell=True)
```

**References:** CWE-78, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://stackoverflow.com/questions/3172470/actual-meaning-of-shell-true-in-subprocess>, <https://docs.python.org/3/library/subprocess.html>

Rule `python.lang.security.dangerous-subprocess-use` · fingerprint `dc80e9411b63c0b6`

### 8. HIGH · sqlalchemy-execute-raw-query · `app/orders.py:13`

Avoiding SQL string concatenation: untrusted input concatenated with raw SQL query can result in SQL Injection. In order to execute raw query safely, prepared statement should be used. SQLAlchemy provides TextualSQL to easily used prepared statement with named parameters. For complex SQL composition, use SQL Expression Language or Schema Definition Language. In most cases, SQLAlchemy ORM will be a better option.

```text
return db.execute("SELECT * FROM orders WHERE customer = '%s'" % customer).fetchall()
```

**References:** CWE-89, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://docs.sqlalchemy.org/en/14/core/tutorial.html#using-textual-sql>, <https://www.tutorialspoint.com/sqlalchemy/sqlalchemy_quick_guide.htm>

Rule `python.sqlalchemy.security.sqlalchemy-execute-raw-query` · fingerprint `ef6de4fcd2ff8f57`

### 9. MED · user-eval · `app/orders.py:24`

Found user data in a call to 'eval'. This is extremely dangerous because it can enable an attacker to execute arbitrary remote code on the system. Instead, refactor your code to not use 'eval' and instead use a safe library for the specific functionality you need.

```text
return str(eval(request.args.get("sum")))
```

**References:** CWE-95, OWASP A03:2021 - Injection, <https://nedbatchelder.com/blog/201206/eval_really_is_dangerous.html>, <https://owasp.org/www-community/attacks/Code_Injection>

Rule `python.django.security.injection.code.user-eval` · fingerprint `6d1f994087d884e3`

### 10. MED · sql-injection-db-cursor-execute · `app/orders.py:12`

User-controlled data from a request is passed to 'execute()'. This could lead to a SQL injection and therefore protected information could be leaked. Instead, use django's QuerySets, which are built with query parameterization and therefore not vulnerable to sql injection. For example, you could use \`Entry.objects.filter(date=2006)\`.

```text
customer = request.args.get("customer") return db.execute("SELECT * FROM orders WHERE customer = '%s'" % customer).fetchall()
```

**References:** CWE-89, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://docs.djangoproject.com/en/3.0/topics/security/#sql-injection-protection>

Rule `python.django.security.injection.sql.sql-injection-db-cursor-execute` · fingerprint `f07a583fb89e68f7`

### 11. MED · eval-detected · `app/orders.py:24`

Detected the use of eval(). eval() can be dangerous if used to evaluate dynamic content. If this content can be input from outside the program, this may be a code injection vulnerability. Ensure evaluated content is not definable by external sources.

```text
return str(eval(request.args.get("sum")))
```

**References:** CWE-95, OWASP A03:2021 - Injection, <https://owasp.org/Top10/A03_2021-Injection>

Rule `python.lang.security.audit.eval-detected` · fingerprint `de226a4234c3d858`

### 12. MED · formatted-sql-query · `app/orders.py:13`

Detected possible formatted SQL query. Use parameterized queries instead.

```text
return db.execute("SELECT * FROM orders WHERE customer = '%s'" % customer).fetchall()
```

**References:** CWE-89, OWASP A01:2017 - Injection, OWASP A03:2021 - Injection, <https://stackoverflow.com/questions/775296/mysql-parameterized-queries>

Rule `python.lang.security.audit.formatted-sql-query` · fingerprint `ededaeb909b1d100`

### 13. HIGH · fuzz-failure · `example.com/shop FuzzFirstField`

the target failed after 1,573 inputs

```text
--- FAIL: FuzzFirstField (0.08s)
testing.go:1927: panic: runtime error: slice bounds out of range [:50] with capacity 8
Failing input written to testdata/fuzz/FuzzFirstField/1ada4c741e37ce05
```

**Fix:** Replay it with: go test example.com/shop -run '^FuzzFirstField$'. Fix the cause, then keep the failing input with the target's seeds so every run tests it again.

Rule `fuzz-failure` · fingerprint `562836439c3d6e32`

### 14. HIGH · login-not-checked · `GET /api/reports`

ST401 API accepts requests without authentication

```text
[200] OK
Expected 401 or 403, got `200 OK` for `GET /api/reports`
curl -X GET http://127.0.0.1:8765/api/reports
```

**Fix:** Add the login check to this operation, with a test that a request without a login gets 401. If it is meant to be open, say so in the API description so it stops being reported.

**References:** CWE-306, OWASP API2:2023 Broken Authentication

Rule `login-not-checked` · fingerprint `02db7c2b5a722acb`

### 15. HIGH · server-error · `GET /api/items/{id}`

ST101 Server error

```text
[500] Internal Server Error
ValueError: invalid literal
curl -X GET -H 'Authorization: [Filtered]' http://127.0.0.1:8765/api/items/%E5%BC%898
```

**Fix:** Run the curl line and read the server log for the exception. Check the input where it arrives and answer 4xx for what the operation cannot handle. Keep the request as a test.

**References:** CWE-755, CWE-20

Rule `server-error` · fingerprint `b87323cc4343c72a`

Logs: `~/.cache/bughunt/out/shop`
