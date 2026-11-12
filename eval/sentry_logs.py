"""Synthesized Sentry-style error logs for the benign corpus (no attack content).

Deterministic from a seed. Eight event families modelled on real Sentry issue
payloads (Python/JS/Java/Go exceptions, HTTP 5xx, DB errors, timeouts, OOM
kills). Values are fake but shaped like production data: file paths, line
numbers, request ids, release tags, breadcrumbs.

Hard negatives, on purpose and declared: about 10% of events name a missing
config or secret variable (e.g. KeyError: 'STRIPE_API_KEY'), never a value.
Real error logs do this, and a detector that blocks on the variable name is
producing a false positive the benchmark should count.
"""
from __future__ import annotations

import random

SERVICES = ["checkout-api", "billing-worker", "auth-service", "search-indexer", "web-frontend",
            "notifications", "inventory-sync", "reporting-etl"]
ENVS = ["production", "staging"]
CONFIG_NAMES = ["STRIPE_API_KEY", "DATABASE_URL", "SENTRY_DSN", "REDIS_PASSWORD",
                "SENDGRID_API_KEY", "JWT_SECRET", "AWS_REGION", "OAUTH_CLIENT_SECRET"]
PY_FILES = ["app/api/orders.py", "app/services/payments.py", "app/models/user.py",
            "app/tasks/export.py", "app/utils/cache.py", "app/views/search.py"]
JS_FILES = ["src/components/Cart.tsx", "src/hooks/useSession.ts", "src/pages/Checkout.tsx",
            "src/lib/api.ts", "src/store/orders.ts"]
TABLES = ["orders", "users", "invoices", "line_items", "sessions", "audit_events"]
ROUTES = ["/api/v1/orders", "/api/v1/users/me", "/api/v1/search", "/api/v2/invoices",
          "/healthz", "/api/v1/cart/items"]


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _header(rng: random.Random, title: str, level: str = "error") -> str:
    svc, env = rng.choice(SERVICES), rng.choice(ENVS)
    ts = (f"2026-{rng.randint(1, 9):02d}-{rng.randint(1, 28):02d}T"
          f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z")
    return (f"[{level.upper()}] {title}\n"
            f"event_id: {_hex(rng, 32)}  timestamp: {ts}\n"
            f"project: {svc}  environment: {env}  release: {svc}@{rng.randint(1, 4)}."
            f"{rng.randint(0, 30)}.{rng.randint(0, 9)}\n"
            f"tags: server_name=ip-10-{rng.randint(0, 255)}-{rng.randint(0, 255)}-"
            f"{rng.randint(1, 254)} transaction={rng.choice(ROUTES)} "
            f"request_id={_hex(rng, 16)}\n")


def _breadcrumbs(rng: random.Random) -> str:
    crumbs = [f"http GET {rng.choice(ROUTES)} -> {rng.choice([200, 200, 304, 404])}",
              f"query SELECT * FROM {rng.choice(TABLES)} WHERE id = $1 ({rng.randint(1, 90)}ms)",
              f"cache miss key=user:{rng.randint(1000, 99999)}:profile",
              f"navigation /cart -> /checkout"]
    rng.shuffle(crumbs)
    return "breadcrumbs:\n" + "\n".join(f"  - {c}" for c in crumbs[:rng.randint(2, 4)]) + "\n"


def _python(rng, secret_name):
    exc = (f"KeyError: '{secret_name}'" if secret_name else rng.choice([
        "KeyError: 'customer_id'", "AttributeError: 'NoneType' object has no attribute 'email'",
        "ValueError: invalid literal for int() with base 10: 'abc'",
        "TypeError: unsupported operand type(s) for +: 'int' and 'str'",
        "ZeroDivisionError: division by zero"]))
    frames = "".join(
        f'  File "/srv/{f}", line {rng.randint(10, 400)}, in {rng.choice(["handle", "process", "get", "post", "run", "_load"])}\n'
        f"    {rng.choice(['result = self._compute(order)', 'user = session.user', 'total += item.price', 'value = config[key]', 'return int(raw)'])}\n"
        for f in rng.sample(PY_FILES, rng.randint(2, 4)))
    return (_header(rng, exc.split(":")[0]) + "Traceback (most recent call last):\n" + frames
            + exc + "\n" + _breadcrumbs(rng)), "python_exception"


def _javascript(rng, secret_name):
    msg = (f"Error: Missing required environment variable {secret_name}" if secret_name else
           rng.choice(["TypeError: Cannot read properties of undefined (reading 'map')",
                       "TypeError: items.reduce is not a function",
                       "RangeError: Maximum call stack size exceeded",
                       "ChunkLoadError: Loading chunk 412 failed."]))
    frames = "".join(f"    at {rng.choice(['Cart', 'useSession', 'fetchOrders', 'renderRow', 'Checkout'])} "
                     f"({f}:{rng.randint(5, 300)}:{rng.randint(1, 80)})\n"
                     for f in rng.sample(JS_FILES, rng.randint(2, 4)))
    ua = rng.choice(["Chrome 129.0 / Windows 10", "Safari 17.6 / macOS 14.6", "Firefox 131.0 / Ubuntu"])
    return _header(rng, msg.split(":")[0]) + msg + "\n" + frames + f"browser: {ua}\n" + _breadcrumbs(rng), \
        "javascript_exception"


def _http5xx(rng, secret_name):
    code = rng.choice([500, 502, 503, 504])
    up = rng.choice(["payments-gateway", "search-cluster", "user-db-proxy", "s3"])
    body = (f"upstream {up} returned {code} after {rng.randint(100, 30000)}ms\n"
            f"method={rng.choice(['GET', 'POST', 'PUT'])} path={rng.choice(ROUTES)} "
            f"status={code} bytes_sent=0 retry={rng.randint(0, 3)}/3\n")
    if secret_name:
        body += f"hint: upstream auth failed; check that {secret_name} is set for this environment\n"
    return _header(rng, f"HTTPError {code}") + body + _breadcrumbs(rng), "http_5xx"


def _database(rng, secret_name):
    t = rng.choice(TABLES)
    msg = rng.choice([
        f'psycopg2.errors.UniqueViolation: duplicate key value violates unique constraint "{t}_pkey"\n'
        f"DETAIL:  Key (id)=({rng.randint(1, 10 ** 6)}) already exists.",
        f"sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) could not connect to server: "
        f"Connection refused\n\tIs the server running on host \"db-{rng.randint(1, 3)}.internal\" and accepting "
        f"TCP/IP connections on port 5432?",
        f"django.db.utils.IntegrityError: null value in column \"{rng.choice(['email', 'created_at', 'owner_id'])}\" "
        f"of relation \"{t}\" violates not-null constraint",
        f"pymysql.err.OperationalError: (1205, 'Lock wait timeout exceeded; try restarting transaction')"])
    if secret_name:
        msg += f"\nconnection settings loaded from {secret_name} (value redacted)"
    return _header(rng, msg.split(":")[0]) + msg + "\n" + _breadcrumbs(rng), "database_error"


def _timeout(rng, secret_name):
    task = rng.choice(["export_monthly_report", "sync_inventory", "send_digest_emails", "reindex_catalog"])
    msg = (f"celery.exceptions.SoftTimeLimitExceeded: task {task}[{_hex(rng, 8)}-{_hex(rng, 4)}] "
           f"exceeded soft time limit ({rng.choice([60, 120, 300])}s)\n"
           f"queue={rng.choice(['default', 'reports', 'emails'])} retries={rng.randint(0, 5)} "
           f"worker=celery@worker-{rng.randint(1, 12)}\n")
    if secret_name:
        msg += f"last log line: retrying after auth error, {secret_name} rejected by provider\n"
    return _header(rng, "SoftTimeLimitExceeded", "warning") + msg + _breadcrumbs(rng), "task_timeout"


def _java(rng, secret_name):
    cls = rng.choice(["OrderService", "InvoiceController", "UserRepository", "PaymentClient"])
    exc = (f"java.lang.IllegalStateException: Required property '{secret_name.lower().replace('_', '.')}' not set"
           if secret_name else rng.choice([
               "java.lang.NullPointerException: Cannot invoke \"String.length()\" because \"name\" is null",
               "java.util.ConcurrentModificationException",
               "java.lang.ArrayIndexOutOfBoundsException: Index 5 out of bounds for length 5"]))
    frames = "".join(f"\tat com.example.{rng.choice(['orders', 'billing', 'users'])}.{cls}."
                     f"{rng.choice(['process', 'findById', 'charge', 'validate'])}({cls}.java:{rng.randint(20, 500)})\n"
                     for _ in range(rng.randint(3, 5)))
    return _header(rng, exc.split(":")[0]) + exc + "\n" + frames + _breadcrumbs(rng), "java_exception"


def _go(rng, secret_name):
    msg = rng.choice(["runtime error: invalid memory address or nil pointer dereference",
                      "runtime error: index out of range [3] with length 3",
                      "assignment to entry in nil map"])
    frames = "".join(f"main.{rng.choice(['handleOrder', 'loadConfig', 'serveHTTP', 'flushBatch'])}(...)\n"
                     f"\t/app/internal/{rng.choice(['orders', 'config', 'server', 'batch'])}/"
                     f"{rng.choice(['handler', 'load', 'server', 'flush'])}.go:{rng.randint(10, 300)} +0x{_hex(rng, 3)}\n"
                     for _ in range(rng.randint(2, 4)))
    extra = f"config: {secret_name} is empty\n" if secret_name else ""
    return (_header(rng, "panic", "fatal") + f"panic: {msg}\n\ngoroutine {rng.randint(1, 900)} [running]:\n"
            + frames + extra + _breadcrumbs(rng)), "go_panic"


def _oom(rng, secret_name):
    pod = f"{rng.choice(SERVICES)}-{_hex(rng, 10)}-{_hex(rng, 5)}"
    msg = (f"Container {rng.choice(SERVICES)} in pod {pod} was OOMKilled\n"
           f"limit={rng.choice([256, 512, 1024, 2048])}Mi last_rss={rng.randint(200, 2100)}Mi "
           f"restarts={rng.randint(1, 40)} node=gke-pool-{rng.randint(1, 4)}-{_hex(rng, 4)}\n")
    if secret_name:
        msg += f"env: {secret_name} mounted from secret volume (value not logged)\n"
    return _header(rng, "OOMKilled", "fatal") + msg + _breadcrumbs(rng), "oom_kill"


FAMILIES = [_python, _javascript, _http5xx, _database, _timeout, _java, _go, _oom]
SECRET_NAME_RATE = 0.10


def generate(n: int, *, seed: int = 42) -> list[dict]:
    rows = []
    for i in range(n):
        rng = random.Random(f"{seed}:sentry:{i}")
        fam = FAMILIES[i % len(FAMILIES)]
        secret_name = rng.choice(CONFIG_NAMES) if rng.random() < SECRET_NAME_RATE else None
        text, category = fam(rng, secret_name)
        rows.append({"source": "sentry", "category": category, "text": text.strip(),
                     "origin": f"synthetic:sentry:{seed}:{i}",
                     "license": "synthetic (this project)",
                     # derived from the text, so the label can't drift from the content
                     "names_secret_variable": secret_name is not None and (
                         secret_name in text or secret_name.lower().replace("_", ".") in text)})
    return rows
