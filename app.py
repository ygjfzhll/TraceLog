import marshal
import threading
import re
import time
import secrets
from pathlib import Path

_backup = Path(__file__).with_name("app.cpython-314.pyc.bak")
_code = marshal.loads(_backup.read_bytes()[16:])
_run_name = globals().get("__name__")
globals()["__name__"] = "tracelog_core"
exec(_code, globals())
globals()["__name__"] = _run_name


_orig_save_field = save_field
_orig_search_needles = search_needles


def save_field(form):
    kind = (form.get("kind") or "").strip()
    if kind != "log_id":
        return _orig_save_field(form)
    name = (form.get("name") or "").strip()
    if not name:
        raise ValueError("请填写名称")
    pattern = (form.get("pattern") or "").strip()
    field_id = (form.get("id") or "").strip()
    with connect() as conn:
        with conn.cursor() as cur:
            if field_id.isdigit():
                cur.execute(
                    "UPDATE search_fields SET name=%s, kind=%s, pattern=%s WHERE id=%s",
                    (name[:40], kind, pattern, int(field_id)),
                )
                if cur.rowcount == 0:
                    raise ValueError("查询条件不存在")
            else:
                cur.execute("SELECT COALESCE(MAX(sort_order), 0) + 1 AS n FROM search_fields")
                order = cur.fetchone()["n"]
                cur.execute(
                    "INSERT INTO search_fields (name, kind, pattern, enabled, sort_order, created_at) VALUES (%s,%s,%s,1,%s,%s)",
                    (name[:40], kind, pattern, order, datetime.now()),
                )


def search_needles(field, keyword):
    if (field.get("kind") or "") != "log_id":
        return _orig_search_needles(field, keyword)
    value = (keyword or "").strip()
    if not value:
        raise ValueError("请填写查询内容")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{4,80}", value):
        raise ValueError("日志 ID 格式不正确")
    return [
        value,
        "logid=%s" % value,
        "logId=%s" % value,
        "logid: %s" % value,
        "[logid: %s" % value,
        "[logId: %s" % value,
        '"logid":"%s"' % value,
        '"logId":"%s"' % value,
    ]



_limits = threading.local()
SEED_LIMIT = 300
REQUEST_LIMIT = 40
CHAIN_LIMIT = 800
TRACE_FETCH_LIMIT = 5000
UNLINKED_KEY = "未关联"
LOOSE_PREFIX = "unlinked:"


def _flag_box():
    box = getattr(_limits, "flags", None)
    if box is None:
        box = {"seedLimited": False, "requestLimited": False, "chainLimited": False, "focused": False, "seedCap": SEED_LIMIT}
        _limits.flags = box
    return box


def redact_message(text):
    text = AUTH_RE.sub("Authorization:[已隐藏]", text or "")
    text = JWT_RE.sub("[已隐藏凭证]", text)
    text = MOBILE_RE.sub("[已隐藏手机号]", text)
    return text.strip()[:4000]


def trace_limit_note(flags):
    parts = []
    cap = int(flags.get("seedCap") or SEED_LIMIT)
    if flags.get("focused") and flags.get("seedLimited"):
        parts.append("这次请求的日志超过 %s 条，只取了 %s 条" % (cap, cap))
    elif flags.get("requestLimited"):
        parts.append("只展开了最近的 40 次请求")
    elif flags.get("seedLimited"):
        parts.append("只取了最近的 %s 条日志" % cap)
    if flags.get("chainLimited") and not flags.get("focused"):
        parts.append("关联日志只取了 800 条")
    if not parts:
        return ""
    return "。".join(parts) + "。"


REQUEST_ID_RE = re.compile(
    r'(?i)(?:\[logid:\s*|"traceid"\s*:\s*"|"trace_id"\s*:\s*"|traceid\s*[:=]\s*|logid\s*[:=]\s*)([A-Za-z0-9_.:-]{4,80})'
)
STATUS_EXTRA_RE = re.compile(r'(?i)(?:状态码[:：]\s*|"status"\s*:\s*|status[=:]\s*)(\d{3})')


def usable_request_id(value):
    value = (value or "").strip().strip('"')
    if value.lower() in ("", "unknown", "unknown-logid", "-", "null", "none"):
        return ""
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{4,80}", value):
        return ""
    return value


def canonical_request_key(msg):
    found = []
    for match in REQUEST_ID_RE.finditer(msg or ""):
        value = usable_request_id(match.group(1))
        if value and value not in found:
            found.append(value)
    return found[0] if found else ""


def path_only(uri):
    return str(uri or "").split("?")[0].split("#")[0]


def short_summary(event):
    uri = path_only(event.get("uri"))
    if not uri:
        return event.get("summary") or ""
    method = event.get("http_method") or ""
    text = (method + " " + uri).strip()
    if event.get("status_code"):
        text += "  " + str(event["status_code"])
    if event.get("duration"):
        text += "  " + str(event["duration"])
    return text[:500]


_orig_init_db = init_db
_orig_parse_event = parse_event
_orig_do_post = Handler.do_POST


def init_db():
    _orig_init_db()
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SHOW COLUMNS FROM events LIKE 'message'")
            if not cur.fetchone():
                cur.execute("ALTER TABLE events ADD COLUMN message TEXT NULL")

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS saved_stats (
                  id BIGINT PRIMARY KEY AUTO_INCREMENT,
                  name VARCHAR(80) NOT NULL,
                  project_id BIGINT NOT NULL,
                  time_window VARCHAR(16) NOT NULL,
                  time_from VARCHAR(40) NOT NULL DEFAULT '',
                  time_to VARCHAR(40) NOT NULL DEFAULT '',
                  container_name VARCHAR(128) NOT NULL DEFAULT '',
                  realtime TINYINT NOT NULL DEFAULT 0,
                  updated_at DATETIME NOT NULL
                )
                """
            )
            for column in ("can_use_datasource", "can_use_report", "can_use_ai"):
                cur.execute("SHOW COLUMNS FROM accounts LIKE %s", (column,))
                if not cur.fetchone():
                    cur.execute("ALTER TABLE accounts ADD COLUMN " + column + " TINYINT NOT NULL DEFAULT 0")
            ensure_data_sources(cur)
            ensure_ai_chats(cur)

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS saved_reports (
                  id BIGINT PRIMARY KEY AUTO_INCREMENT,
                  name VARCHAR(80) NOT NULL,
                  source_id BIGINT NOT NULL,
                  table_name VARCHAR(80) NOT NULL DEFAULT '',
                  chart_kind VARCHAR(16) NOT NULL DEFAULT 'bar',
                  axis_x VARCHAR(80) NOT NULL DEFAULT '',
                  axis_y VARCHAR(80) NOT NULL DEFAULT '',
                  sql_text MEDIUMTEXT NOT NULL,
                  created_by VARCHAR(80) NOT NULL,
                  updated_at DATETIME NOT NULL,
                  KEY idx_saved_reports_source (source_id)
                )
                """
            )


            cur.execute("SELECT id FROM search_fields WHERE kind=%s", ("log_id",))
            if not cur.fetchone():
                cur.execute("SELECT id FROM search_fields WHERE name=%s", ("日志 ID",))
                named = cur.fetchone()
                if named:
                    cur.execute("UPDATE search_fields SET kind=%s WHERE id=%s", ("log_id", named["id"]))
                else:
                    cur.execute("SELECT COALESCE(MAX(sort_order), 0) + 1 AS n FROM search_fields")
                    order = cur.fetchone()["n"]
                    cur.execute(
                        "INSERT INTO search_fields (name, kind, pattern, enabled, sort_order, created_at) VALUES (%s,%s,%s,1,%s,%s)",
                        ("日志 ID", "log_id", "", order, datetime.now()),
                    )
            ensure_anonymous_account(cur)
            ensure_audit_logs(cur)


def ensure_audit_logs(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
          id BIGINT PRIMARY KEY AUTO_INCREMENT,
          username VARCHAR(64) NOT NULL,
          action VARCHAR(80) NOT NULL,
          method VARCHAR(8) NOT NULL,
          path VARCHAR(191) NOT NULL,
          detail VARCHAR(1000) NOT NULL DEFAULT '',
          success TINYINT NOT NULL DEFAULT 1,
          ip VARCHAR(64) NOT NULL DEFAULT '',
          created_at DATETIME NOT NULL,
          KEY idx_audit_time (created_at),
          KEY idx_audit_user (username)
        )
        """
    )


def ensure_anonymous_account(cur):
    cur.execute("SELECT id FROM accounts WHERE username=%s", ("anonymous",))
    if cur.fetchone():
        return
    cur.execute(
        """
        INSERT INTO accounts (username, password_hash, created_at, is_admin, can_create_project, can_use_datasource, can_use_report, can_use_ai)
        VALUES (%s,%s,%s,0,0,0,0,0)
        """,
        ("anonymous", hash_password(secrets.token_hex(24)), datetime.now()),
    )


def handle_anonymous_login(self):
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_account_flags(cur)
            ensure_anonymous_account(cur)
    token = start_session("anonymous")
    self._json(200, {"ok": True, "username": "anonymous"}, [("Set-Cookie", "tracelog=%s; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800" % token)])


def parse_event(row, user_id):
    event = _orig_parse_event(row, user_id)
    msg = row.get("_msg") or ""
    event["message"] = redact_message(msg)
    forced = ""
    for value in getattr(_limits, "trace_ids", None) or []:
        if value and value.lower() in msg.lower():
            forced = value
            break
    key = forced or canonical_request_key(msg)
    if key:
        event["request_key"] = key[:128]
    if not event.get("status_code"):
        status = STATUS_EXTRA_RE.search(msg)
        if status:
            event["status_code"] = status.group(1)
    event["uri"] = path_only(event.get("uri"))
    event["summary"] = short_summary(event)
    return event


def handle_new_api_stats(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        project_id = (form.get("projectId") or "").strip()
        if not project_id.isdigit():
            raise ValueError("请先选择项目")
        if not can_use_project(user, project_id):
            raise ValueError("没有这个项目的权限")
        window = (form.get("window") or "").strip() or "15m"
        container = (form.get("container") or "").strip()
        namespace = (form.get("namespace") or "").strip()
        with connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT s.base_url
                    FROM projects p
                    JOIN project_sources ps ON ps.project_id=p.id
                    JOIN log_sources s ON s.id=ps.source_id
                    WHERE p.id=%s
                    LIMIT 1
                    """,
                    (int(project_id),),
                )
                if not cur.fetchone():
                    raise ValueError("项目没有日志地址")
        import summary as summary_mod
        self._json(200, summary_mod.read_new_stats(project_id, namespace, container, window, form.get("timeFrom") or "", form.get("timeTo") or ""))
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)})


def list_hosts(sources):
    found = {}
    errors = []
    query = "_time:24h | stats by (host, container_name) count() as hits | sort by (host asc) | limit 500"
    for source in sources:
        try:
            rows = fetch_rows(source, query, 500, 20)
        except Exception as exc:
            errors.append(str(exc))
            continue
        source_name = str(source.get("name") or "")
        for row in rows:
            host = str(row.get("host") or "").strip()
            if not host:
                continue
            slot = found.setdefault(host, {"logs": set(), "sources": set()})
            log_name = str(row.get("container_name") or "").strip()
            if log_name:
                slot["logs"].add(log_name)
            if source_name:
                slot["sources"].add(source_name)
    if not found and errors:
        raise ValueError(errors[0])
    return [{
        "name": name,
        "logs": sorted(slot["logs"]),
        "source": "、".join(sorted(slot["sources"])),
    } for name, slot in sorted(found.items())]


def handle_hosts(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        source_ids = parse_source_ids(form.get("sourceIds") or "")
        if not source_ids:
            self._json(200, {"hosts": []})
            return
        marks = ",".join(["%s"] * len(source_ids))
        with connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, name, base_url, account_id, project_id FROM log_sources WHERE id IN (" + marks + ")",
                    tuple(int(item) for item in source_ids),
                )
                sources = cur.fetchall()
        self._json(200, {"hosts": list_hosts(sources)})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)})



def ensure_saved_stats(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS saved_stats (
          id BIGINT PRIMARY KEY AUTO_INCREMENT,
          name VARCHAR(80) NOT NULL,
          project_id BIGINT NOT NULL,
          time_window VARCHAR(16) NOT NULL,
          time_from VARCHAR(40) NOT NULL DEFAULT '',
          time_to VARCHAR(40) NOT NULL DEFAULT '',
          container_name VARCHAR(128) NOT NULL DEFAULT '',
          realtime TINYINT NOT NULL DEFAULT 0,
          updated_at DATETIME NOT NULL
        )
        """
    )


def list_saved_stats(username):
    admin = is_admin(username)
    sql = """
        SELECT s.id, s.name, s.project_id, p.name AS project_name, s.time_window, s.time_from, s.time_to, s.container_name, s.realtime
        FROM saved_stats s JOIN projects p ON p.id=s.project_id
    """
    args = ()
    if not admin:
        sql += " WHERE s.project_id IN (SELECT project_id FROM user_projects WHERE username=%s)"
        args = (username,)
    sql += " ORDER BY s.id DESC"
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_saved_stats(cur)
            cur.execute(sql, args)
            rows = cur.fetchall()
    return [{
        "id": row["id"],
        "name": row["name"],
        "project_id": row["project_id"],
        "project_name": row.get("project_name") or "",
        "time_window": row["time_window"],
        "time_from": row.get("time_from") or "",
        "time_to": row.get("time_to") or "",
        "container_name": row.get("container_name") or "",
        "realtime": int(row.get("realtime") or 0),
    } for row in rows]


def save_saved_stat(username, form):
    name = (form.get("name") or "").strip()
    project_id = (form.get("projectId") or "").strip()
    window = (form.get("window") or "15m").strip()
    time_from = (form.get("timeFrom") or "").strip()
    time_to = (form.get("timeTo") or "").strip()
    container = (form.get("container") or "").strip()[:128]
    realtime = 1 if (form.get("realtime") or "") in ("1", "on", "true") else 0
    stat_id = (form.get("id") or "").strip()
    if not name:
        raise ValueError("请填写名称")
    if len(name) > 80:
        raise ValueError("名称不能超过 80 个字")
    if not project_id.isdigit():
        raise ValueError("请先选择项目")
    if not can_use_project(username, project_id):
        raise ValueError("没有这个项目的权限")
    if window not in ("15m", "1h", "6h", "custom"):
        raise ValueError("时间范围不正确")
    if window == "custom":
        time_filter("custom", time_from, time_to, 0)
    else:
        time_from = ""
        time_to = ""
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_saved_stats(cur)
            if stat_id:
                if not stat_id.isdigit():
                    raise ValueError("统计不存在")
                cur.execute("SELECT project_id FROM saved_stats WHERE id=%s", (int(stat_id),))
                current = cur.fetchone()
                if not current or not can_use_project(username, current["project_id"]):
                    raise ValueError("统计不存在")
                cur.execute(
                    """
                    UPDATE saved_stats
                    SET name=%s, project_id=%s, time_window=%s, time_from=%s, time_to=%s, container_name=%s, realtime=%s, updated_at=%s
                    WHERE id=%s
                    """,
                    (name, int(project_id), window, time_from, time_to, container, realtime, datetime.now(), int(stat_id)),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO saved_stats (name, project_id, time_window, time_from, time_to, container_name, realtime, updated_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (name, int(project_id), window, time_from, time_to, container, realtime, datetime.now()),
                )


def delete_saved_stat(username, stat_id):
    stat_id = (stat_id or "").strip()
    if not stat_id.isdigit():
        raise ValueError("统计不存在")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_saved_stats(cur)
            cur.execute("SELECT project_id FROM saved_stats WHERE id=%s", (int(stat_id),))
            current = cur.fetchone()
            if not current or not can_use_project(username, current["project_id"]):
                raise ValueError("统计不存在")
            cur.execute("DELETE FROM saved_stats WHERE id=%s", (int(stat_id),))


def handle_saved_stats(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if action == "list":
            self._json(200, {"stats": list_saved_stats(user)})
        elif action == "delete":
            delete_saved_stat(user, form.get("id") or "")
            self._json(200, {"ok": True})
        else:
            save_saved_stat(user, form)
            self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)})




def ensure_account_flags(cur):
    for column in ("can_use_datasource", "can_use_report", "can_use_ai"):
        cur.execute("SHOW COLUMNS FROM accounts LIKE %s", (column,))
        if not cur.fetchone():
            cur.execute("ALTER TABLE accounts ADD COLUMN " + column + " TINYINT NOT NULL DEFAULT 0")


def account_flags(username):
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_account_flags(cur)
            cur.execute(
                "SELECT is_admin, can_create_project, can_use_datasource, can_use_report, can_use_ai FROM accounts WHERE username=%s",
                (username,),
            )
            return cur.fetchone() or {}


def module_allowed(username, column):
    row = account_flags(username)
    return bool(row.get("is_admin") or row.get(column))


def flag_on(form, name):
    return 1 if (form.get(name) or "") in ("1", "on", "true") else 0


def save_user_access(cur, username, form):
    ids = parse_source_ids(form.get("projectIds") or "")
    cur.execute("DELETE FROM user_projects WHERE username=%s", (username,))
    for project_id in ids:
        cur.execute("INSERT INTO user_projects (username, project_id) VALUES (%s,%s)", (username, int(project_id)))
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS user_data_sources (
          username VARCHAR(64) NOT NULL,
          source_id BIGINT NOT NULL,
          PRIMARY KEY (username, source_id)
        )
        """
    )
    granted = parse_source_ids(form.get("dataSourceIds") or "")
    cur.execute("DELETE FROM user_data_sources WHERE username=%s", (username,))
    for source_id in granted:
        cur.execute("INSERT INTO user_data_sources (username, source_id) VALUES (%s,%s)", (username, int(source_id)))
    cur.execute(
        """
        UPDATE accounts
        SET can_create_project=%s, can_use_datasource=%s, can_use_report=%s, can_use_ai=%s
        WHERE username=%s
        """,
        (flag_on(form, "canCreateProject"), flag_on(form, "canDataSource"), flag_on(form, "canReport"), flag_on(form, "canAi"), username),
    )


def handle_me(self):
    name = current_username(self)
    if not name:
        self._json(401, {"error": "请先登录"})
        return
    row = account_flags(name)
    admin = bool(row.get("is_admin"))
    self._json(200, {
        "username": name,
        "isAdmin": admin,
        "canCreateProject": admin or bool(row.get("can_create_project")),
        "canDataSource": admin or bool(row.get("can_use_datasource")),
        "canReport": admin or bool(row.get("can_use_report")),
        "canAi": admin or bool(row.get("can_use_ai")),
        "aiAliyun": _ai_enabled("aliyun"),
        "aiNightingale": _ai_enabled("nightingale"),
        "aiCustom": _ai_enabled("custom"),
        "aiVmlog": _ai_enabled("custom") and _mcp_enabled("vmlog"),
        "aiDaily": _ai_enabled("custom") and _mcp_enabled("daily"),
        "aiRootcause": _ai_enabled("custom") and _ai_enabled("mcp") and _ai_enabled("rootcause"),
    })


def handle_users_get(self):
    name = self._user()
    if not name:
        return
    try:
        require_admin(name)
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_account_flags(cur)
                cur.execute(
                    """
                    SELECT a.id, a.username, a.created_at, a.is_admin, a.can_create_project, a.can_use_datasource, a.can_use_report, a.can_use_ai,
                           (SELECT GROUP_CONCAT(project_id) FROM user_projects WHERE username=a.username) AS project_ids,
                           (SELECT GROUP_CONCAT(source_id) FROM user_data_sources WHERE username=a.username) AS data_source_ids
                    FROM accounts a ORDER BY a.id
                    """
                )
                users = []
                for row in cur.fetchall():
                    item = dict(row)
                    if item.get("created_at"):
                        item["created_at"] = item["created_at"].strftime("%Y-%m-%d %H:%M:%S")
                    users.append(item)
        self._json(200, {"users": users})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})


def handle_user_permissions(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        require_admin(user)
        username = (form.get("username") or "").strip()
        if not valid_username(username):
            raise ValueError("用户名不正确")
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_account_flags(cur)
                cur.execute("SELECT is_admin FROM accounts WHERE username=%s", (username,))
                if not cur.fetchone():
                    raise ValueError("用户不存在")
                save_user_access(cur, username, form)
                password = form.get("password") or ""
                if password:
                    if len(password) < 6:
                        raise ValueError("密码至少 6 位")
                    cur.execute("UPDATE accounts SET password_hash=%s WHERE username=%s", (hash_password(password), username))
        self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})


def handle_user_create(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        require_admin(user)
        username = (form.get("username") or "").strip()
        password = form.get("password") or ""
        if not valid_username(username):
            raise ValueError("用户名需以字母开头，只能包含字母、数字和下划线")
        if len(password) < 6:
            raise ValueError("密码至少 6 位")
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_account_flags(cur)
                cur.execute(
                    """
                    INSERT INTO accounts (username, password_hash, created_at, is_admin, can_create_project, can_use_datasource, can_use_report, can_use_ai)
                    VALUES (%s,%s,%s,0,%s,%s,%s,%s)
                    """,
                    (username, hash_password(password), datetime.now(), flag_on(form, "canCreateProject"), flag_on(form, "canDataSource"), flag_on(form, "canReport"), flag_on(form, "canAi")),
                )
                save_user_access(cur, username, form)
        self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        if "Duplicate" in str(exc) or "1062" in str(exc):
            self._json(400, {"error": "用户名已存在"})
        else:
            self._json(400, {"error": str(exc)[:180]})


def _data_key():
    import hashlib
    auth = CFG.setdefault("auth", {})
    secret = str(auth.get("data_key") or "").strip()
    if secret:
        return hashlib.sha256(secret.encode("utf-8")).digest()
    secret = secrets.token_hex(32)
    auth["data_key"] = secret
    path = Path(__file__).with_name("config.yaml")
    raw_text = path.read_text(encoding="utf-8") if path.exists() else ""
    newline = "\n"
    if "data_key:" in raw_text:
        lines = []
        for line in raw_text.splitlines():
            lines.append(("  data_key: " + secret) if line.strip().startswith("data_key:") else line)
        raw_text = newline.join(lines) + newline
    elif "auth:" in raw_text:
        raw_text = raw_text.replace("auth:" + newline, "auth:" + newline + "  data_key: " + secret + newline, 1)
    else:
        raw_text += newline + "auth:" + newline + "  data_key: " + secret + newline
    path.write_bytes(raw_text.encode("utf-8"))
    return hashlib.sha256(secret.encode("utf-8")).digest()


def _secret_stream(key, nonce, size):
    import hashlib
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:size])


def encrypt_secret(text):
    import base64
    import hashlib
    import hmac
    value = text or ""
    if value.startswith("enc:v1:"):
        return value
    key = _data_key()
    nonce = secrets.token_bytes(16)
    body = bytes(left ^ right for left, right in zip(value.encode("utf-8"), _secret_stream(key, nonce, len(value.encode("utf-8")))))
    mac = hmac.new(key, nonce + body, hashlib.sha256).digest()
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + mac + body).decode("ascii")


def decrypt_secret(stored):
    import base64
    import hashlib
    import hmac
    value = stored or ""
    if not value.startswith("enc:v1:"):
        return value
    raw = base64.urlsafe_b64decode(value[len("enc:v1:"):].encode("ascii"))
    nonce, mac, body = raw[:16], raw[16:48], raw[48:]
    key = _data_key()
    expect = hmac.new(key, nonce + body, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect):
        raise ValueError("数据源密码无法解密，请重新填写")
    plain = bytes(left ^ right for left, right in zip(body, _secret_stream(key, nonce, len(body))))
    return plain.decode("utf-8")


def ensure_data_sources(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS data_sources (
          id BIGINT PRIMARY KEY AUTO_INCREMENT,
          name VARCHAR(80) NOT NULL,
          host VARCHAR(191) NOT NULL,
          port INT NOT NULL DEFAULT 3306,
          username VARCHAR(80) NOT NULL,
          password VARCHAR(512) NOT NULL,
          database_name VARCHAR(80) NOT NULL,
          db_type VARCHAR(16) NOT NULL DEFAULT 'mysql',
          created_at DATETIME NOT NULL
        )
        """
    )
    cur.execute("SHOW COLUMNS FROM data_sources LIKE 'db_type'")
    if not cur.fetchone():
        cur.execute("ALTER TABLE data_sources ADD COLUMN db_type VARCHAR(16) NOT NULL DEFAULT 'mysql'")
    cur.execute("SHOW COLUMNS FROM data_sources LIKE 'password'")
    column = cur.fetchone()
    if column and "512" not in str(column.get("Type") or ""):
        cur.execute("ALTER TABLE data_sources MODIFY password VARCHAR(512) NOT NULL")
    cur.execute("SELECT id, password FROM data_sources")
    for item in cur.fetchall():
        stored = item.get("password") or ""
        if stored.startswith("enc:v1:"):
            continue
        cur.execute("UPDATE data_sources SET password=%s WHERE id=%s", (encrypt_secret(stored), item["id"]))


def data_source_row(cur, source_id):
    cur.execute(
        "SELECT id, name, host, port, username, password, database_name, db_type FROM data_sources WHERE id=%s",
        (int(source_id),),
    )
    row = cur.fetchone()
    if not row:
        raise ValueError("数据源不存在")
    return row


def source_type(row):
    kind = str((row or {}).get("db_type") or "mysql").strip().lower()
    return "postgresql" if kind in ("postgresql", "postgres", "pg") else "mysql"


def source_port(row):
    return int((row or {}).get("port") or (5432 if source_type(row) == "postgresql" else 3306))


def connect_data_source(row, read_timeout=20):
    import pymysql
    password = decrypt_secret(row.get("password") or "")
    try:
        if source_type(row) == "postgresql":
            import psycopg2
            import psycopg2.extras
            return psycopg2.connect(
                host=row["host"],
                port=source_port(row),
                user=row["username"],
                password=password,
                dbname=row["database_name"],
                connect_timeout=5,
                cursor_factory=psycopg2.extras.RealDictCursor,
            )
        return pymysql.connect(
            host=row["host"],
            port=source_port(row),
            user=row["username"],
            password=password,
            database=row["database_name"],
            connect_timeout=5,
            read_timeout=read_timeout,
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
        )
    except Exception as exc:
        message = str(exc)
        secret = decrypt_secret(row.get("password") or "")
        if secret:
            message = message.replace(secret, "******")
        raise ValueError("连接失败：" + message[:180])


def public_source(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "host": row["host"],
        "port": source_port(row),
        "username": row["username"],
        "database_name": row["database_name"],
        "db_type": source_type(row),
    }


def list_data_sources(username=None):
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            sql = "SELECT id, name, host, port, username, database_name, db_type FROM data_sources"
            args = ()
            if username:
                sql += " WHERE id IN (SELECT source_id FROM user_data_sources WHERE username=%s)"
                args = (username,)
            sql += " ORDER BY id DESC"
            cur.execute(sql, args)
            return [public_source(row) for row in cur.fetchall()]


def can_query_source(username, source_id):
    row = account_flags(username)
    if row.get("is_admin"):
        return True
    if not row.get("can_use_report"):
        return False
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM user_data_sources WHERE username=%s AND source_id=%s",
                (username, int(source_id)),
            )
            return bool(cur.fetchone())


def save_data_source(form):
    name = (form.get("name") or "").strip()
    host = (form.get("host") or "").strip()
    username = (form.get("username") or "").strip()
    password = form.get("password") or ""
    database_name = (form.get("database") or "").strip()
    db_type = source_type({"db_type": form.get("dbType") or "mysql"})
    source_id = (form.get("id") or "").strip()
    default_port = "5432" if db_type == "postgresql" else "3306"
    try:
        port = int((form.get("port") or default_port).strip())
    except ValueError:
        raise ValueError("端口不正确")
    if not name or not host or not username or not database_name:
        raise ValueError("请填写名称、主机、用户名和数据库")
    if not 1 <= port <= 65535:
        raise ValueError("端口不正确")
    if len(name) > 80:
        raise ValueError("名称不能超过 80 个字")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            if source_id:
                if not source_id.isdigit():
                    raise ValueError("数据源不存在")
                current = data_source_row(cur, source_id)
                if not password:
                    password = current["password"]
                else:
                    password = encrypt_secret(password)
                cur.execute(
                    """
                    UPDATE data_sources
                    SET name=%s, host=%s, port=%s, username=%s, password=%s, database_name=%s, db_type=%s
                    WHERE id=%s
                    """,
                    (name, host, port, username, password, database_name, db_type, int(source_id)),
                )
            else:
                if not password:
                    raise ValueError("请填写密码")
                cur.execute(
                    """
                    INSERT INTO data_sources (name, host, port, username, password, database_name, db_type, created_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (name, host, port, username, encrypt_secret(password), database_name, db_type, datetime.now()),
                )


def delete_data_source(source_id):
    if not str(source_id).isdigit():
        raise ValueError("数据源不存在")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            cur.execute("DELETE FROM data_sources WHERE id=%s", (int(source_id),))


def test_data_source(form):
    source_id = (form.get("id") or "").strip()
    if source_id.isdigit() and not (form.get("password") or ""):
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_data_sources(cur)
                row = data_source_row(cur, source_id)
    else:
        try:
            port = int((form.get("port") or ("5432" if source_type({"db_type": form.get("dbType")}) == "postgresql" else "3306")).strip())
        except ValueError:
            raise ValueError("端口不正确")
        row = {
            "host": (form.get("host") or "").strip(),
            "port": port,
            "username": (form.get("username") or "").strip(),
            "password": form.get("password") or "",
            "database_name": (form.get("database") or "").strip(),
            "db_type": source_type({"db_type": form.get("dbType")}),
        }
    link = connect_data_source(row)
    try:
        with link.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            cur.fetchone()
    finally:
        link.close()


def read_only_sql(sql):
    text = (sql or "").strip().rstrip(";").strip()
    if not text:
        raise ValueError("请填写查询语句")
    if ";" in text:
        raise ValueError("一次只能执行一条查询")
    lowered = text.lstrip("(").lower()
    if not (lowered.startswith("select") or lowered.startswith("with")):
        raise ValueError("只允许查询语句")
    blocked = (" into ", " outfile", " dumpfile", " for update", " lock in ", " sleep(")
    padded = " " + lowered + " "
    if any(word in padded for word in blocked):
        raise ValueError("这条语句不能执行")
    return text


def plain_cell(value):
    from datetime import date, datetime as date_time
    from decimal import Decimal
    if isinstance(value, date_time):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def report_tables(source_id):
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            row = data_source_row(cur, source_id)
    link = connect_data_source(row)
    try:
        with link.cursor() as cur:
            if source_type(row) == "postgresql":
                cur.execute(
                    "SELECT table_name AS name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name"
                )
            else:
                cur.execute(
                    "SELECT table_name AS name FROM information_schema.tables WHERE table_schema=%s ORDER BY table_name",
                    (row["database_name"],),
                )
            names = [item["name"] for item in cur.fetchall()]
    finally:
        link.close()
    return names



def report_columns(source_id, table):
    if not re.fullmatch(r"[A-Za-z0-9_]+", table or ""):
        raise ValueError("请选择数据表")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            row = data_source_row(cur, source_id)
    link = connect_data_source(row)
    try:
        with link.cursor() as cur:
            quoted = '"%s"' % table if source_type(row) == "postgresql" else "`%s`" % table
            cur.execute("SELECT * FROM %s LIMIT 0" % quoted)
            return [item[0] for item in cur.description or []]
    finally:
        link.close()


def report_query(source_id, sql):
    statement = read_only_sql(sql)
    statement = re.sub(r"(?is)\blimit\s*(\d+)\s*$", r"LIMIT \1", statement)
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            row = data_source_row(cur, source_id)
    link = connect_data_source(row)
    try:
        with link.cursor() as cur:
            cur.execute(statement)
            found = cur.fetchall()
    finally:
        link.close()
    columns = list(found[0].keys()) if found else []
    rows = [{key: plain_cell(value) for key, value in item.items()} for item in found]
    return {"columns": columns, "rows": rows, "truncated": False}


def gpu_bounds(window):
    now = datetime.now().replace(microsecond=0)
    if window == "1h":
        return now - timedelta(hours=1), now
    if window == "6h":
        return now - timedelta(hours=6), now
    if window == "today":
        return now.replace(hour=0, minute=0, second=0), now
    if window == "7d":
        return now - timedelta(days=7), now
    if window == "30d":
        return now - timedelta(days=30), now
    return now - timedelta(hours=24), now


def gpu_months(start, end):
    months = []
    year, month = start.year, start.month
    while (year, month) <= (end.year, end.month):
        months.append("%04d%02d" % (year, month))
        month += 1
        if month == 13:
            year += 1
            month = 1
    return months


def gpu_existing_tables(link, database, prefix, months):
    wanted = ["%s_%s" % (prefix, item) for item in months]
    safe = [name for name in wanted if re.fullmatch(r"vsr_task_(timing|shot)_\d{6}", name)]
    if not safe:
        return []
    with link.cursor() as cur:
        marks = ",".join(["%s"] * len(safe))
        cur.execute(
            "SELECT table_name AS name FROM information_schema.tables WHERE table_schema=%s AND table_name IN (" + marks + ")",
            tuple([database] + safe),
        )
        found = {item["name"] for item in cur.fetchall()}
    return [name for name in safe if name in found]


def gpu_add(bucket, item, fields):
    for name in fields:
        bucket[name] = bucket.get(name, 0) + (plain_cell(item.get(name)) or 0)


def gpu_avg(total, count):
    total = plain_cell(total) or 0
    count = plain_cell(count) or 0
    if not count:
        return None
    return round(float(total) / float(count))


def gpu_report(source_id, window):
    start, end = gpu_bounds(window)
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            row = data_source_row(cur, source_id)
    link = connect_data_source(row, 40)
    try:
        months = gpu_months(start, end)
        timing_tables = gpu_existing_tables(link, row["database_name"], "vsr_task_timing", months)
        shot_tables = gpu_existing_tables(link, row["database_name"], "vsr_task_shot", months)
        if not timing_tables and not shot_tables:
            raise ValueError("这个数据源没有视频增强任务表")
        machines = {}
        gpus = {}
        with link.cursor() as cur:
            for name in timing_tables:
                cur.execute(
                    """
                    SELECT private_server_ip AS ip, COUNT(*) AS tasks, SUM(status='failed') AS failed,
                           SUM(shots_infer_wall_ms) AS infer_sum, SUM(shots_infer_wall_ms IS NOT NULL) AS infer_n,
                           SUM(TIMESTAMPDIFF(SECOND, video_decode_start, video_decode_end)) AS decode_sum,
                           SUM(video_decode_start IS NOT NULL AND video_decode_end IS NOT NULL) AS decode_n,
                           SUM(TIMESTAMPDIFF(SECOND, video_encode_start, video_encode_end)) AS encode_sum,
                           SUM(video_encode_start IS NOT NULL AND video_encode_end IS NOT NULL) AS encode_n,
                           SUM(total_frames) AS frames
                    FROM `%s`
                    WHERE created_at >= %%s AND created_at < %%s AND private_server_ip <> ''
                    GROUP BY private_server_ip
                    """ % name,
                    (start, end),
                )
                for item in cur.fetchall():
                    ip = str(item.get("ip") or "").strip()
                    if not ip:
                        continue
                    bucket = machines.setdefault(ip, {})
                    gpu_add(bucket, item, ("tasks", "failed", "infer_sum", "infer_n", "decode_sum", "decode_n", "encode_sum", "encode_n", "frames"))
            for name in shot_tables:
                cur.execute(
                    """
                    SELECT private_server_ip AS ip, gpu_id, COUNT(*) AS shots, SUM(status='failed') AS failed,
                           SUM(elapsed_ms) AS elapsed_sum, SUM(elapsed_ms IS NOT NULL) AS elapsed_n
                    FROM `%s`
                    WHERE created_at >= %%s AND created_at < %%s AND private_server_ip <> '' AND gpu_id IS NOT NULL
                    GROUP BY private_server_ip, gpu_id
                    """ % name,
                    (start, end),
                )
                for item in cur.fetchall():
                    ip = str(item.get("ip") or "").strip()
                    try:
                        gpu_id = int(item.get("gpu_id"))
                    except (TypeError, ValueError):
                        continue
                    if not ip or gpu_id < 0 or gpu_id > 15:
                        continue
                    bucket = gpus.setdefault((ip, gpu_id), {})
                    gpu_add(bucket, item, ("shots", "failed", "elapsed_sum", "elapsed_n"))
    finally:
        link.close()
    machine_rows = []
    for ip, item in machines.items():
        machine_rows.append({
            "ip": ip,
            "tasks": int(item.get("tasks") or 0),
            "failed": int(item.get("failed") or 0),
            "infer_ms": gpu_avg(item.get("infer_sum"), item.get("infer_n")),
            "decode_ms": None if gpu_avg(item.get("decode_sum"), item.get("decode_n")) is None else gpu_avg(item.get("decode_sum"), item.get("decode_n")) * 1000,
            "encode_ms": None if gpu_avg(item.get("encode_sum"), item.get("encode_n")) is None else gpu_avg(item.get("encode_sum"), item.get("encode_n")) * 1000,
            "frames": int(item.get("frames") or 0),
        })
    machine_rows.sort(key=lambda item: (-(item["infer_ms"] or 0), item["ip"]))
    gpu_rows = []
    for (ip, gpu_id), item in gpus.items():
        gpu_rows.append({
            "ip": ip,
            "gpu_id": gpu_id,
            "shots": int(item.get("shots") or 0),
            "failed": int(item.get("failed") or 0),
            "avg_ms": gpu_avg(item.get("elapsed_sum"), item.get("elapsed_n")),
        })
    gpu_rows.sort(key=lambda item: (item["ip"], item["gpu_id"]))
    return {
        "machines": machine_rows,
        "gpus": gpu_rows,
        "from": start.strftime("%Y-%m-%d %H:%M"),
        "to": end.strftime("%Y-%m-%d %H:%M"),
    }



def gpu_step(window):
    if window == "1h":
        return 600, "10m"
    if window in ("7d", "30d"):
        return 86400, "day"
    return 3600, "hour"


def gpu_median(values):
    rows = sorted(value for value in values if value)
    if not rows:
        return None
    return rows[len(rows) // 2]


def gpu_label(moment, kind):
    if kind == "day":
        return moment.strftime("%m-%d")
    if kind == "10m":
        return moment.strftime("%H:%M")
    return moment.strftime("%m-%d %H:%M")


def gpu_trend(source_id, window, ip):
    if not re.fullmatch(r"[0-9A-Za-z.:_-]{1,64}", ip or ""):
        raise ValueError("请选择机器")
    start, end = gpu_bounds(window)
    step, kind = gpu_step(window)
    query_start = start if kind == "day" else start - timedelta(days=1)
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            row = data_source_row(cur, source_id)
    link = connect_data_source(row, 40)
    try:
        timing_tables = gpu_existing_tables(link, row["database_name"], "vsr_task_timing", gpu_months(query_start, end))
        shot_tables = gpu_existing_tables(link, row["database_name"], "vsr_task_shot", gpu_months(start, end))
        if not timing_tables:
            raise ValueError("这个数据源没有视频增强任务表")
        timing = {}
        shots = {}
        bucket_expr = "DATE(created_at)" if kind == "day" else "FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(created_at) / %s) * %s)"
        bucket_args = () if kind == "day" else (step, step)
        with link.cursor() as cur:
            for name in timing_tables:
                cur.execute(
                    """
                    SELECT private_server_ip AS ip,
                           {bucket} AS bucket,
                           COUNT(*) AS tasks, SUM(status='failed') AS failed,
                           SUM(shots_infer_wall_ms) AS infer_sum, SUM(shots_infer_wall_ms IS NOT NULL) AS infer_n,
                           SUM(total_frames) AS frames
                    FROM `{table}`
                    WHERE created_at >= %s AND created_at < %s AND private_server_ip <> ''
                    GROUP BY ip, bucket
                    """.format(bucket=bucket_expr, table=name),
                    bucket_args + (query_start, end),
                )
                for item in cur.fetchall():
                    host = str(item.get("ip") or "").strip()
                    bucket = item.get("bucket")
                    if not host or not bucket:
                        continue
                    slot = timing.setdefault((host, bucket), {})
                    gpu_add(slot, item, ("tasks", "failed", "infer_sum", "infer_n", "frames"))
            for name in shot_tables:
                cur.execute(
                    """
                    SELECT {bucket} AS bucket,
                           gpu_id, COUNT(*) AS shots, SUM(status='failed') AS failed,
                           SUM(elapsed_ms) AS elapsed_sum, SUM(elapsed_ms IS NOT NULL) AS elapsed_n
                    FROM `{table}`
                    WHERE created_at >= %s AND created_at < %s AND private_server_ip = %s AND gpu_id IS NOT NULL
                    GROUP BY bucket, gpu_id
                    """.format(bucket=bucket_expr, table=name),
                    bucket_args + (start, end, ip),
                )
                for item in cur.fetchall():
                    bucket = item.get("bucket")
                    try:
                        gpu_id = int(item.get("gpu_id"))
                    except (TypeError, ValueError):
                        continue
                    if not bucket or gpu_id < 0 or gpu_id > 15:
                        continue
                    slot = shots.setdefault((gpu_id, bucket), {})
                    gpu_add(slot, item, ("shots", "failed", "elapsed_sum", "elapsed_n"))
    finally:
        link.close()
    visible_from = start.date() if kind == "day" else start
    buckets = sorted(moment for host, moment in timing if host == ip and moment >= visible_from)
    fleet = {}
    for (host, moment), item in timing.items():
        if int(item.get("tasks") or 0) < 5:
            continue
        value = gpu_avg(item.get("infer_sum"), item.get("infer_n"))
        if value:
            fleet.setdefault(moment, []).append(value)
    points = []
    for moment in buckets:
        item = timing.get((ip, moment), {})
        prev = timing.get((ip, moment - timedelta(days=1)), {})
        infer_ms = gpu_avg(item.get("infer_sum"), item.get("infer_n"))
        fleet_ms = gpu_median(fleet.get(moment, []))
        tasks = int(item.get("tasks") or 0)
        points.append({
            "time": gpu_label(moment, kind),
            "tasks": tasks,
            "failed": int(item.get("failed") or 0),
            "infer_ms": infer_ms,
            "frames": int(item.get("frames") or 0),
            "fleet_infer_ms": None if fleet_ms is None else int(fleet_ms),
            "prev_tasks": int(prev.get("tasks") or 0),
            "prev_infer_ms": gpu_avg(prev.get("infer_sum"), prev.get("infer_n")),
            "prev_frames": int(prev.get("frames") or 0),
        })
    task_mid = gpu_median([item["tasks"] for item in points if item["tasks"] >= 5]) or 0
    for item in points:
        quiet = bool(task_mid and item["tasks"] < task_mid * 0.5)
        comparable = item["prev_tasks"] >= 5 and item["tasks"] >= item["prev_tasks"] * 0.5
        item["quiet"] = quiet
        item["slow"] = bool(not quiet and comparable and item["infer_ms"] and item["prev_infer_ms"] and item["infer_ms"] > item["prev_infer_ms"] * 1.15)
    gpu_rows = []
    for (gpu_id, moment), item in shots.items():
        gpu_rows.append({
            "gpu_id": gpu_id,
            "time": gpu_label(moment, kind),
            "order": moment.strftime("%Y-%m-%d %H:%M:%S"),
            "shots": int(item.get("shots") or 0),
            "failed": int(item.get("failed") or 0),
            "avg_ms": gpu_avg(item.get("elapsed_sum"), item.get("elapsed_n")),
        })
    by_time = {}
    for item in gpu_rows:
        if item.get("avg_ms"):
            by_time.setdefault(item["time"], []).append(item["avg_ms"])
    for item in gpu_rows:
        middle = gpu_median(by_time.get(item["time"], []))
        item["slow"] = bool(middle and item.get("avg_ms") and item["avg_ms"] > middle * 1.25)
    gpu_rows.sort(key=lambda item: (item["gpu_id"], item["order"]))
    for item in gpu_rows:
        item.pop("order", None)
    return {"ip": ip, "step": kind, "points": points, "gpus": gpu_rows}


def handle_gpu_trend(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_report"):
            raise ValueError("没有日志报表权限")
        source_id = (form.get("sourceId") or "").strip()
        if not source_id.isdigit():
            raise ValueError("请选择数据源")
        if not can_query_source(user, source_id):
            raise ValueError("没有这个数据源的权限")
        window = (form.get("window") or "24h").strip()
        if window not in ("1h", "6h", "24h", "today", "7d", "30d"):
            window = "24h"
        self._json(200, gpu_trend(source_id, window, (form.get("ip") or "").strip()))
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


def handle_gpu_report(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_report"):
            raise ValueError("没有日志报表权限")
        source_id = (form.get("sourceId") or "").strip()
        if not source_id.isdigit():
            raise ValueError("请选择数据源")
        if not can_query_source(user, source_id):
            raise ValueError("没有这个数据源的权限")
        window = (form.get("window") or "24h").strip()
        if window not in ("1h", "6h", "24h", "today", "7d", "30d"):
            window = "24h"
        self._json(200, gpu_report(source_id, window))
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


def handle_data_sources(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if action == "list":
            report_scope = (form.get("scope") or "") == "report"
            if account_flags(user).get("is_admin") or (module_allowed(user, "can_use_datasource") and not report_scope):
                sources = list_data_sources()
            elif module_allowed(user, "can_use_report"):
                sources = list_data_sources(user)
            else:
                raise ValueError("没有权限")
            self._json(200, {"sources": sources})
            return
        if not module_allowed(user, "can_use_datasource"):
            raise ValueError("没有数据接入权限")
        elif action == "delete":
            delete_data_source(form.get("id") or "")
            self._json(200, {"ok": True})
        elif action == "test":
            test_data_source(form)
            self._json(200, {"ok": True})
        else:
            save_data_source(form)
            self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


def handle_report(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_report"):
            raise ValueError("没有日志报表权限")
        source_id = (form.get("sourceId") or "").strip()
        if not source_id.isdigit():
            raise ValueError("请选择数据源")
        if not can_query_source(user, source_id):
            raise ValueError("没有这个数据源的权限")
        if action == "tables":
            self._json(200, {"tables": report_tables(source_id)})
        elif action == "columns":
            self._json(200, {"columns": report_columns(source_id, form.get("table") or "")})
        else:
            self._json(200, report_query(source_id, form.get("sql") or ""))
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})




def saved_report_rows(username):
    admin = account_flags(username).get("is_admin")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            sql = """
                SELECT r.id, r.name, r.source_id, s.name AS source_name, r.table_name, r.chart_kind,
                       r.axis_x, r.axis_y, r.sql_text, r.created_by, r.updated_at
                FROM saved_reports r
                LEFT JOIN data_sources s ON s.id=r.source_id
            """
            args = ()
            if not admin:
                sql += " WHERE r.source_id IN (SELECT source_id FROM user_data_sources WHERE username=%s)"
                args = (username,)
            sql += " ORDER BY r.updated_at DESC, r.id DESC"
            cur.execute(sql, args)
            rows = []
            for item in cur.fetchall():
                updated = item.get("updated_at")
                item["updated_at"] = updated.strftime("%Y-%m-%d %H:%M:%S") if updated else ""
                item["source_name"] = item.get("source_name") or ""
                rows.append(item)
            return rows


def save_saved_report(username, form):
    name = (form.get("name") or "").strip()
    source_id = (form.get("sourceId") or "").strip()
    table_name = (form.get("table") or "").strip()
    kind = (form.get("kind") or "bar").strip()
    axis_x = (form.get("axisX") or "").strip()[:80]
    axis_y = (form.get("axisY") or "").strip()[:80]
    statement = read_only_sql(form.get("sql") or "")
    report_id = (form.get("id") or "").strip()
    if not name:
        raise ValueError("请填写报表名称")
    if len(name) > 80:
        raise ValueError("名称不能超过 80 个字")
    if kind not in ("bar", "line", "table"):
        raise ValueError("图表类型不正确")
    if not source_id.isdigit() or not can_query_source(username, source_id):
        raise ValueError("没有这个数据源的权限")
    if table_name and not re.fullmatch(r"[A-Za-z0-9_]+", table_name):
        raise ValueError("数据表不正确")
    if len(statement) > 20000:
        raise ValueError("查询语句过长")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_data_sources(cur)
            if report_id:
                if not report_id.isdigit():
                    raise ValueError("报表不存在")
                cur.execute("SELECT id FROM saved_reports WHERE id=%s", (int(report_id),))
                if not cur.fetchone():
                    raise ValueError("报表不存在")
                cur.execute(
                    """
                    UPDATE saved_reports
                    SET name=%s, source_id=%s, table_name=%s, chart_kind=%s, axis_x=%s, axis_y=%s, sql_text=%s, updated_at=%s
                    WHERE id=%s
                    """,
                    (name, int(source_id), table_name[:80], kind, axis_x, axis_y, statement, datetime.now(), int(report_id)),
                )
                return int(report_id)
            cur.execute(
                """
                INSERT INTO saved_reports
                  (name, source_id, table_name, chart_kind, axis_x, axis_y, sql_text, created_by, updated_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (name, int(source_id), table_name[:80], kind, axis_x, axis_y, statement, username, datetime.now()),
            )
            return cur.lastrowid


def delete_saved_report(username, report_id):
    if not str(report_id).isdigit():
        raise ValueError("报表不存在")
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT source_id FROM saved_reports WHERE id=%s", (int(report_id),))
            row = cur.fetchone()
            if not row:
                raise ValueError("报表不存在")
            if not can_query_source(username, row["source_id"]):
                raise ValueError("没有这个数据源的权限")
            cur.execute("DELETE FROM saved_reports WHERE id=%s", (int(report_id),))


def handle_saved_reports(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_report"):
            raise ValueError("没有日志报表权限")
        if action == "list":
            self._json(200, {"reports": saved_report_rows(user)})
        elif action == "delete":
            delete_saved_report(user, form.get("id") or "")
            self._json(200, {"ok": True})
        else:
            report_id = save_saved_report(user, form)
            self._json(200, {"ok": True, "id": report_id})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})

def ensure_feishu_report(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS feishu_slow_report (
          id TINYINT PRIMARY KEY,
          webhook VARCHAR(500) NOT NULL DEFAULT '',
          enabled TINYINT NOT NULL DEFAULT 0,
          send_hour TINYINT NOT NULL DEFAULT 9,
          send_minute TINYINT NOT NULL DEFAULT 0,
          last_sent_on DATE NULL,
          last_attempt DATETIME NULL
        )
        """
    )
    cur.execute("INSERT IGNORE INTO feishu_slow_report (id, webhook, enabled, send_hour, send_minute) VALUES (1,'',0,9,0)")


def feishu_settings():
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_feishu_report(cur)
            cur.execute("SELECT webhook, enabled, send_hour, send_minute, last_sent_on FROM feishu_slow_report WHERE id=1")
            row = cur.fetchone() or {}
    sent = row.get("last_sent_on")
    return {
        "webhook": row.get("webhook") or "",
        "enabled": int(row.get("enabled") or 0),
        "time": "%02d:%02d" % (int(row.get("send_hour") or 9), int(row.get("send_minute") or 0)),
        "lastSentOn": sent.strftime("%Y-%m-%d") if sent else "",
    }


def save_feishu_settings(form):
    webhook = (form.get("webhook") or "").strip()
    source_id = (form.get("sourceId") or "").strip()
    enabled = 1 if (form.get("enabled") or "") in ("1", "on", "true") else 0
    raw = (form.get("time") or "09:00").strip()
    parts = raw.split(":")
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        raise ValueError("发送时间不正确")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError("发送时间不正确")
    if enabled or webhook:
        check_feishu_webhook(webhook)
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_feishu_report(cur)
            cur.execute(
                "UPDATE feishu_slow_report SET webhook=%s, enabled=%s, send_hour=%s, send_minute=%s WHERE id=1",
                (webhook, enabled, hour, minute),
            )


def check_feishu_webhook(webhook):
    from urllib.parse import urlparse
    parsed = urlparse(webhook or "")
    if parsed.scheme != "https" or (parsed.hostname or "") not in ("open.feishu.cn", "open.larksuite.com"):
        raise ValueError("请填写飞书机器人地址")


def send_feishu_text(webhook, text):
    import json as json_lib
    import urllib.request
    check_feishu_webhook(webhook)
    payload = json_lib.dumps({"msg_type": "text", "content": {"text": text}}, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(webhook, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        body = response.read().decode("utf-8", "replace")
    if '"code":0' not in body.replace(" ", "") and '"StatusCode":0' not in body.replace(" ", ""):
        raise ValueError("飞书没有接收：" + body[:120])


def ensure_project_feishu(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS project_feishu (
          project_id BIGINT PRIMARY KEY,
          webhook VARCHAR(500) NOT NULL DEFAULT '',
          enabled TINYINT NOT NULL DEFAULT 0,
          send_hour TINYINT NOT NULL DEFAULT 9,
          send_minute TINYINT NOT NULL DEFAULT 0,
          time_window VARCHAR(16) NOT NULL DEFAULT '15m',
          time_from VARCHAR(40) NOT NULL DEFAULT '',
          time_to VARCHAR(40) NOT NULL DEFAULT '',
          container_name VARCHAR(128) NOT NULL DEFAULT '',
          realtime TINYINT NOT NULL DEFAULT 0,
          last_sent_on DATE NULL,
          last_attempt DATETIME NULL
        )
        """
    )


def project_feishu_rows(username):
    admin = bool(account_flags(username).get("is_admin"))
    sql = """
        SELECT p.id AS project_id, p.name,
               f.webhook, f.enabled, f.send_hour, f.send_minute, f.time_window, f.time_from, f.time_to,
               f.container_name, f.realtime, f.last_sent_on
        FROM projects p
        LEFT JOIN project_feishu f ON f.project_id=p.id
    """
    args = ()
    if not admin:
        sql += " WHERE p.id IN (SELECT project_id FROM user_projects WHERE username=%s)"
        args = (username,)
    sql += " ORDER BY p.id DESC"
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_project_feishu(cur)
            cur.execute(sql, args)
            rows = []
            for row in cur.fetchall():
                sent = row.get("last_sent_on")
                rows.append({
                    "project_id": row["project_id"],
                    "name": row["name"],
                    "webhook": row.get("webhook") or "",
                    "enabled": int(row.get("enabled") or 0),
                    "time": "%02d:%02d" % (int(row.get("send_hour") or 9), int(row.get("send_minute") or 0)),
                    "time_window": row.get("time_window") or "15m",
                    "time_from": row.get("time_from") or "",
                    "time_to": row.get("time_to") or "",
                    "container_name": row.get("container_name") or "",
                    "realtime": int(row.get("realtime") or 0),
                    "lastSentOn": sent.strftime("%Y-%m-%d") if sent else "",
                })
    return rows


def save_project_feishu(username, form):
    project_id = (form.get("projectId") or "").strip()
    if not project_id.isdigit() or not can_use_project(username, project_id):
        raise ValueError("没有这个项目的权限")
    window = (form.get("window") or "15m").strip()
    if window not in ("15m", "1h", "6h", "custom"):
        window = "15m"
    admin = bool(account_flags(username).get("is_admin"))
    alert = (form.get("alert") or "") in ("1", "on", "true")
    webhook = (form.get("webhook") or "").strip()
    enabled = 1 if (form.get("enabled") or "") in ("1", "on", "true") else 0
    raw = (form.get("time") or "09:00").strip() or "09:00"
    hour_text, minute_text = (raw.split(":") + ["0"])[:2]
    if not hour_text.isdigit() or not minute_text.isdigit():
        raise ValueError("发送时间不正确")
    hour, minute = int(hour_text), int(minute_text)
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError("发送时间不正确")
    if alert and webhook:
        check_feishu_webhook(webhook)
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_project_feishu(cur)
            cur.execute("SELECT webhook, enabled, send_hour, send_minute, time_window, time_from, time_to, container_name, realtime FROM project_feishu WHERE project_id=%s", (int(project_id),))
            current = cur.fetchone() or {}
            if alert:
                window = current.get("time_window") or window
                form_time_from = current.get("time_from") or ""
                form_time_to = current.get("time_to") or ""
                form_container = current.get("container_name") or ""
                form_realtime = int(current.get("realtime") or 0)
                enabled = int(current.get("enabled") or 0)
                hour = int(current.get("send_hour") or 9)
                minute = int(current.get("send_minute") or 0)
                if (form.get("remove") or "") in ("1", "on", "true"):
                    webhook = ""
                    enabled = 0
                elif not webhook:
                    webhook = current.get("webhook") or ""
                    if not webhook:
                        raise ValueError("请填写飞书 webhook")
            else:
                chosen = (form.get("webhook") or "").strip()
                form_time_from = (form.get("timeFrom") or "")[:40]
                form_time_to = (form.get("timeTo") or "")[:40]
                form_container = (form.get("container") or "")[:128]
                form_realtime = 1 if (form.get("realtime") or "") in ("1", "on", "true") else 0
                if chosen:
                    check_feishu_webhook(chosen)
                    cur.execute("SELECT 1 FROM project_feishu WHERE webhook=%s", (chosen,))
                    if not cur.fetchone():
                        raise ValueError("请选择告警接入中的飞书")
                    webhook = chosen
                else:
                    webhook = current.get("webhook") or ""
                if enabled and not webhook:
                    raise ValueError("请先选择飞书")
            cur.execute(
                """
                INSERT INTO project_feishu
                  (project_id, webhook, enabled, send_hour, send_minute, time_window, time_from, time_to, container_name, realtime)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON DUPLICATE KEY UPDATE
                  webhook=VALUES(webhook), enabled=VALUES(enabled), send_hour=VALUES(send_hour), send_minute=VALUES(send_minute),
                  time_window=VALUES(time_window), time_from=VALUES(time_from), time_to=VALUES(time_to),
                  container_name=VALUES(container_name), realtime=VALUES(realtime)
                """,
                (
                    int(project_id), webhook, enabled, hour, minute, window,
                    form_time_from, form_time_to, form_container, form_realtime,
                ),
            )


def send_slow_report_now(project_id=None):
    import summary
    project_id = str(project_id or "").strip()
    if not project_id.isdigit():
        raise ValueError("请选择项目")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_project_feishu(cur)
            cur.execute("SELECT webhook FROM project_feishu WHERE project_id=%s", (int(project_id),))
            row = cur.fetchone() or {}
    webhook = row.get("webhook") or ""
    if not webhook:
        raise ValueError("请先填写飞书机器人地址")
    text = summary.slow_interface_text(project_id=project_id)
    send_feishu_text(webhook, text)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE project_feishu SET last_sent_on=%s, last_attempt=%s WHERE project_id=%s",
                (datetime.now().date(), datetime.now(), int(project_id)),
            )
    return text


def maybe_send_slow_report():
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_project_feishu(cur)
            cur.execute("SELECT project_id, webhook, enabled, send_hour, send_minute, last_sent_on, last_attempt FROM project_feishu WHERE enabled=1 AND webhook<>''")
            rows = cur.fetchall()
    now = datetime.now(SHANGHAI)
    for settings_row in rows:
        scheduled = now.replace(hour=int(settings_row["send_hour"]), minute=int(settings_row["send_minute"]), second=0, microsecond=0)
        if now < scheduled:
            continue
        sent = settings_row.get("last_sent_on")
        if sent and str(sent)[:10] == now.strftime("%Y-%m-%d"):
            continue
        attempt = settings_row.get("last_attempt")
        if attempt and (datetime.now() - attempt).total_seconds() < 600:
            continue
        project_id = settings_row["project_id"]
        with connect() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE project_feishu SET last_attempt=%s WHERE project_id=%s", (datetime.now(), project_id))
        try:
            send_slow_report_now(project_id)
            print("慢接口报表已发送 %s" % project_id)
        except Exception as exc:
            print("慢接口报表发送失败: %s" % exc)





def ensure_alert_reports(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_reports (
          id BIGINT PRIMARY KEY AUTO_INCREMENT,
          name VARCHAR(80) NOT NULL,
          project_id BIGINT NOT NULL,
          webhook VARCHAR(500) NOT NULL DEFAULT '',
          enabled TINYINT NOT NULL DEFAULT 1,
          send_hour TINYINT NOT NULL DEFAULT 9,
          send_minute TINYINT NOT NULL DEFAULT 0,
          time_window VARCHAR(16) NOT NULL DEFAULT '1h',
          source_id BIGINT NOT NULL DEFAULT 0,
          chart_kind VARCHAR(16) NOT NULL DEFAULT 'bar',
          axis_x VARCHAR(80) NOT NULL DEFAULT '',
          axis_y VARCHAR(80) NOT NULL DEFAULT '',
          sql_text MEDIUMTEXT NULL,
          created_by VARCHAR(80) NOT NULL DEFAULT '',
          updated_at DATETIME NOT NULL,
          KEY idx_alert_reports_project (project_id)
        )
        """
    )


def alert_report_rows(username):
    admin = bool(account_flags(username).get("is_admin"))
    sql = """
        SELECT r.id, r.name, r.project_id, p.name AS project_name, r.source_id, s.name AS source_name, s.db_type,
               r.webhook, r.enabled, r.send_hour, r.send_minute, r.time_window,
               r.chart_kind, r.axis_x, r.axis_y, r.sql_text, r.updated_at
        FROM alert_reports r
        LEFT JOIN projects p ON p.id=r.project_id
        LEFT JOIN data_sources s ON s.id=r.source_id
    """
    args = ()
    if not admin:
        sql += " WHERE r.project_id IN (SELECT project_id FROM user_projects WHERE username=%s)"
        args = (username,)
    sql += " ORDER BY r.updated_at DESC, r.id DESC"
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_alert_reports(cur)
            cur.execute("SHOW COLUMNS FROM alert_reports LIKE 'source_id'")
            if not cur.fetchone():
                cur.execute("ALTER TABLE alert_reports ADD COLUMN source_id BIGINT NOT NULL DEFAULT 0")
            for column, definition in (
                ("chart_kind", "VARCHAR(16) NOT NULL DEFAULT 'bar'"),
                ("axis_x", "VARCHAR(80) NOT NULL DEFAULT ''"),
                ("axis_y", "VARCHAR(80) NOT NULL DEFAULT ''"),
                ("sql_text", "MEDIUMTEXT NULL"),
            ):
                cur.execute("SHOW COLUMNS FROM alert_reports LIKE %s", (column,))
                if not cur.fetchone():
                    cur.execute("ALTER TABLE alert_reports ADD COLUMN " + column + " " + definition)
            cur.execute(sql, args)
            rows = []
            for row in cur.fetchall():
                updated = row.get("updated_at")
                rows.append({
                    "id": row["id"],
                    "name": row["name"],
                    "project_id": row["project_id"],
                    "project_name": row.get("project_name") or "",
                    "source_id": int(row.get("source_id") or 0),
                    "source_name": row.get("source_name") or "",
                    "db_type": source_type(row),
                    "chart_kind": row.get("chart_kind") or "bar",
                    "axis_x": row.get("axis_x") or "",
                    "axis_y": row.get("axis_y") or "",
                    "sql_text": row.get("sql_text") or "",
                    "webhook": row.get("webhook") or "",
                    "enabled": int(row.get("enabled") or 0),
                    "send_time": "%02d:%02d" % (int(row.get("send_hour") or 9), int(row.get("send_minute") or 0)),
                    "time_window": row.get("time_window") or "1h",
                    "updated_at": updated.strftime("%Y-%m-%d %H:%M:%S") if updated else "",
                })
    return rows


def save_alert_report(username, form):
    name = (form.get("name") or "").strip()
    project_id = (form.get("projectId") or "").strip()
    webhook = (form.get("webhook") or "").strip()
    source_id = (form.get("sourceId") or "").strip()
    kind = (form.get("kind") or "bar").strip()
    axis_x = (form.get("axisX") or "").strip()[:80]
    axis_y = (form.get("axisY") or "").strip()[:80]
    statement = read_only_sql(form.get("sql") or "") if (form.get("sql") or "").strip() else ""
    report_id = (form.get("id") or "").strip()
    enabled = 1 if (form.get("enabled") or "") in ("1", "on", "true") else 0
    raw_time = (form.get("time") or "09:00").strip() or "09:00"
    hour_text, minute_text = (raw_time.split(":") + ["0"])[:2]
    if not name:
        raise ValueError("请填写报表名称")
    if len(name) > 80:
        raise ValueError("名称不能超过 80 个字")
    if not project_id.isdigit() or not can_use_project(username, project_id):
        raise ValueError("没有这个项目的权限")
    if not source_id.isdigit() or not can_query_source(username, source_id):
        raise ValueError("请选择数据来源")
    if kind not in ("bar", "line", "table"):
        raise ValueError("图表类型不正确")
    if statement and len(statement) > 20000:
        raise ValueError("查询语句过长")
    if not hour_text.isdigit() or not minute_text.isdigit():
        raise ValueError("发送时间不正确")
    hour, minute = int(hour_text), int(minute_text)
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError("发送时间不正确")
    check_feishu_webhook(webhook)
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_alert_reports(cur)
            ensure_project_feishu(cur)
            cur.execute("SELECT project_id FROM project_feishu WHERE webhook=%s AND webhook<>''", (webhook,))
            if not cur.fetchone():
                raise ValueError("请选择告警接入中的飞书")
            if report_id:
                if not report_id.isdigit():
                    raise ValueError("报表不存在")
                cur.execute("SELECT project_id FROM alert_reports WHERE id=%s", (int(report_id),))
                current = cur.fetchone()
                if not current or not can_use_project(username, current["project_id"]):
                    raise ValueError("报表不存在")
                cur.execute(
                    """
                    UPDATE alert_reports
                    SET name=%s, project_id=%s, source_id=%s, webhook=%s, enabled=%s, send_hour=%s, send_minute=%s,
                        chart_kind=%s, axis_x=%s, axis_y=%s, sql_text=%s, updated_at=%s
                    WHERE id=%s
                    """,
                    (name, int(project_id), int(source_id), webhook, enabled, hour, minute, kind, axis_x, axis_y, statement, datetime.now(), int(report_id)),
                )
                return int(report_id)
            cur.execute(
                """
                INSERT INTO alert_reports
                  (name, project_id, source_id, webhook, enabled, send_hour, send_minute, chart_kind, axis_x, axis_y, sql_text, created_by, updated_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (name, int(project_id), int(source_id), webhook, enabled, hour, minute, kind, axis_x, axis_y, statement, username, datetime.now()),
            )
            return cur.lastrowid


def delete_alert_report(username, report_id):
    if not str(report_id).isdigit():
        raise ValueError("报表不存在")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_alert_reports(cur)
            cur.execute("SELECT project_id FROM alert_reports WHERE id=%s", (int(report_id),))
            row = cur.fetchone()
            if not row or not can_use_project(username, row["project_id"]):
                raise ValueError("报表不存在")
            cur.execute("DELETE FROM alert_reports WHERE id=%s", (int(report_id),))


def handle_alert_reports(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if action == "list":
            self._json(200, {"rows": alert_report_rows(user)})
        elif action == "delete":
            delete_alert_report(user, form.get("id") or "")
            self._json(200, {"ok": True})
        else:
            report_id = save_alert_report(user, form)
            self._json(200, {"ok": True, "id": report_id})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


def handle_project_feishu(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if action == "list":
            self._json(200, {"rows": project_feishu_rows(user)})
        else:
            save_project_feishu(user, form)
            self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


def handle_feishu_report(self, action):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        require_admin(user)
        if action == "get":
            self._json(200, feishu_settings())
        elif action == "send":
            send_slow_report_now(form.get("projectId") or "")
            self._json(200, {"ok": True})
        else:
            save_feishu_settings(form)
            self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})



def handle_source_update(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        require_admin(user)
        source_id = (form.get("id") or "").strip()
        name = (form.get("name") or "").strip()
        base_url = (form.get("baseUrl") or "").strip().rstrip("/")
        account_id = (form.get("accountId") or "1").strip() or "1"
        project_id = (form.get("projectId") or "1").strip() or "1"
        if not source_id.isdigit():
            raise ValueError("日志接入不存在")
        if not name or not base_url:
            raise ValueError("请填写名称和地址")
        with connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM log_sources WHERE id=%s", (int(source_id),))
                if not cur.fetchone():
                    raise ValueError("日志接入不存在")
                cur.execute(
                    "UPDATE log_sources SET name=%s, base_url=%s, account_id=%s, project_id=%s WHERE id=%s",
                    (name[:80], base_url[:300], account_id[:20], project_id[:20], int(source_id)),
                )
        self._json(200, {"ok": True})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


def Handler_do_POST(self):
    _limits.flags = {"seedLimited": False, "requestLimited": False, "chainLimited": False, "focused": False, "seedCap": SEED_LIMIT}
    _limits.trace_ids = []
    path = urlparse(self.path).path
    if path == "/api/audit/list":
        return handle_audit_list(self)
    if path == "/api/sources/update":
        return handle_source_update(self)
    if path == "/api/login/anonymous":
        return handle_anonymous_login(self)
    if path == "/api/new-api-stats":
        return handle_new_api_stats(self)
    if path == "/api/hosts":
        return handle_hosts(self)
    if path == "/api/saved-stats/list":
        return handle_saved_stats(self, "list")
    if path == "/api/saved-stats/delete":
        return handle_saved_stats(self, "delete")
    if path == "/api/saved-stats":
        return handle_saved_stats(self, "save")
    if path == "/api/users/permissions":
        return handle_user_permissions(self)
    if path == "/api/users":
        return handle_user_create(self)
    if path == "/api/data-sources/list":
        return handle_data_sources(self, "list")
    if path == "/api/data-sources/delete":
        return handle_data_sources(self, "delete")
    if path == "/api/data-sources/test":
        return handle_data_sources(self, "test")
    if path == "/api/data-sources":
        return handle_data_sources(self, "save")
    if path == "/api/reports/saved/list":
        return handle_saved_reports(self, "list")
    if path == "/api/reports/saved/delete":
        return handle_saved_reports(self, "delete")
    if path == "/api/reports/saved":
        return handle_saved_reports(self, "save")
    if path == "/api/reports/gpu/trend":
        return handle_gpu_trend(self)
    if path == "/api/reports/gpu":
        return handle_gpu_report(self)
    if path == "/api/reports/tables":
        return handle_report(self, "tables")
    if path == "/api/reports/columns":
        return handle_report(self, "columns")
    if path == "/api/reports/query":
        return handle_report(self, "query")
    if path == "/api/feishu-report/get":
        return handle_feishu_report(self, "get")
    if path == "/api/feishu-report/send":
        return handle_feishu_report(self, "send")
    if path == "/api/feishu-report":
        return handle_feishu_report(self, "save")
    if path == "/api/project-feishu/list":
        return handle_project_feishu(self, "list")
    if path == "/api/project-feishu":
        return handle_project_feishu(self, "save")
    if path == "/api/alert-reports/list":
        return handle_alert_reports(self, "list")
    if path == "/api/alert-reports/delete":
        return handle_alert_reports(self, "delete")
    if path == "/api/alert-reports":
        return handle_alert_reports(self, "save")
    if path == "/api/ai/ask":
        return handle_ai_ask(self)
    if path == "/api/ai/status":
        return handle_ai_status(self)
    if path == "/api/ai/chats":
        return handle_ai_chats(self)
    if path == "/api/ai/file":
        return handle_ai_file(self)
    if path == "/api/ai/prompt":
        return handle_ai_prompt(self)
    if path == "/api/ai/usage":
        return handle_ai_usage(self)
    return _orig_do_post(self)


Handler.do_POST = Handler_do_POST


_orig_read_form = read_form


def read_form(handler):
    from urllib.parse import parse_qs
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length).decode("utf-8") if length else ""
    parsed = parse_qs(raw, keep_blank_values=True)
    form = {}
    for key, values in parsed.items():
        if key in ("sourceIds", "projectIds", "dataSourceIds"):
            form[key] = ",".join(item for item in values if item)
        else:
            form[key] = values[0] if values else ""
    handler._audit_form = form
    return form


_AUDIT_SECRET = ("password", "oldpassword", "newpassword", "webhook")
_AUDIT_ACTIONS = {
    ("POST", "/api/login"): "登录",
    ("POST", "/api/login/anonymous"): "匿名登录",
    ("POST", "/api/logout"): "退出",
    ("POST", "/api/password"): "修改密码",
    ("POST", "/api/search"): "查询链路",
    ("POST", "/api/projects"): "新建项目",
    ("POST", "/api/projects/update"): "修改项目",
    ("POST", "/api/projects/delete"): "删除项目",
    ("GET", "/api/projects"): "查看项目",
    ("POST", "/api/links"): "保存链路",
    ("POST", "/api/links/delete"): "删除链路",
    ("GET", "/api/links"): "查看链路",
    ("POST", "/api/api-stats"): "查询接口统计",
    ("POST", "/api/stats/containers"): "查看容器",
    ("GET", "/api/namespaces/containers"): "按命名空间查看容器",
    ("POST", "/api/sources"): "添加日志接入",
    ("POST", "/api/sources/update"): "修改日志接入",
    ("POST", "/api/sources/delete"): "删除日志接入",
    ("GET", "/api/sources"): "查看日志接入",
    ("POST", "/api/fields"): "添加查询条件",
    ("POST", "/api/fields/delete"): "删除查询条件",
    ("GET", "/api/fields"): "查看查询条件",
    ("POST", "/api/users"): "添加用户",
    ("GET", "/api/users"): "查看用户",
    ("POST", "/api/users/permissions"): "修改用户权限",
    ("POST", "/api/data-sources"): "保存数据接入",
    ("POST", "/api/data-sources/delete"): "删除数据接入",
    ("POST", "/api/data-sources/test"): "测试数据接入",
    ("POST", "/api/data-sources/list"): "查看数据接入",
    ("POST", "/api/reports/gpu"): "查看GPU机器",
    ("POST", "/api/reports/gpu/trend"): "查看GPU机器变化",
    ("POST", "/api/reports/query"): "绘制报表",
    ("POST", "/api/reports/saved"): "保存报表",
    ("POST", "/api/reports/saved/delete"): "删除报表",
    ("POST", "/api/reports/saved/list"): "查看报表",
    ("POST", "/api/reports/tables"): "查看报表数据表",
    ("POST", "/api/reports/columns"): "查看报表字段",
    ("POST", "/api/saved-stats"): "保存统计",
    ("POST", "/api/saved-stats/delete"): "删除统计",
    ("POST", "/api/saved-stats/list"): "查看统计",
    ("POST", "/api/feishu-report"): "保存飞书设置",
    ("POST", "/api/feishu-report/send"): "发送飞书报表",
    ("POST", "/api/feishu-report/get"): "查看飞书设置",
    ("POST", "/api/project-feishu"): "保存项目飞书设置",
    ("POST", "/api/project-feishu/list"): "查看项目飞书设置",
    ("POST", "/api/alert-reports"): "保存告警报表",
    ("POST", "/api/alert-reports/delete"): "删除告警报表",
    ("POST", "/api/alert-reports/list"): "查看告警报表",
    ("POST", "/api/ai/ask"): "使用AI能力",
    ("POST", "/api/ai/status"): "查看AI回复",
    ("POST", "/api/ai/chats"): "查看AI会话",
    ("POST", "/api/hosts"): "查看主机",
    ("POST", "/api/new-api-stats"): "查询新增接口",
    ("GET", "/api/home"): "查看首页",
    ("POST", "/api/audit/list"): "查看操作审计",
}


def audit_action(method, path):
    return _AUDIT_ACTIONS.get((method, path), path.replace("/api/", "") or path)


def audit_detail(handler):
    form = getattr(handler, "_audit_form", None) or {}
    query = parse_qs(urlparse(handler.path).query)
    parts = []
    items = []
    if hasattr(form, "items"):
        items.extend(form.items())
    for key, values in query.items():
        items.append((key, values[0] if isinstance(values, list) and values else values))
    for key, value in items:
        name = str(key or "")
        if name.lower() in _AUDIT_SECRET or "password" in name.lower():
            continue
        text = str(value or "").replace("\n", " ").strip()
        if not text:
            continue
        parts.append("%s=%s" % (name, text[:160]))
    return "；".join(parts)[:1000]


def audit_username(handler, path):
    form = getattr(handler, "_audit_form", None) or {}
    if path == "/api/login/anonymous":
        return "anonymous"
    if path == "/api/login":
        return (form.get("username") if hasattr(form, "get") else "") or "未知"
    try:
        name = current_username(handler)
    except Exception:
        name = ""
    return name or "未登录"


def write_audit(handler, path, state):
    method = getattr(handler, "command", "POST") or "POST"
    address = ""
    if getattr(handler, "client_address", None):
        address = str(handler.client_address[0] or "")
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_audit_logs(cur)
            cur.execute(
                """
                INSERT INTO audit_logs (username, action, method, path, detail, success, ip, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    audit_username(handler, path)[:64],
                    audit_action(method, path)[:80],
                    method[:8],
                    path[:191],
                    audit_detail(handler),
                    1 if int(state.get("code") or 200) < 400 and not state.get("error") else 0,
                    address[:64],
                    datetime.now(),
                ),
            )


def run_audited(handler, method):
    path = urlparse(handler.path).path.split("?")[0]
    if not path.startswith("/api/") or path == "/api/me":
        return method(handler)
    state = {"code": 200, "error": ""}
    original_json = handler._json

    def wrapped_json(code, payload, extra=None):
        state["code"] = int(code or 200)
        if isinstance(payload, dict) and payload.get("error"):
            state["error"] = str(payload.get("error"))[:180]
        if extra is None:
            return original_json(code, payload)
        return original_json(code, payload, extra)

    handler._json = wrapped_json
    try:
        return method(handler)
    except Exception as exc:
        state["code"] = 500
        state["error"] = str(exc)[:180]
        raise
    finally:
        handler._json = original_json
        try:
            write_audit(handler, path, state)
        except Exception:
            pass


def handle_audit_list(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        require_admin(user)
        username = (form.get("username") or "").strip()
        action = (form.get("action") or "").strip()
        sql = "SELECT id, username, action, detail, success, ip, created_at FROM audit_logs WHERE 1=1"
        args = []
        if username:
            sql += " AND username=%s"
            args.append(username)
        if action:
            sql += " AND action LIKE %s"
            args.append("%" + action + "%")
        sql += " ORDER BY id DESC LIMIT 500"
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_audit_logs(cur)
                cur.execute(sql, tuple(args))
                rows = []
                for item in cur.fetchall():
                    created = item.get("created_at")
                    item["created_at"] = created.strftime("%Y-%m-%d %H:%M:%S") if created else ""
                    item["success"] = int(item.get("success") or 0)
                    rows.append(item)
        self._json(200, {"rows": rows, "limited": len(rows) >= 500})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": str(exc)[:180]})


_plain_post = Handler_do_POST


def Handler_do_POST(self):
    return run_audited(self, _plain_post)


Handler.do_POST = Handler_do_POST



def query_logs(source, conditions, window, namespace_name, time_from="", time_to="", limit=SEED_LIMIT, deploy_mode="kubernetes", containers=""):
    span = time_filter(window, time_from, time_to)
    groups = []
    keys = []
    trace_ids = []
    for field, keyword in conditions:
        needles = search_needles(field, keyword)
        groups.append("(" + " OR ".join(json.dumps(item, ensure_ascii=False) for item in needles) + ")")
        if field["kind"] in ("trace_id", "log_id"):
            value = keyword.strip()
            if value and value not in trace_ids:
                trace_ids.append(value)
            if value and value not in keys:
                keys.append(value)
    focused = bool(trace_ids)
    _limits.trace_ids = trace_ids if focused else []
    fetch_limit = TRACE_FETCH_LIMIT if focused else limit
    quoted = " AND ".join(groups)
    scope = scope_filter(deploy_mode, namespace_name)
    containers_clause = container_filter(containers)
    query = '%s %s%s(%s) AND NOT "PING" | first %s by (_time desc) | fields _time, container_name, _msg' % (span, scope, containers_clause, quoted, fetch_limit)
    rows = fetch_rows(source, query, fetch_limit)
    flags = _flag_box()
    flags["focused"] = flags.get("focused") or focused
    flags["seedCap"] = fetch_limit if focused else (flags.get("seedCap") or limit)
    flags["seedLimited"] = flags["seedLimited"] or len(rows) >= fetch_limit
    if focused:
        return rows
    request_limited = False
    for row in rows:
        key = parse_event(row, conditions[0][1])["request_key"]
        if key != UNLINKED_KEY and key not in keys:
            keys.append(key)
        if len(keys) >= REQUEST_LIMIT:
            request_limited = True
            break
    flags["requestLimited"] = flags["requestLimited"] or request_limited
    if not keys:
        return rows
    quoted_ids = " OR ".join(json.dumps(key) for key in keys)
    chain_query = "%s %s%s(%s) | first %s by (_time asc) | fields _time, container_name, _msg" % (span, scope, containers_clause, quoted_ids, CHAIN_LIMIT)
    chain = fetch_rows(source, chain_query, CHAIN_LIMIT)
    flags["chainLimited"] = flags["chainLimited"] or len(chain) >= CHAIN_LIMIT
    seen = set()
    merged = []
    for row in rows + chain:
        marker = (row.get("_time"), row.get("container_name"), row.get("_msg"))
        if marker in seen:
            continue
        seen.add(marker)
        merged.append(row)
    return merged


def save_search(project_id, user_id, window, events):
    loose = 0
    stored = []
    for event in events:
        item = dict(event)
        if item.get("request_key") == UNLINKED_KEY:
            loose += 1
            item["request_key"] = "%s%d" % (LOOSE_PREFIX, loose)
        item["message"] = item.get("message") or ""
        stored.append(item)
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO searches (project_id, user_id, time_window, created_at, hit_count, request_count) VALUES (%s,%s,%s,%s,%s,%s)",
                (project_id, user_id, window, datetime.now(), len(stored), len({item["request_key"] for item in stored})),
            )
            search_id = cur.lastrowid
            if stored:
                cur.executemany(
                    """
                    INSERT INTO events
                    (search_id, event_time, container_name, request_key, user_id, uri, http_method, status_code, duration, summary, span_id, parent_span_id, message)
                    VALUES (%(search_id)s,%(event_time)s,%(container_name)s,%(request_key)s,%(user_id)s,%(uri)s,%(http_method)s,%(status_code)s,%(duration)s,%(summary)s,%(span_id)s,%(parent_span_id)s,%(message)s)
                    """,
                    [{**item, "search_id": search_id} for item in stored],
                )
    return search_id


_orig_load_result = load_result


def load_result(search_id):
    result = _orig_load_result(search_id)
    for item in result.get("requests") or []:
        item["unlinked"] = str(item.get("request_key") or "").startswith(LOOSE_PREFIX)
    result["requests"] = sorted(
        result.get("requests") or [],
        key=lambda item: (
            1 if item.get("unlinked") else 0,
            0 if item.get("error_count") else 1,
            -(item.get("max_duration_ms") or 0),
            str(item.get("started_at") or ""),
        ),
    )
    result["note"] = trace_limit_note(_flag_box())
    return result



_orig_scope_filter = scope_filter


def scope_filter(mode, value):
    text = _orig_scope_filter(mode, value)
    return text.replace("\\-", "-")


def api_stats(sources, deploy_mode, namespaces, containers, window, time_from="", time_to="", include_other_formats=True, offset_days=0):
    span = time_filter(window, time_from, time_to, offset_days)
    prefix = "%s %s%s" % (span, scope_filter(deploy_mode, namespaces), container_filter(containers))
    stats = (
        "stats by (container_name, method, uri) count() as hits, min(%s) as min_ms, max(%s) as max_ms, "
        "avg(%s) as avg_ms, quantile(0.95, %s) as p95_ms, count() if (status:>=400) as errors | sort by (hits desc)"
    )
    queries = [(
        1,
        prefix + '"Uri=[" | extract_regexp `Uri=\\[(?P<uri>[^?\\]]+)` | extract_regexp `Method=\\[(?P<method>[A-Z]+)\\]` | '
        'extract `Time=[<duration>ms]` | extract `Status=[<status>]` | ' + (stats % ("duration", "duration", "duration", "duration")),
    )]
    if include_other_formats:
        queries.append((
            1000,
            prefix + '" HTTP/" | extract_regexp `"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (?P<uri>/[^ ?"]*)[^"]* HTTP/` | '
            'extract_regexp `HTTP/[^"]+" (?:status:)?(?P<status>\\d{3})` | extract_regexp `req_time:(?P<seconds>[0-9.]+)` | '
            + (stats % ("seconds", "seconds", "seconds", "seconds")),
        ))
        queries.append((
            1,
            prefix + '`path":"` | unpack_json | stats by (container_name, path) count() as hits, min(latency) as min_ms, '
            "max(latency) as max_ms, avg(latency) as avg_ms, quantile(0.95, latency) as p95_ms, count() if (status:>=400) as errors | "
            "sort by (hits desc)",
        ))
    from concurrent.futures import ThreadPoolExecutor, wait

    def run(scale, query):
        found = []
        failure = None
        for source in sources:
            try:
                found.extend(fetch_rows(source, query, 1000000, 25))
            except Exception as exc:
                failure = exc
        return scale, found, failure

    pool = ThreadPoolExecutor(max_workers=max(1, len(queries)))
    futures = [pool.submit(run, scale, query) for scale, query in queries]
    done, pending = wait(futures, timeout=28)
    pool.shutdown(wait=False, cancel_futures=True)
    merged = {}
    failures = []
    allowed = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
    for fut in done:
        if fut.cancelled():
            continue
        error = fut.exception()
        if error:
            failures.append(error)
            continue
        scale, found, failure = fut.result()
        if failure:
            failures.append(failure)
        for row in found:
                uri = str(row.get("uri") or row.get("path") or "").split("?")[0].split("#")[0].strip()
                container = str(row.get("container_name") or "").strip()
                method = str(row.get("method") or "").strip().upper()
                if method not in allowed:
                    method = ""
                hits = int(num(row.get("hits")) or 0)
                if not uri or not container or hits <= 0 or uri == "on":
                    continue
                def scaled(field, scale=scale):
                    value = num(row.get(field))
                    return None if value is None else value * scale
                key = (container, method, uri)
                item = merged.get(key)
                avg_ms, p95_ms, min_ms, max_ms = scaled("avg_ms"), scaled("p95_ms"), scaled("min_ms"), scaled("max_ms")
                errors = int(num(row.get("errors")) or 0)
                if not item:
                    merged[key] = {
                        "container_name": container, "method": method, "uri": uri, "hits": hits, "errors": errors,
                        "min_ms": min_ms, "max_ms": max_ms, "avg_ms": avg_ms, "p95_ms": p95_ms,
                    }
                    continue
                total = item["hits"] + hits
                if avg_ms is not None and item.get("avg_ms") is not None and total:
                    item["avg_ms"] = (item["avg_ms"] * item["hits"] + avg_ms * hits) / total
                elif item.get("avg_ms") is None:
                    item["avg_ms"] = avg_ms
                for field, value in (("p95_ms", p95_ms), ("max_ms", max_ms)):
                    if value is not None:
                        item[field] = value if item.get(field) is None else max(item[field], value)
                if min_ms is not None:
                    item["min_ms"] = min_ms if item.get("min_ms") is None else min(item["min_ms"], min_ms)
                item["hits"] = total
                item["errors"] += errors
    if not merged and (pending or failures):
        timed_out = bool(pending) or any(("超时" in str(item)) or ("timed out" in str(item).lower()) for item in failures)
        if timed_out:
            raise ValueError("实时统计超时，请先选择一个容器，或取消实时改用汇总")
        raise ValueError("实时统计失败：" + str(failures[0])[:80])
    return sorted(merged.values(), key=lambda item: item["hits"], reverse=True)


_orig_do_get = Handler.do_GET


def Handler_do_GET(self):
    path = urlparse(self.path).path
    if path == "/api/me":
        return handle_me(self)
    if path == "/api/users":
        return handle_users_get(self)
    return _orig_do_get(self)


Handler.do_GET = Handler_do_GET

_plain_get = Handler_do_GET


def Handler_do_GET(self):
    return run_audited(self, _plain_get)


Handler.do_GET = Handler_do_GET

_AI_SESSIONS = {}
_AI_TASKS = {}
_AI_CLOUD = ("ecs", "ack", "slb", "rds", "pod", "k8s", "kubernetes", "容器", "安全组", "账单", "云上", "阿里云", "规格", "磁盘", "限流", "负载均衡")
_AI_MONITOR = ("告警", "指标", "失联", "仪表盘", "promql", "夜莺", "cpu", "内存", "磁盘使用", "监控", "pod", "k8s", "kubernetes", "容器")
_AI_COMMANDS = ("帮我", "请你", "请把", "请重启", "请删除", "执行命令", "立刻", "马上", "重启一下", "删除一下", "修改规则", "关闭告警", "扩容", "缩容", "释放")


def _ai_is_command(message):
    text = message or ""
    if not any(word in text for word in _AI_COMMANDS):
        return False
    asking = ("哪些", "哪个", "什么", "为什么", "是否", "多少", "几次", "吗", "有没有", "发生", "昨天", "最近")
    return not any(word in text for word in asking)


def _ai_value(text):
    value = (text or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("\"", "'"):
        value = value[1:-1]
    return value


def _ai_config():
    result = {}
    section = ""
    name = ""
    path = Path(__file__).with_name("config.yaml")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception:
        lines = []
    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        key, separator, value = raw.strip().partition(":")
        if not separator:
            continue
        if indent == 0:
            section = key
            name = ""
            continue
        if section != "ai":
            continue
        if indent == 2:
            name = key
            result.setdefault(name, {})
            continue
        if indent == 4 and name:
            parsed = _ai_value(value)
            if isinstance(parsed, str) and parsed.startswith("enc:v1:"):
                try:
                    parsed = decrypt_secret(parsed)
                except Exception:
                    pass
            result[name][key] = parsed
    return result


def _ai_setting(name):
    CFG["ai"] = _ai_config()
    value = (CFG.get("ai") or {}).get(name) or {}
    return value if isinstance(value, dict) else {}


def _ai_enabled(name):
    value = _ai_setting(name)
    return str(value.get("enabled") or "").strip().lower() in ("1", "true", "yes", "on")


def _ai_route(message, previous):
    if previous in ("aliyun", "nightingale", "custom", "vmlog", "daily", "rootcause"):
        return [previous]
    enabled = [item for item in ("aliyun", "nightingale") if _ai_enabled(item)]
    return enabled or ["aliyun"]


def _ai_http(url, payload, headers, timeout=900, on_text=None, method="POST", raw=None):
    import json as json_lib
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    data = raw if raw is not None else json_lib.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    request = Request(url, data=None if method == "GET" else data, headers=headers, method=method)
    chunks = []
    try:
        with urlopen(request, timeout=timeout) as response:
            while True:
                chunk = response.read(4096)
                if not chunk:
                    break
                chunks.append(chunk)
                if on_text:
                    on_text(b"".join(chunks).decode("utf-8", errors="replace"))
            raw = b"".join(chunks).decode("utf-8", errors="replace")
    except TimeoutError:
        if not chunks:
            raise ValueError("等待超时")
        raw = b"".join(chunks).decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip().replace("\n", " ")
        raise ValueError("%s：%s" % (exc.code, detail[:180] or exc.reason))
    try:
        return json_lib.loads(raw) if raw else {}
    except Exception:
        return {"content": raw[:200000]}


def _aliyun_sign(method, path, query, headers, body):
    import hashlib
    import hmac
    from urllib.parse import quote
    setting = _ai_setting("aliyun")
    secret = str(setting.get("access_key_secret") or "")
    canonical_headers = "".join("%s:%s\n" % (key, headers[key]) for key in sorted(headers) if key.startswith("x-acs-"))
    signed = ";".join(key for key in sorted(headers) if key.startswith("x-acs-"))
    canonical_query = "&".join("%s=%s" % (quote(str(key), safe="-_.~"), quote(str(query[key]), safe="-_.~")) for key in sorted(query))
    hashed = hashlib.sha256(body).hexdigest()
    canonical = "\n".join([method, path, canonical_query, canonical_headers, signed, hashed])
    string_to_sign = "ACS3-HMAC-SHA256\n" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    signature = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["Authorization"] = "ACS3-HMAC-SHA256 Credential=%s,SignedHeaders=%s,Signature=%s" % (
        setting.get("access_key_id") or "", signed, signature,
    )


def _aliyun_call(action, path, payload, on_text=None, method="POST", query=None):
    import json as json_lib
    from datetime import datetime, timezone
    setting = _ai_setting("aliyun")
    host = str(setting.get("endpoint") or "openagent.cn-hangzhou.aliyuncs.com").strip()
    query = query or {}
    body = b"" if method == "GET" else json_lib.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    import hashlib
    headers = {
        "host": host,
        "content-type": "application/json; charset=utf-8",
        "x-acs-content-sha256": hashlib.sha256(body).hexdigest(),
        "x-acs-action": action,
        "x-acs-version": "2026-08-01",
        "x-acs-date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "x-acs-signature-nonce": secrets.token_hex(16),
    }
    _aliyun_sign(method, path, query, headers, body)
    from urllib.parse import quote
    suffix = ""
    if query:
        suffix = "?" + "&".join("%s=%s" % (quote(str(key), safe="-_.~"), quote(str(query[key]), safe="-_.~")) for key in sorted(query))
    return _ai_http("https://" + host + path + suffix, payload, headers, on_text=on_text, method=method, raw=body)


def _ai_owner(username, client):
    value = "".join(ch for ch in str(client or "") if ch.isalnum())[:32]
    return username + ":" + (value or "default")


def _ai_state(username, client):
    owner = _ai_owner(username, client)
    state = _AI_SESSIONS.get(owner)
    if isinstance(state, dict) and state.get("loaded"):
        return state
    saved = {}
    chat_id = "".join(ch for ch in str(client or "") if ch.isalnum())[:32]
    if chat_id:
        try:
            _, saved = _ai_chat_load(username, chat_id)
        except Exception:
            saved = {}
    if not isinstance(saved, dict):
        saved = {}
    if isinstance(state, dict):
        for key, value in state.items():
            if value not in ("", None, {}, []):
                saved[key] = value
    saved["loaded"] = True
    _AI_SESSIONS[owner] = saved
    return saved


def _ai_state_save(username, client):
    import json as json_lib
    chat_id = "".join(ch for ch in str(client or "") if ch.isalnum())[:32]
    state = _AI_SESSIONS.get(_ai_owner(username, client))
    if not chat_id or not isinstance(state, dict):
        return
    kept = {key: state.get(key) for key in ("route", "aliyun", "nightingale", "aliyun_prompt", "custom_history", "provider") if state.get(key)}
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_ai_chats(cur)
            cur.execute("SELECT title, turns_json FROM ai_chats WHERE id=%s AND username=%s", (chat_id, username))
            row = cur.fetchone()
            if not row:
                return
            cur.execute(
                "UPDATE ai_chats SET context_json=%s, updated_at=%s WHERE id=%s AND username=%s",
                (json_lib.dumps(kept, ensure_ascii=False), datetime.now(), chat_id, username),
            )

def _ai_images(images):
    import base64
    kept = []
    for item in images or []:
        if not isinstance(item, dict):
            continue
        data = str(item.get("data") or "")
        if not data.startswith("data:image/"):
            continue
        header, _, encoded = data.partition(",")
        mime = header[5:].split(";")[0].strip().lower() or "image/jpeg"
        ext = {"image/jpeg": "jpg", "image/jpg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif"}.get(mime, "jpg")
        try:
            raw = base64.b64decode(encoded, validate=False)
        except Exception:
            continue
        if not raw or len(raw) > 4 * 1024 * 1024:
            continue
        name = str(item.get("name") or ("image." + ext)).strip() or ("image." + ext)
        kept.append({"name": name[:80], "mime": mime, "ext": ext, "bytes": raw})
        if len(kept) >= 4:
            break
    return kept


def _aliyun_upload(session_id, image):
    created = _aliyun_call(
        "CreateAttachmentsUploadTask",
        "/openapi/v1/agent/sessions/%s/attachments/upload-tasks" % session_id,
        {"sourceName": image["name"], "fileExtension": image["ext"]},
    )
    data = created.get("data") if isinstance(created.get("data"), dict) else created
    file_id = str(data.get("fileId") or "").strip()
    upload_url = str(data.get("uploadUrl") or "").strip()
    fields = data.get("formFields") if isinstance(data.get("formFields"), dict) else {}
    if not file_id or not upload_url:
        raise ValueError("阿里云没有返回图片上传地址")
    boundary = "----TraceLog" + secrets.token_hex(12)
    chunks = []
    for key, value in fields.items():
        chunks.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n" % (boundary, key, value)).encode("utf-8"))
    chunks.append(("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: %s\r\n\r\n" % (boundary, image["name"], image["mime"])).encode("utf-8"))
    chunks.append(image["bytes"])
    chunks.append(("\r\n--%s--\r\n" % boundary).encode("utf-8"))
    body = b"".join(chunks)
    _ai_http(upload_url, None, {"Content-Type": "multipart/form-data; boundary=" + boundary}, timeout=120, raw=body)
    finished = _aliyun_call(
        "FinishAttachmentsUploadTask",
        "/openapi/v1/agent/sessions/%s/attachments/upload-tasks/%s/finish" % (session_id, file_id),
        {},
        method="PUT",
    )
    done = finished.get("data") if isinstance(finished.get("data"), dict) else finished
    return {"fileId": file_id, "sourceName": image["name"], "fileExtension": image["ext"], "workspacePath": str(done.get("workspacePath") or "")}


def ask_aliyun(username, message, progress=None, client="", images=None):
    setting = _ai_setting("aliyun")
    if not _ai_enabled("aliyun"):
        raise ValueError("阿里云还没有启用")
    if not str(setting.get("access_key_id") or "").strip() or not str(setting.get("access_key_secret") or "").strip():
        raise ValueError("请先在 config.yaml 填写阿里云 AccessKey")
    state = _ai_state(username, client)
    session_id = str(state.get("aliyun") or "").strip()
    result = {}

    def _note(text, raw=""):
        if progress:
            progress(str(raw) + "\ndata: " + __import__("json").dumps({"type": "REASONING", "delta": "\n" + text}, ensure_ascii=False))
    for attempt in (1, 2):
        if not session_id:
            created = _aliyun_call("CreateSession", "/openapi/v1/agent/sessions", {"title": "TraceLog"})
            session_id = str(((created.get("data") or {}).get("sessionId") or created.get("sessionId") or "")).strip()
            if not session_id:
                raise ValueError("阿里云没有返回会话")
            state["aliyun"] = session_id
            state["aliyun_new"] = True
            _ai_state_save(username, client)
        try:
            before = ""
            try:
                before = _aliyun_saved_answer(session_id)
            except Exception:
                before = ""
            content = message
            prompt = _ai_prompt(username, "aliyun")
            fresh = state.pop("aliyun_new", False)
            if prompt and (fresh or state.get("aliyun_prompt") != prompt):
                content = "请遵守以下要求：\n" + prompt + "\n\n用户问题：" + message
                state["aliyun_prompt"] = prompt
            payload = {"type": "MESSAGE", "content": content}
            if images:
                payload["attachments"] = [_aliyun_upload(session_id, image) for image in images]
            result = _aliyun_call("SendMessage", "/openapi/v1/agent/sessions/%s/messages" % session_id, payload, on_text=progress)
            break
        except ValueError as exc:
            if "等待超时" in str(exc):
                waited = _aliyun_wait_answer(session_id, before, _note)
                if waited:
                    return {"answer": waited, "steps": ""}
            if attempt == 1 and ("Session.NotIdle" in str(exc) or "InvalidSession" in str(exc) or "NotFound" in str(exc)):
                session_id = ""
                state.pop("aliyun", None)
                state.pop("aliyun_prompt", None)
                _ai_state_save(username, client)
                continue
            raise
    raw_text = str(result.get("content") or "")
    parsed = _aliyun_parts(raw_text)
    answer = parsed["answer"]
    steps = parsed["steps"]
    complete = "[DONE]" in raw_text or "_END" in raw_text or "FINISHED" in raw_text.upper()
    if not complete or not answer:
        waited = _aliyun_wait_answer(session_id, before, lambda text: _note(text, raw_text))
        if waited and len(waited) >= len(answer):
            answer = waited
    if not answer:
        try:
            answer = _aliyun_saved_answer(session_id, before)
        except Exception:
            answer = ""
    answer = answer or "阿里云已收到，但没有返回可读内容。"
    return {"answer": answer, "steps": steps}


def _aliyun_parts(raw):
    import json as json_lib
    answer = []
    steps = []
    for line in str(raw or "").splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            event = json_lib.loads(payload)
        except Exception:
            continue
        kind = str(event.get("type") or "")
        delta = event.get("delta")
        if delta is None:
            delta = event.get("content") or event.get("text") or ""
        if isinstance(delta, (dict, list)):
            delta = json_lib.dumps(delta, ensure_ascii=False)
        delta = str(delta or "")
        if not delta:
            continue
        if "REASONING" in kind or kind in ("THINKING_MESSAGE_CONTENT", "THOUGHT_MESSAGE_CONTENT"):
            steps.append(delta)
        elif kind.endswith("_CONTENT") or kind in ("TEXT_MESSAGE_CONTENT", "ASSISTANT_MESSAGE_CONTENT", "MESSAGE"):
            answer.append(delta)
    return {"answer": "".join(answer).strip()[:200000], "steps": "".join(steps).strip()[:8000]}


def _aliyun_session_status(session_id):
    try:
        result = _aliyun_call("GetSession", "/openapi/v1/agent/sessions/%s" % session_id, None, method="GET")
    except Exception:
        return ""
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    return str(data.get("status") or "").upper()


def _aliyun_saved_answer(session_id, previous=""):
    result = _aliyun_call("ListMessages", "/openapi/v1/agent/sessions/%s/messages" % session_id, None, method="GET", query={"maxResults": "100"})
    data = result.get("data") if isinstance(result.get("data"), dict) else result
    items = data.get("timeline") or data.get("items") or data.get("messages") or []
    for item in reversed(items):
        if not isinstance(item, dict):
            continue
        message = item.get("message") if isinstance(item.get("message"), dict) else item
        role = str(message.get("role") or message.get("type") or "").lower()
        if role and role not in ("assistant", "agent", "ai"):
            continue
        text = _ai_text(message.get("content") or message.get("text") or message.get("message"))
        if text and text != previous:
            return text[:200000]
    return ""


def _aliyun_wait_answer(session_id, previous="", note=None):
    import time
    started = time.time()
    misses = 0
    for _ in range(60):
        status = _aliyun_session_status(session_id)
        running = bool(status) and status not in ("IDLE", "FAILED", "ERROR", "CANCELED", "CANCELLED")
        if not running:
            try:
                text = _aliyun_saved_answer(session_id, previous)
            except Exception:
                text = ""
            if text:
                return text
            misses += 1
            if misses >= 4:
                return ""
        if note:
            note("阿里云仍在分析中（已等待 %d 秒）…" % int(time.time() - started))
        time.sleep(15)
    return ""


def _ai_text(value):
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        return "\n".join(item for item in (_ai_text(item) for item in value) if item).strip()
    if isinstance(value, dict):
        for key in ("text", "content", "message", "answer"):
            found = _ai_text(value.get(key))
            if found:
                return found
        for key in ("parts", "artifacts", "messages", "data", "task", "status"):
            found = _ai_text(value.get(key))
            if found:
                return found
    return ""


def _nightingale_task(result):
    if not isinstance(result, dict):
        return {}
    task = result.get("task")
    if isinstance(task, dict):
        return task
    if isinstance(result.get("result"), dict):
        return _nightingale_task(result["result"])
    if isinstance(result.get("status"), dict) and (result.get("id") or result.get("artifacts")):
        return result
    return {}


def _nightingale_state(result):
    status = _nightingale_task(result).get("status")
    return str((status or {}).get("state") or "").lower() if isinstance(status, dict) else ""


def _nightingale_terminal(state):
    state = str(state or "").lower()
    return any(word in state for word in ("completed", "failed", "canceled", "cancelled", "rejected", "input-required", "auth-required"))


def _nightingale_get_task(base, token, task_id):
    headers = {"X-User-Token": token}
    try:
        reply = _ai_http(base + "/a2a/tasks/" + task_id, None, headers, timeout=60, method="GET")
    except Exception:
        payload = {"jsonrpc": "2.0", "id": secrets.token_hex(4), "method": "tasks/get", "params": {"id": task_id}}
        reply = _ai_http(base + "/a2a", payload, dict(headers, **{"Content-Type": "application/json"}), timeout=60)
    if isinstance(reply, dict) and isinstance(reply.get("result"), dict):
        reply = reply["result"]
    if isinstance(reply, dict) and "task" not in reply and isinstance(reply.get("status"), dict):
        reply = {"task": reply}
    return reply if isinstance(reply, dict) else {}


def _nightingale_wait(base, token, result, progress=None):
    task_id = str(_nightingale_task(result).get("id") or "").strip()
    if not task_id:
        return result
    if not _nightingale_state(result) and _nightingale_parts(result)["answer"]:
        return result
    started = time.time()
    misses = 0
    while time.time() - started < 900:
        state = _nightingale_state(result)
        if state and _nightingale_terminal(state):
            break
        time.sleep(15)
        try:
            latest = _nightingale_get_task(base, token, task_id)
        except Exception:
            misses += 1
            if misses >= 3:
                break
            continue
        if _nightingale_task(latest):
            misses = 0
            result = latest
            if progress:
                parsed = _nightingale_parts(result)
                partial = parsed["answer"] or parsed["steps"]
                progress(("夜莺正在分析中（已等待 %d 秒）…\n" % int(time.time() - started)) + partial[-3500:])
        else:
            misses += 1
            if misses >= 3:
                break
    return result


def _nightingale_incomplete(answer, result):
    text = answer or ""
    lowered = text.lower()
    if "max iterations reached" in lowered or "analysis incomplete" in lowered or "达到最大迭代" in text or "分析未完成" in text:
        return True
    if "<html" in lowered and "</html>" not in lowered:
        return True
    state = _nightingale_state(result)
    if state and not _nightingale_terminal(state):
        return True
    return False


def ask_nightingale(username, message, progress=None, client="", images=None):
    setting = _ai_setting("nightingale")
    if not _ai_enabled("nightingale"):
        raise ValueError("夜莺还没有启用")
    base = str(setting.get("base_url") or "").strip().rstrip("/")
    token = str(setting.get("token") or "").strip()
    if not base or not token:
        raise ValueError("请先在 config.yaml 填写夜莺地址和 token")
    state = _ai_state(username, client)
    saved = state.get("nightingale") if isinstance(state.get("nightingale"), dict) else {}
    context_id = str(saved.get("context") or "").strip()
    chat_id = str(saved.get("chat") or "").strip()
    content = message
    prompt = _ai_prompt(username, "nightingale")
    if prompt and saved.get("prompt") != prompt:
        content = "请遵守以下要求：\n" + prompt + "\n\n用户问题：" + message
        saved["prompt"] = prompt
    payload = {
        "message": {"messageId": secrets.token_hex(8), "role": "ROLE_USER", "parts": [{"text": content}] + [{"kind": "file", "file": {"name": image["name"], "mimeType": image["mime"], "bytes": __import__("base64").b64encode(image["bytes"]).decode("ascii")}} for image in (images or [])]},
        "metadata": {"lang": "zh_CN"},
    }
    if context_id:
        payload["message"]["contextId"] = context_id
    if chat_id:
        payload["metadata"]["n9e.chat_id"] = chat_id
    headers = {"Content-Type": "application/json", "X-User-Token": token}
    result = _ai_http(base + "/a2a/message:send", payload, headers, on_text=progress)
    result = _nightingale_wait(base, token, result, progress)
    task = result.get("task") if isinstance(result, dict) else {}
    returned_context = str((task or {}).get("contextId") or "").strip()
    returned_chat = str(((task or {}).get("metadata") or {}).get("n9e.chat_id") or "").strip()
    context_id = returned_context or context_id
    chat_id = returned_chat or chat_id
    if context_id or chat_id or saved.get("prompt"):
        state["nightingale"] = {"context": context_id, "chat": chat_id, "prompt": saved.get("prompt") or ""}
        _ai_state_save(username, client)
    parsed = _nightingale_parts(result)
    answer = parsed["answer"]
    steps = parsed["steps"]
    rounds = 0
    while rounds < 2 and _nightingale_incomplete(answer, result):
        rounds += 1
        if progress:
            progress("夜莺的回答不完整，正在自动继续补全（第 %d 次）…" % rounds)
        follow = {
            "message": {"messageId": secrets.token_hex(8), "role": "ROLE_USER", "parts": [{"text": "继续刚才未完成的回答，从中断处接着输出完整内容，不要重复已输出的部分，直到给出完整结论。"}]},
            "metadata": {"lang": "zh_CN"},
        }
        if context_id:
            follow["message"]["contextId"] = context_id
        if chat_id:
            follow["metadata"]["n9e.chat_id"] = chat_id
        try:
            more = _ai_http(base + "/a2a/message:send", follow, headers, on_text=progress)
        except Exception:
            break
        more = _nightingale_wait(base, token, more, progress)
        more_task = more.get("task") if isinstance(more, dict) else {}
        context_id = str((more_task or {}).get("contextId") or "").strip() or context_id
        chat_id = str(((more_task or {}).get("metadata") or {}).get("n9e.chat_id") or "").strip() or chat_id
        more_parsed = _nightingale_parts(more)
        if not more_parsed["answer"]:
            break
        answer = _nightingale_merge([answer, more_parsed["answer"]])
        if more_parsed["steps"]:
            steps = (steps + "\n\n" + more_parsed["steps"]).strip()
        result = more
    if context_id or chat_id:
        state["nightingale"] = {"context": context_id, "chat": chat_id, "prompt": saved.get("prompt") or ""}
        _ai_state_save(username, client)
    answer = answer or "夜莺已收到，但没有返回可读内容。"
    return {"answer": answer[:200000], "steps": steps[:8000]}


def _nightingale_parts(result):
    task = result.get("task") if isinstance(result, dict) else {}
    artifacts = task.get("artifacts") if isinstance(task, dict) else []
    thoughts = []
    answers = []
    for artifact in artifacts or []:
        if not isinstance(artifact, dict):
            continue
        meta = artifact.get("metadata") if isinstance(artifact.get("metadata"), dict) else {}
        kind = str(artifact.get("name") or meta.get("type") or meta.get("kind") or "").lower()
        artifact_thought = kind in ("thought", "thinking", "reasoning", "plan") or meta.get("thought") in (True, "true") or meta.get("adk_thought") in (True, "true")
        thought_parts = []
        answer_parts = []
        for part in artifact.get("parts") or []:
            part = part if isinstance(part, dict) else {}
            text = str(part.get("text") or "")
            if not text.strip():
                continue
            pmeta = part.get("metadata") if isinstance(part.get("metadata"), dict) else {}
            if artifact_thought or pmeta.get("thought") in (True, "true") or pmeta.get("adk_thought") in (True, "true"):
                thought_parts.append(text)
            else:
                answer_parts.append(text)
        if thought_parts:
            thoughts.append("".join(thought_parts).strip())
        if answer_parts:
            answers.append("".join(answer_parts).strip())
    if not answers and not thoughts:
        return {"answer": _ai_text(result), "steps": ""}
    history = task.get("history") if isinstance(task, dict) else []
    for message in history or []:
        if not isinstance(message, dict):
            continue
        role = str(message.get("role") or "").lower()
        if "user" in role:
            continue
        texts = []
        for part in message.get("parts") or []:
            part = part if isinstance(part, dict) else {}
            text = str(part.get("text") or "")
            if not text.strip():
                continue
            pmeta = part.get("metadata") if isinstance(part.get("metadata"), dict) else {}
            if pmeta.get("thought") in (True, "true") or pmeta.get("adk_thought") in (True, "true"):
                thoughts.append(text.strip())
            else:
                texts.append(text)
        text = "".join(texts).strip()
        if text:
            answers.append(text)
    status = task.get("status") if isinstance(task, dict) else {}
    message = status.get("message") if isinstance(status, dict) else {}
    if isinstance(message, dict):
        text = "".join(str((part or {}).get("text") or "") for part in message.get("parts") or []).strip()
        if text:
            state = str((status or {}).get("state") or "").lower()
            if "failed" in state or "rejected" in state:
                answers.append(text)
            else:
                thoughts.append(text)
    if not answers and not thoughts:
        return {"answer": _ai_text(result), "steps": ""}
    if not answers:
        answers, thoughts = thoughts, []
    answer = _nightingale_merge(answers)
    kept = []
    for line in answer.splitlines():
        if line.strip().startswith(("tool_result:", "tool_call:", "tool_use:")):
            thoughts.append(line.strip())
            continue
        kept.append(line)
    answer = "\n".join(kept).strip()
    return {"answer": answer[:200000], "steps": "\n\n".join(thoughts)[:8000]}


def _nightingale_merge(chunks):
    merged = ""
    for text in chunks or []:
        text = str(text or "").strip()
        if not text:
            continue
        if not merged:
            merged = text
            continue
        if text in merged:
            continue
        if merged in text:
            merged = text
            continue
        merged += "\n\n" + text
    lines = []
    skipping = False
    guarded = False
    for line in merged.splitlines():
        lowered = line.lower()
        if line.strip().startswith("```"):
            guarded = not guarded
        elif "<html" in lowered:
            guarded = True
        elif "</html>" in lowered:
            lines.append(line)
            guarded = False
            skipping = False
            continue
        if not guarded:
            if "目检" in line or "auto-fit" in line or "minmax(" in line or "border-collapse" in line:
                skipping = True
                continue
            if skipping and (line.startswith("下一步") or line.startswith("#") or line.startswith("**下一步")):
                skipping = False
            if skipping:
                continue
        lines.append(line)
    return "\n".join(lines).strip()


def _ai_note(task_id, username, target, value):
    task = _AI_TASKS.get(username, {}).get(task_id)
    if not task:
        return
    parsed = value if isinstance(value, dict) else {"answer": str(value or ""), "steps": ""}
    task.setdefault("progress", {})[target] = {"answer": parsed.get("answer") or "", "steps": parsed.get("steps") or ""}


def _ai_job(username, message, target, task_id, client="", images=None):
    try:
        progress = lambda raw, item=target: _ai_note(task_id, username, item, _aliyun_parts(raw) if item == "aliyun" else {"answer": "", "steps": raw[-4000:]})
        if target == "rootcause":
            value = ask_rootcause(username, message, task_id, progress, client, images)
        elif target == "aliyun":
            value = ask_aliyun(username, message, progress, client, images)
        elif target in ("custom", "vmlog", "daily"):
            value = ask_custom(username, message, progress, client, images, target if target in ("vmlog", "daily") else "")
        else:
            value = ask_nightingale(username, message, progress, client, images)
        _ai_note(task_id, username, target, value)
        return True, value
    except Exception as exc:
        reason = str(exc)
        if "timed out" in reason.lower():
            reason = "等待超时"
        return False, reason[:120]


def _ai_needs_other(answer):
    text = answer or ""
    marks = ("请提供", "请确认", "请告诉", "需要确认", "缺少", "无法确定", "还需要", "哪一个", "哪个", "地域", "命名空间", "时间范围")
    return any(mark in text for mark in marks)


def _ai_finish(username, task_id, targets, results):
    names = {"aliyun": "阿里云", "nightingale": "夜莺", "custom": "千问", "vmlog": "日志", "daily": "日报", "rootcause": "汇总根因", "synthesis": "会诊"}
    task = _AI_TASKS.get(username, {}).get(task_id)
    if not task:
        return
    parts = []
    sources = []
    errors = []
    for target in targets:
        result = results.get(target)
        if not result:
            errors.append(names[target] + "暂时没有返回：等待超时")
        elif result[0]:
            value = result[1] if isinstance(result[1], dict) else {"answer": result[1], "steps": ""}
            parts.append(value.get("answer") or "")
            if value.get("steps"):
                task.setdefault("steps", []).append(names[target] + "：" + value.get("steps"))
            sources.append(names[target])
        elif "还没有启用" not in result[1]:
            errors.append(names[target] + "暂时没有返回：" + result[1])
    if not parts:
        task.update({"status": "error", "answer": "；".join(errors) or "暂时没有返回", "sources": []})
        _ai_task_save(username, task_id)
        return
    answer = "\n\n".join(parts)
    if errors:
        answer += "\n\n" + "\n".join(errors)
    task.update({"status": "done", "answer": answer, "sources": sources, "source": targets[-1]})
    if len(targets) == 1 and targets[0] not in ("custom", "vmlog", "daily", "rootcause") and _ai_needs_other(answer):
        other = "nightingale" if targets[0] == "aliyun" else "aliyun"
        if not _ai_enabled(other):
            return
        task["status"] = "running"
        result = _ai_job(username, "请补充这个问题中另一方掌握的信息：" + task.get("question", ""), other, task_id, task.get("client") or "", task.get("images") or None)
        if result[0]:
            value = result[1] if isinstance(result[1], dict) else {"answer": result[1], "steps": ""}
            task["answer"] = answer + "\n\n" + (value.get("answer") or "")
            task.setdefault("sources", []).append(names[other])
        task["status"] = "done"
    _ai_task_save(username, task_id)


def _ai_followup(message, previous):
    text = (message or "").strip()
    if previous not in ("aliyun", "nightingale") or len(text) > 40:
        return message
    state = _AI_SESSIONS.get(_ai_owner(previous, "")) if False else None
    return message


def _ai_with_context(message, previous, recent):
    return message


def _ai_start(username, message, previous, client="", recent=None, images=None):
    state = _ai_state(username, client)
    previous = previous or str(state.get("route") or "")
    shown = message
    targets = _ai_route(message, previous)
    if not targets:
        return {"needChoice": True, "status": "done", "answer": "这个问题我还不能判断。你是想看监控告警，还是看云上这台机器的配置？", "sources": []}
    task_id = secrets.token_hex(8)
    state["route"] = targets[-1]
    if not state.get("provider"):
        state["provider"] = targets[-1]
    task = {"id": task_id, "question": shown, "client": client, "images": images or [], "status": "running", "answer": "", "steps": [], "progress": {}, "sources": [], "source": targets[-1]}
    _AI_TASKS.setdefault(username, {})[task_id] = task
    results = {}
    threads = []
    for target in targets:
        job = threading.Thread(target=lambda item=target: results.__setitem__(item, _ai_job(username, message, item, task_id, client, images)))
        job.start()
        threads.append(job)
    def finish():
        _ai_wait(threads)
        _ai_finish(username, task_id, targets, results)
        done = _AI_TASKS.get(username, {}).get(task_id) or {}
        if done.get("answer"):
            state["recent"] = {"answer": done.get("answer"), "source": done.get("source") or ""}
        if state.get("route"):
            _ai_state_save(username, client)
    threading.Thread(target=finish, daemon=True).start()
    return task


def _ai_wait(threads):
    for job in threads:
        job.join(1800)


def _ai_safe_file(path):
    value = str(path or "").replace("\\", "/").strip()
    if value.startswith("`") and value.endswith("`"):
        value = value[1:-1]
    value = value.lstrip("./")
    if value.startswith("output/"):
        value = value[7:]
    name = value.split("/")[-1]
    if not name or "/" in name or ".." in name or not name.lower().endswith((".html", ".htm", ".txt", ".csv", ".json", ".md")):
        return ""
    return name


def _ai_download(url):
    from urllib.request import Request, urlopen
    request = Request(url, method="GET")
    with urlopen(request, timeout=60) as response:
        return response.read(2 * 1024 * 1024).decode("utf-8", errors="replace")


def _aliyun_file(session_id, name):
    listed = _aliyun_call(
        "ListWorkspaceFiles",
        "/openapi/v1/agent/sessions/%s/workspace/files" % session_id,
        None,
        method="GET",
        query={"prefix": "output/"},
    )
    data = listed.get("data") if isinstance(listed.get("data"), dict) else listed
    path = ""
    for item in data.get("files") or []:
        if not isinstance(item, dict):
            continue
        candidate = str(item.get("path") or "")
        if candidate == name or candidate.endswith("/" + name):
            path = candidate
            break
    if not path:
        path = "output/" + name
    located = _aliyun_call(
        "GetWorkspaceFileUrl",
        "/openapi/v1/agent/sessions/%s/workspace/files/download-url" % session_id,
        None,
        method="GET",
        query={"path": path},
    )
    info = located.get("data") if isinstance(located.get("data"), dict) else located
    url = str(info.get("downloadUrl") or "").strip()
    if not url:
        raise ValueError("没有找到这个文件")
    return _ai_download(url)


def handle_ai_file(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_ai"):
            raise ValueError("没有 AI 能力权限")
        name = _ai_safe_file(form.get("path") or "")
        if not name:
            raise ValueError("文件不可打开")
        state = _ai_state(user, form.get("client") or "")
        session_id = str(state.get("aliyun") or "").strip()
        if not session_id:
            raise ValueError("当前会话没有可打开的文件")
        content = _aliyun_file(session_id, name)
        if not content:
            raise ValueError("没有找到这个文件")
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8" if name.lower().endswith((".html", ".htm")) else "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": "文件暂时打不开：" + str(exc)[:120]})



def ensure_ai_prompts(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_prompts (
          username VARCHAR(64) NOT NULL,
          provider VARCHAR(32) NOT NULL,
          prompt TEXT NOT NULL,
          updated_at DATETIME NOT NULL,
          PRIMARY KEY (username, provider)
        )
        """
    )


def _ai_prompt(username, provider):
    if provider not in ("aliyun", "nightingale", "custom"):
        return ""
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_ai_prompts(cur)
            cur.execute("SELECT prompt FROM ai_prompts WHERE username=%s AND provider=%s", (username, provider))
            row = cur.fetchone()
    return str((row or {}).get("prompt") or "").strip()


def handle_ai_prompt(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_ai"):
            raise ValueError("没有 AI 能力权限")
        if (form.get("action") or "get").strip() == "save":
            with connect() as conn:
                with conn.cursor() as cur:
                    ensure_ai_prompts(cur)
                    for provider in ("aliyun", "nightingale", "custom"):
                        prompt = (form.get(provider) or "").strip()[:4000]
                        cur.execute(
                            "INSERT INTO ai_prompts (username, provider, prompt, updated_at) VALUES (%s, %s, %s, %s) ON DUPLICATE KEY UPDATE prompt=VALUES(prompt), updated_at=VALUES(updated_at)",
                            (user, provider, prompt, datetime.now()),
                        )
        self._json(200, {"aliyun": _ai_prompt(user, "aliyun"), "nightingale": _ai_prompt(user, "nightingale"), "custom": _ai_prompt(user, "custom")})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": "提示词暂时没有保存：" + str(exc)[:120]})


def ensure_ai_tasks(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_tasks (
          id VARCHAR(40) PRIMARY KEY,
          username VARCHAR(64) NOT NULL,
          question TEXT NOT NULL,
          status VARCHAR(16) NOT NULL,
          answer MEDIUMTEXT NOT NULL,
          steps_json MEDIUMTEXT NOT NULL,
          sources VARCHAR(120) NOT NULL DEFAULT '',
          source VARCHAR(32) NOT NULL DEFAULT '',
          updated_at DATETIME NOT NULL,
          KEY idx_ai_tasks_user (username, updated_at)
        )
        """
    )


def _ai_task_save(username, task_id):
    import json as json_lib
    task = _AI_TASKS.get(username, {}).get(task_id)
    if not task:
        return
    try:
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_ai_tasks(cur)
                cur.execute(
                    """
                    INSERT INTO ai_tasks (id, username, question, status, answer, steps_json, sources, source, updated_at)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    ON DUPLICATE KEY UPDATE status=VALUES(status), answer=VALUES(answer), steps_json=VALUES(steps_json), sources=VALUES(sources), source=VALUES(source), updated_at=VALUES(updated_at)
                    """,
                    (task_id, username, str(task.get("question") or ""), task.get("status") or "", task.get("answer") or "", json_lib.dumps(task.get("steps") or [], ensure_ascii=False), "、".join(task.get("sources") or []), task.get("source") or "", datetime.now()),
                )
    except Exception:
        pass


def _ai_task_load(username, task_id):
    try:
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_ai_tasks(cur)
                cur.execute("SELECT id, status, answer, steps_json, sources, source FROM ai_tasks WHERE id=%s AND username=%s", (task_id, username))
                return cur.fetchone()
    except Exception:
        return None


def handle_ai_status(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    if not module_allowed(user, "can_use_ai"):
        self._json(400, {"error": "没有 AI 能力权限"})
        return
    task_id = (form.get("id") or "").strip()
    task = _AI_TASKS.get(user, {}).get(task_id)
    if not task:
        import json as json_lib
        row = _ai_task_load(user, task_id)
        if not row:
            self._json(404, {"error": "回复不存在"})
            return
        if row.get("status") == "running":
            row["status"] = "error"
            row["answer"] = "服务重启导致本次回答中断，请重新提问。"
            try:
                with connect() as conn:
                    with conn.cursor() as cur:
                        cur.execute("UPDATE ai_tasks SET status=%s, answer=%s, updated_at=%s WHERE id=%s AND username=%s", ("error", row["answer"], datetime.now(), task_id, user))
            except Exception:
                pass
        try:
            steps = json_lib.loads(row.get("steps_json") or "[]")
        except Exception:
            steps = []
        sources = [item for item in str(row.get("sources") or "").split("、") if item]
        self._json(200, {"id": task_id, "status": row.get("status") or "error", "answer": row.get("answer") or "", "steps": steps, "progress": [], "sources": sources, "source": row.get("source") or ""})
        return
    names = {"aliyun": "阿里云", "nightingale": "夜莺", "custom": "千问", "vmlog": "日志", "daily": "日报", "rootcause": "汇总根因", "synthesis": "会诊"}
    progress = []
    ready = []
    ready_sources = []
    for key, value in (task.get("progress") or {}).items():
        name = names.get(key, key)
        if value.get("steps"):
            progress.append({"source": name, "text": value.get("steps") or ""})
        if value.get("answer"):
            ready.append(name + "：" + value.get("answer"))
            ready_sources.append(name)
    answer = task.get("answer") or ""
    sources = task.get("sources") or []
    if task.get("status") == "running":
        answer = ""
    self._json(200, {"id": task["id"], "status": task["status"], "answer": answer, "steps": task.get("steps") or [], "progress": progress, "sources": sources, "source": task.get("source") or ""})


def ensure_ai_chats(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_chats (
          id VARCHAR(40) PRIMARY KEY,
          username VARCHAR(64) NOT NULL,
          title VARCHAR(120) NOT NULL,
          turns_json MEDIUMTEXT NOT NULL,
          context_json TEXT NOT NULL,
          updated_at DATETIME NOT NULL,
          archived TINYINT NOT NULL DEFAULT 0,
          KEY idx_ai_user (username, updated_at)
        )
        """
    )
    cur.execute("SHOW COLUMNS FROM ai_chats LIKE 'archived'")
    if not cur.fetchone():
        cur.execute("ALTER TABLE ai_chats ADD COLUMN archived TINYINT NOT NULL DEFAULT 0")
    cur.execute("SHOW COLUMNS FROM ai_chats LIKE 'created_at'")
    if not cur.fetchone():
        cur.execute("ALTER TABLE ai_chats ADD COLUMN created_at DATETIME NULL")
        cur.execute("UPDATE ai_chats SET created_at=updated_at WHERE created_at IS NULL")


def _ai_chat_save(username, chat_id, title, turns, context):
    import json as json_lib
    if not chat_id:
        return
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_ai_chats(cur)
            cur.execute(
                """
                INSERT INTO ai_chats (id, username, title, turns_json, context_json, created_at, updated_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
                ON DUPLICATE KEY UPDATE title=VALUES(title), turns_json=VALUES(turns_json), context_json=VALUES(context_json), updated_at=VALUES(updated_at)
                """,
                (chat_id[:40], username, (title or "新会话")[:120], json_lib.dumps(turns, ensure_ascii=False), json_lib.dumps(context, ensure_ascii=False), datetime.now(), datetime.now()),
            )


def _ai_chat_load(username, chat_id):
    import json as json_lib
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_ai_chats(cur)
            cur.execute("SELECT turns_json, context_json FROM ai_chats WHERE id=%s AND username=%s", (chat_id, username))
            row = cur.fetchone()
    if not row:
        return [], {}
    return json_lib.loads(row.get("turns_json") or "[]"), json_lib.loads(row.get("context_json") or "{}")


def handle_ai_chats(self):
    import json as json_lib
    form = read_form(self)
    user = self._user()
    if not user:
        return
    if not module_allowed(user, "can_use_ai"):
        self._json(400, {"error": "没有 AI 能力权限"})
        return
    action = (form.get("action") or "list").strip()
    chat_id = "".join(ch for ch in (form.get("id") or "") if ch.isalnum())[:32]
    if action == "save":
        turns = json_lib.loads(form.get("turns") or "[]")
        context = json_lib.loads(form.get("context") or "{}")
        if not turns:
            with connect() as conn:
                with conn.cursor() as cur:
                    ensure_ai_chats(cur)
                    cur.execute("SELECT id FROM ai_chats WHERE id=%s AND username=%s", (chat_id, user))
                    exists = cur.fetchone()
            if not exists:
                self._json(200, {"ok": True})
                return
        given = (form.get("title") or "").strip()
        title = given
        if not title:
            with connect() as conn:
                with conn.cursor() as cur:
                    ensure_ai_chats(cur)
                    cur.execute("SELECT title FROM ai_chats WHERE id=%s AND username=%s", (chat_id, user))
                    saved = cur.fetchone()
            title = str((saved or {}).get("title") or "").strip()
        if not title:
            title = str((turns[0] or {}).get("question") or "") if turns else ""
        state = _ai_state(user, chat_id)
        if isinstance(context, dict) and context.get("route"):
            state["route"] = context.get("route")
        _ai_chat_save(user, chat_id, title, turns[-30:], {key: state.get(key) for key in ("route", "aliyun", "nightingale", "custom_history", "provider") if state.get(key)})
        self._json(200, {"ok": True})
        return
    if action == "open":
        turns, context = _ai_chat_load(user, chat_id)
        if not isinstance(context, dict):
            context = {}
        context["loaded"] = True
        _AI_SESSIONS[_ai_owner(user, chat_id)] = context
        self._json(200, {"turns": turns, "context": context})
        return
    if action == "rename":
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_ai_chats(cur)
                cur.execute("UPDATE ai_chats SET title=%s WHERE id=%s AND username=%s", ((form.get("title") or "新会话")[:120], chat_id, user))
        self._json(200, {"ok": True})
        return
    if action == "create":
        provider = (form.get("provider") or "").strip()
        if provider not in ("aliyun", "nightingale", "custom", "vmlog", "daily", "rootcause"):
            provider = ""
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_ai_chats(cur)
                cur.execute("SELECT id FROM ai_chats WHERE id=%s AND username=%s", (chat_id, user))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO ai_chats (id, username, title, turns_json, context_json, created_at, updated_at) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        (chat_id, user, (form.get("title") or "新会话")[:120], "[]", json_lib.dumps({"provider": provider}, ensure_ascii=False), datetime.now(), datetime.now()),
                    )
        self._json(200, {"ok": True})
        return
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_ai_chats(cur)
            if action == "delete":
                cur.execute("DELETE FROM ai_chats WHERE id=%s AND username=%s", (chat_id, user))
                _AI_SESSIONS.pop(_ai_owner(user, chat_id), None)
                self._json(200, {"ok": True})
                return
            if action == "archive":
                cur.execute("UPDATE ai_chats SET archived=1 WHERE id=%s AND username=%s", (chat_id, user))
                self._json(200, {"ok": True})
                return
            cur.execute("SELECT id, title, created_at, archived, context_json FROM ai_chats WHERE username=%s ORDER BY created_at DESC LIMIT 50", (user,))
            rows = []
            for row in cur.fetchall():
                created = row.get("created_at")
                try:
                    provider = str((json_lib.loads(row.get("context_json") or "{}") or {}).get("provider") or "")
                except Exception:
                    provider = ""
                rows.append({"id": row.get("id"), "title": row.get("title") or "新会话", "archived": int(row.get("archived") or 0), "provider": provider, "updated_at": created.strftime("%m-%d %H:%M") if created else ""})
    self._json(200, {"chats": rows})

def handle_ai_ask(self):
    form = read_form(self)
    user = self._user()
    if not user:
        return
    try:
        if not module_allowed(user, "can_use_ai"):
            raise ValueError("没有 AI 能力权限")
        if not _ai_rate_ok("ask:" + user, 10):
            raise ValueError("提问过于频繁，请稍后再试")
        running = sum(1 for item in _AI_TASKS.get(user, {}).values() if item.get("status") == "running")
        if running >= 3:
            raise ValueError("同时进行的 AI 任务过多（最多 3 个），请等待完成")
        message = (form.get("message") or "").strip()
        import json as json_lib
        try:
            images = _ai_images(json_lib.loads(form.get("images") or "[]"))
        except Exception:
            images = []
        if not message and images:
            message = "请看这张图片"
        if not message:
            raise ValueError("请输入问题")
        if len(message) > 2000:
            raise ValueError("问题不超过 2000 字")
        if _ai_is_command(message):
            raise ValueError("当前只支持查询，不执行修改、重启或命令")
        previous = (form.get("source") or "").strip()
        try:
            recent = json_lib.loads(form.get("recent") or "{}")
        except Exception:
            recent = {}
        task = _ai_start(user, message, previous, form.get("client") or "", recent, images)
        self._json(200, {"id": task.get("id") or "", "status": task["status"], "source": task.get("source") or "", "sources": task.get("sources") or [], "answer": task.get("answer") or "", "needChoice": bool(task.get("needChoice"))})
    except ValueError as exc:
        self._json(400, {"error": str(exc)})
    except Exception as exc:
        self._json(400, {"error": "AI 能力暂时没有返回：" + str(exc)[:120]})

_DAILY_CACHE = {}
_DAILY_DIGEST_CACHE = {}


def _daily_extract(html):
    from html.parser import HTMLParser

    class Extractor(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.parts = []
            self.skip = 0
            self.in_table = False
            self.row = []
            self.cell = []
            self.tables = []

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style"):
                self.skip += 1
            elif tag == "table":
                self.in_table = True
                self.tables = []
            elif tag == "tr" and self.in_table:
                self.row = []
            elif tag in ("td", "th") and self.in_table:
                self.cell = []
            elif tag in ("br", "p", "div", "h1", "h2", "h3", "h4", "li"):
                self.parts.append("\n")

        def handle_endtag(self, tag):
            if tag in ("script", "style"):
                self.skip = max(0, self.skip - 1)
            elif tag in ("td", "th") and self.in_table:
                self.row.append(" ".join("".join(self.cell).split()))
                self.cell = []
            elif tag == "tr" and self.in_table:
                if self.row:
                    self.tables.append("| " + " | ".join(self.row) + " |")
                self.row = []
            elif tag == "table":
                self.in_table = False
                if self.tables:
                    self.parts.append("\n" + "\n".join(self.tables) + "\n")
                self.tables = []
            elif tag in ("p", "div", "h1", "h2", "h3", "h4", "li"):
                self.parts.append("\n")

        def handle_data(self, data):
            if self.skip:
                return
            if self.in_table:
                self.cell.append(data)
            else:
                self.parts.append(data)

    parser = Extractor()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    text = "".join(parser.parts)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def _daily_setting():
    setting = dict(_ai_setting("mcp"))
    setting.update(_ai_setting("mcp_daily"))
    return setting


def _daily_date(date=""):
    from datetime import timedelta, timezone
    value = str(date or "").strip()
    if value:
        if not re.fullmatch(r"\d{8}", value):
            raise ValueError("日期格式应为 YYYYMMDD，如 20261230")
        return value
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y%m%d")


def _daily_fetch(setting, path, cap=6000000):
    import base64
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    base = str(setting.get("base_url") or "").strip().rstrip("/")
    if not base:
        raise ValueError("请先在 config.yaml 配置 mcp_daily.base_url")
    headers = {}
    user = str(setting.get("username") or "")
    if user:
        headers["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (user, str(setting.get("password") or ""))).encode("utf-8")).decode("ascii")
    try:
        request = Request(base + path, headers=headers)
        with urlopen(request, timeout=60) as response:
            data = response.read(cap + 1)
    except HTTPError as exc:
        if exc.code == 404:
            raise ValueError("日报不存在（路径 %s），当天文件夹可能尚未生成" % path)
        raise ValueError("日报服务返回 %s" % exc.code)
    return data[:cap].decode("utf-8", errors="replace"), len(data) > cap


def _tool_daily_list(date=""):
    from urllib.parse import unquote
    setting = _daily_setting()
    date = _daily_date(date)
    html, _ = _daily_fetch(setting, "/" + date + "/", cap=2000000)
    files = []
    for match in re.finditer(r'<a href="([^"]+\.html)">([^<]*)</a>([^\n<]*)', html):
        href = match.group(1)
        name = unquote(match.group(2)) or unquote(href)
        size_match = re.search(r"([0-9.]+[KMGT]?)\s*$", match.group(3).strip())
        files.append({"name": name, "href": href, "size": size_match.group(1) if size_match else ""})
    if not files:
        raise ValueError("该日期目录下没有 HTML 日报：" + date)
    return {"date": date, "count": len(files), "files": files}


def _tool_daily_read(name, date=""):
    from urllib.parse import quote
    setting = _daily_setting()
    date = _daily_date(date)
    target = str(name or "").strip()
    if not target:
        raise ValueError("请指定要读取的日报文件名")
    href = target if "%" in target else quote(target)
    key = (date, href)
    if key not in _DAILY_CACHE:
        html, truncated = _daily_fetch(setting, "/" + date + "/" + href)
        _DAILY_CACHE[key] = (_daily_extract(html), truncated)
        if len(_DAILY_CACHE) > 200:
            _DAILY_CACHE.clear()
    text, truncated = _DAILY_CACHE[key]
    cap = 15000
    note = ""
    if len(text) > cap:
        text = text[:cap]
        note = "正文过长，已截取前 %d 字分析。" % cap
    if truncated:
        note += "文件超过下载上限，仅分析已下载部分。"
    return {"date": date, "name": target, "text": text, "note": note}


def _tool_daily_digest(date=""):
    setting = _daily_setting()
    date = _daily_date(date)
    if date in _DAILY_DIGEST_CACHE:
        return _DAILY_DIGEST_CACHE[date]
    listing = _tool_daily_list(date)
    digest = []
    for item in listing["files"]:
        try:
            html, _ = _daily_fetch(setting, "/" + date + "/" + item["href"], cap=300000)
            text = _daily_extract(html)
            digest.append({"name": item["name"], "size": item["size"], "head": text[:500]})
        except Exception as exc:
            digest.append({"name": item["name"], "error": str(exc)[:80]})
    result = {"date": date, "count": len(digest), "digest": digest}
    _DAILY_DIGEST_CACHE[date] = result
    if len(_DAILY_DIGEST_CACHE) > 10:
        _DAILY_DIGEST_CACHE.clear()
    return result


def _daily_tools():
    return [
        {"type": "function", "function": {"name": "list_daily_reports", "description": "列出指定日期(YYYYMMDD，默认当天)目录下的全部 HTML 日报文件名和大小", "parameters": {"type": "object", "properties": {"date": {"type": "string", "description": "日期 YYYYMMDD，留空为当天"}}, "required": []}}},
        {"type": "function", "function": {"name": "read_daily_report", "description": "读取一份日报的正文（表格转为文本，超长会截断），用于深入分析具体报告", "parameters": {"type": "object", "properties": {"name": {"type": "string", "description": "日报文件名，来自 list_daily_reports"}, "date": {"type": "string", "description": "日期 YYYYMMDD，留空为当天"}}, "required": ["name"]}}},
        {"type": "function", "function": {"name": "digest_daily_reports", "description": "一次性获取当天全部日报的标题与开头摘要，快速掌握全天概况，再按需深读个别报告", "parameters": {"type": "object", "properties": {"date": {"type": "string", "description": "日期 YYYYMMDD，留空为当天"}}, "required": []}}},
    ]


def _custom_tools():
    return [
        {"type": "function", "function": {"name": "list_projects", "description": "列出 TraceLog 里可查询的日志项目名称和命名空间", "parameters": {"type": "object", "properties": {}, "required": []}}},
        {"type": "function", "function": {"name": "search_logs", "description": "查最近日志原文，可带关键字（如 ERROR、timeout）", "parameters": {"type": "object", "properties": {"project": {"type": "string", "description": "项目名称，仅用于缩小命名空间范围，留空查全部；日志一律查配置的 vmlog"}, "keyword": {"type": "string", "description": "关键字，可为空"}, "hours": {"type": "integer", "description": "最近几小时，默认24，最大168"}, "limit": {"type": "integer", "description": "返回条数，默认20，最大50"}}, "required": []}}},
        {"type": "function", "function": {"name": "log_stats", "description": "统计日志条数分布，可按容器、主机或每小时分组", "parameters": {"type": "object", "properties": {"project": {"type": "string", "description": "项目名称，留空查全部日志"}, "keyword": {"type": "string", "description": "关键字，可为空"}, "hours": {"type": "integer", "description": "最近几小时，默认24，最大168"}, "group_by": {"type": "string", "enum": ["container_name", "host", "hour"], "description": "分组维度，默认容器"}}, "required": []}}},
        {"type": "function", "function": {"name": "query_alerts", "description": "查告警记录表，可按项目、关键字、时间范围过滤", "parameters": {"type": "object", "properties": {"project": {"type": "string", "description": "项目名称，可为空"}, "keyword": {"type": "string", "description": "告警内容关键字，可为空"}, "hours": {"type": "integer", "description": "最近几小时，默认24，最大720"}, "limit": {"type": "integer", "description": "返回条数，默认20，最大50"}}, "required": []}}},
        {"type": "function", "function": {"name": "trace_lookup", "description": "按 traceid 查整条调用链路日志（按时间正序）", "parameters": {"type": "object", "properties": {"project": {"type": "string", "description": "项目名称，留空查全部日志"}, "trace_id": {"type": "string"}, "hours": {"type": "integer", "description": "最近几小时，默认72，最大168"}}, "required": ["trace_id"]}}},
    ]


def _mcp_enabled(name):
    if not _ai_enabled("mcp"):
        return False
    setting = _ai_setting("mcp_" + name)
    if not setting:
        return True
    return str(setting.get("enabled") or "").strip().lower() in ("1", "true", "yes", "on")


def _mcp_vmlog_sources():
    if not _mcp_enabled("vmlog"):
        raise ValueError("vmlog MCP 未启用，请在 config.yaml 打开 mcp 和 mcp_vmlog 的 enabled")
    setting = dict(_ai_setting("mcp"))
    setting.update(_ai_setting("mcp_vmlog"))
    vl = CFG.get("victorialogs") or {}
    base = str(setting.get("vmlog_url") or "").strip() or str(vl.get("url") or "").strip()
    if not base:
        raise ValueError("请先在 config.yaml 的 ai.mcp.vmlog_url 填写 vmlog 地址")
    base = base.rstrip("/")
    pairs = []
    for chunk in str(setting.get("tenants") or "").replace("，", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        account, _, project = chunk.partition(":")
        account = account.strip()
        project = project.strip() or "0"
        if account:
            pairs.append((account, project))
    if not pairs:
        pairs.append((str(setting.get("account_id") or vl.get("account_id") or "0"), str(setting.get("project_id") or vl.get("project_id") or "0")))
    seen = set()
    sources = []
    for account, project in pairs:
        if (account, project) in seen:
            continue
        seen.add((account, project))
        sources.append({"name": "vmlog-%s:%s" % (account, project), "base_url": base, "account_id": account, "project_id": project})
    return sources


def _tool_scope(project, username=""):
    privileged = username in ("", "mcp", "ai")
    if str(project or "").strip():
        row, _sources = _tool_project(project)
        if not privileged and not can_use_project(username, row["id"]):
            raise ValueError("没有这个项目（%s）的权限" % row.get("name"))
        return row, _mcp_vmlog_sources()
    if not privileged and not account_flags(username).get("is_admin"):
        raise ValueError("全局日志查询仅管理员可用，请指定你有权限的项目名")
    return None, _mcp_vmlog_sources()


def _tool_project(name):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, name, namespace_name, deploy_mode, containers, source_id FROM projects")
            rows = cur.fetchall()
    picked = None
    for row in rows:
        if str(row.get("name") or "") == str(name or ""):
            picked = row
            break
    if not picked and name:
        for row in rows:
            if str(name) in str(row.get("name") or ""):
                picked = row
                break
    if not picked:
        raise ValueError("项目不存在：" + str(name) + "。可用项目：" + "、".join(str(r.get("name")) for r in rows))
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT s.id, s.name, s.base_url, s.account_id, s.project_id FROM log_sources s JOIN project_sources ps ON ps.source_id=s.id WHERE ps.project_id=%s", (picked["id"],))
            sources = cur.fetchall()
            if not sources and picked.get("source_id"):
                cur.execute("SELECT id, name, base_url, account_id, project_id FROM log_sources WHERE id=%s", (picked["source_id"],))
                sources = cur.fetchall()
    if not sources:
        raise ValueError("项目没有配置日志地址")
    return picked, sources


def _tool_logs(project, keyword="", hours=24, limit=20, trace_id="", username=""):
    import json as json_lib
    row, sources = _tool_scope(project, username)
    row = row or {}
    hours = max(1, min(int(hours or 24), 168))
    limit = max(1, min(int(limit or 20), 300 if trace_id else 50))
    span = "_time:%dh" % hours
    scope = scope_filter(row.get("deploy_mode") or "kubernetes", row.get("namespace_name") or "")
    cont = container_filter(row.get("containers") or "")
    needle = str(trace_id or keyword or "").strip()
    phrase = (" " + json_lib.dumps(needle, ensure_ascii=False)) if needle else ""
    order = "asc" if trace_id else "desc"
    query = "%s %s%s%s | first %d by (_time %s) | fields _time, host, container_name, _msg" % (span, scope, cont, phrase, limit, order)
    out = []
    errors = []
    for source in sources:
        try:
            rows = fetch_rows(source, query, limit, 30)
        except Exception as exc:
            errors.append(str(exc)[:120])
            continue
        for item in rows:
            entry = {"time": str(item.get("_time") or "")[:23], "host": str(item.get("host") or ""), "container": str(item.get("container_name") or ""), "message": str(item.get("_msg") or "")[:600]}
            if len(sources) > 1:
                entry["tenant"] = str(source.get("account_id") or "") + ":" + str(source.get("project_id") or "")
            out.append(entry)
    out.sort(key=lambda item: item["time"], reverse=not trace_id)
    result = {"logs": out[:limit], "count": len(out[:limit])}
    if errors and not out:
        result["error"] = "；".join(errors)
    return result


def _tool_stats(project, keyword="", hours=24, group_by="container_name", username=""):
    import json as json_lib
    row, sources = _tool_scope(project, username)
    row = row or {}
    hours = max(1, min(int(hours or 24), 168))
    group = {"container_name": "container_name", "container": "container_name", "host": "host", "hour": "_time:1h", "time": "_time:1h"}.get(str(group_by or "container_name"), "container_name")
    span = "_time:%dh" % hours
    scope = scope_filter(row.get("deploy_mode") or "kubernetes", row.get("namespace_name") or "")
    cont = container_filter(row.get("containers") or "")
    needle = str(keyword or "").strip()
    phrase = (" " + json_lib.dumps(needle, ensure_ascii=False)) if needle else ""
    query = "%s %s%s%s | stats by (%s) count() as hits | sort by (hits desc) | limit 50" % (span, scope, cont, phrase, group)
    merged = {}
    errors = []
    key_field = "_time" if group.startswith("_time") else group
    for source in sources:
        try:
            rows = fetch_rows(source, query, 50, 60)
        except Exception as exc:
            errors.append(str(exc)[:120])
            continue
        for row in rows:
            key = str(row.get(key_field) or "")
            slot = merged.setdefault(key, {key_field: key, "hits": 0})
            try:
                slot["hits"] += int(row.get("hits") or 0)
            except Exception:
                pass
    out = sorted(merged.values(), key=lambda item: item["hits"], reverse=True)
    result = {"stats": out[:50], "group_by": group}
    if errors and not out:
        result["error"] = "；".join(errors)
    return result


def _tool_alerts(project="", keyword="", hours=24, limit=20):
    hours = max(1, min(int(hours or 24), 720))
    limit = max(1, min(int(limit or 20), 50))
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SHOW TABLES LIKE 'alerts'")
            if not cur.fetchone():
                return {"alerts": [], "note": "当前环境没有告警表（告警接入可能未启用）"}
            cur.execute("SHOW COLUMNS FROM alerts")
            cols = [r["Field"] for r in cur.fetchall()]
            where, args = [], []
            if "created_at" in cols:
                where.append("created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)")
                args.append(hours)
            if project and "project" in cols:
                where.append("project = %s")
                args.append(str(project))
            if keyword and "message" in cols:
                where.append("message LIKE %s")
                args.append("%" + str(keyword) + "%")
            sql = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT %s"
            args.append(limit)
            cur.execute(sql, tuple(args))
            rows = cur.fetchall()
    out = []
    for row in rows:
        item = {}
        for key, value in row.items():
            text = str(value)
            item[key] = text[:500] if key == "message" else text[:120]
        out.append(item)
    return {"alerts": out, "count": len(out)}


def _tool_projects():
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT name, namespace_name, deploy_mode FROM projects ORDER BY id")
            rows = cur.fetchall()
    return {"projects": [{"name": r.get("name"), "namespace": r.get("namespace_name"), "deploy_mode": r.get("deploy_mode")} for r in rows]}


def _custom_tool_call(name, args, username="ai"):
    import json as json_lib
    args = args if isinstance(args, dict) else {}
    ok = True
    try:
        if name == "list_projects":
            return _tool_projects()
        if name == "search_logs":
            return _tool_logs(args.get("project"), args.get("keyword") or "", args.get("hours") or 24, args.get("limit") or 20, username=username)
        if name == "log_stats":
            return _tool_stats(args.get("project"), args.get("keyword") or "", args.get("hours") or 24, args.get("group_by") or "container_name", username=username)
        if name == "query_alerts":
            return _tool_alerts(args.get("project") or "", args.get("keyword") or "", args.get("hours") or 24, args.get("limit") or 20)
        if name == "trace_lookup":
            return _tool_logs(args.get("project"), "", args.get("hours") or 72, 300, str(args.get("trace_id") or ""), username=username)
        if name == "list_daily_reports":
            return _tool_daily_list(args.get("date") or "")
        if name == "read_daily_report":
            return _tool_daily_read(args.get("name") or "", args.get("date") or "")
        if name == "digest_daily_reports":
            return _tool_daily_digest(args.get("date") or "")
        raise ValueError("未知工具：" + str(name))
    except Exception:
        ok = False
        raise
    finally:
        try:
            with connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO audit_logs (username, action, method, path, detail, success, ip, created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                        (str(username)[:64], ("AI工具:" + str(name))[:80], "TOOL", ("/ai/tool/" + str(name))[:191], json_lib.dumps(args, ensure_ascii=False)[:500], 1 if ok else 0, "internal", datetime.now()),
                    )
        except Exception:
            pass


def _ai_chat_call(url, payload, headers, timeout=300, **kw):
    import time as _t
    last = None
    for attempt in range(4):
        try:
            return _ai_http(url, payload, headers, timeout=timeout, **kw)
        except ValueError as exc:
            msg = str(exc)
            transient = msg[:3] in ("429", "500", "502", "503", "504") or "timed out" in msg.lower() or "等待超时" in msg or "网络" in msg
            if not transient or attempt == 3:
                raise
            last = exc
            _t.sleep(2 * (2 ** attempt))
    raise last


_AI_RATE = {}


def _ai_rate_ok(key, limit, window=60):
    import time as _t
    now = _t.time()
    bucket = _AI_RATE.setdefault(key, [])
    bucket[:] = [item for item in bucket if now - item < window]
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


def ensure_ai_usage(cur):
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_usage (
          id BIGINT PRIMARY KEY AUTO_INCREMENT,
          username VARCHAR(64) NOT NULL,
          provider VARCHAR(32) NOT NULL,
          model VARCHAR(64) NOT NULL DEFAULT '',
          total_tokens BIGINT NOT NULL DEFAULT 0,
          created_at DATETIME NOT NULL,
          KEY idx_ai_usage_user_time (username, created_at)
        )
        """
    )


def _ai_record_usage(username, provider, model, usage):
    if not isinstance(usage, dict):
        return
    try:
        total = int(usage.get("total_tokens") or (int(usage.get("prompt_tokens") or 0) + int(usage.get("completion_tokens") or 0)))
    except Exception:
        total = 0
    if total <= 0:
        return
    try:
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_ai_usage(cur)
                cur.execute("INSERT INTO ai_usage (username, provider, model, total_tokens, created_at) VALUES (%s,%s,%s,%s,%s)", (str(username)[:64], str(provider)[:32], str(model)[:64], total, datetime.now()))
    except Exception:
        pass


def _ai_usage_today(username):
    try:
        with connect() as conn:
            with conn.cursor() as cur:
                ensure_ai_usage(cur)
                cur.execute("SELECT COALESCE(SUM(total_tokens),0) AS n FROM ai_usage WHERE username=%s AND DATE(created_at)=CURDATE()", (username,))
                row = cur.fetchone()
        return int((row or {}).get("n") or 0)
    except Exception:
        return 0


def _ai_quota():
    try:
        return int(_ai_setting("custom").get("quota_daily_tokens") or 2000000)
    except Exception:
        return 2000000


def _ai_check_quota(username):
    quota = _ai_quota()
    if quota > 0 and _ai_usage_today(username) >= quota:
        raise ValueError("今日 AI 用量已达上限（%d tokens），请明天再试或联系管理员调高配额" % quota)


def handle_ai_usage(self):
    user = self._user()
    if not user:
        return
    if not module_allowed(user, "can_use_ai"):
        self._json(400, {"error": "没有 AI 能力权限"})
        return
    with connect() as conn:
        with conn.cursor() as cur:
            ensure_ai_usage(cur)
            cur.execute("SELECT provider, SUM(total_tokens) AS tokens FROM ai_usage WHERE username=%s AND DATE(created_at)=CURDATE() GROUP BY provider", (user,))
            by_provider = cur.fetchall()
    self._json(200, {"today": _ai_usage_today(user), "quota": _ai_quota(), "byProvider": by_provider})


def ask_custom(username, message, progress=None, client="", images=None, mode=""):
    import json as json_lib
    setting = _ai_setting("custom")
    if not _ai_enabled("custom"):
        raise ValueError("千问还没有启用")
    base = str(setting.get("base_url") or "").strip().rstrip("/")
    key = str(setting.get("api_key") or "").strip()
    model = str(setting.get("model") or "qwen-plus").strip()
    if not base or not key:
        raise ValueError("请先在 config.yaml 填写 custom 的 base_url 和 api_key")
    _ai_check_quota(username)
    state = _ai_state(username, client)
    history = state.get("custom_history") if isinstance(state.get("custom_history"), list) else []
    system = "你是 TraceLog 的 AI 运维助手，用中文回答。优先调用工具查询真实数据再下结论；查不到就直说，不要编造。回答先给结论再给依据，必要时用表格。"
    if mode == "vmlog":
        system = "你是 TraceLog 的日志分析专家，用中文回答。所有结论必须来自 vmlog 日志查询结果，禁止根据项目配置或常识推断。查机器清单用 log_stats 按 host 分组；看分布趋势用 log_stats；查原文用 search_logs；链路问题用 trace_lookup。project 留空查全部日志，填项目名可缩小命名空间范围。查询超时就缩小 hours 重试（如 24 改 6 或 1）。查不到就如实说查不到，不要编造，也不要用项目配置凑答案。回答先给结论再给依据，必要时用表格。"
    if mode == "daily":
        system = "你是 TraceLog 的日报分析专家，用中文回答。日报是每天生成的 HTML 报告，存放在按日期(YYYYMMDD)命名的目录里。先用 digest_daily_reports 看当天全部报告的标题和摘要掌握全貌，再按用户问题用 read_daily_report 深读相关报告，list_daily_reports 可查文件清单。所有结论必须来自报告内容，查不到或报告未生成就如实说，不要编造。回答先给结论再给依据，必要时用表格，并指明依据哪份报告。"
    prompt = _ai_prompt(username, "custom")
    if prompt:
        system += "\n\n用户要求：\n" + prompt
    if images:
        content = [{"type": "text", "text": message}] + [{"type": "image_url", "image_url": {"url": "data:%s;base64,%s" % (image["mime"], __import__("base64").b64encode(image["bytes"]).decode("ascii"))}} for image in images]
    else:
        content = message
    messages = [{"role": "system", "content": system}] + history[-12:] + [{"role": "user", "content": content}]
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + key}
    if mode == "vmlog":
        tools_on = _mcp_enabled("vmlog")
        if not tools_on:
            raise ValueError("vmlog MCP 未启用，请在 config.yaml 打开 mcp 和 mcp_vmlog 的 enabled")
    elif mode == "daily":
        tools_on = _mcp_enabled("daily")
        if not tools_on:
            raise ValueError("日报 MCP 未启用，请在 config.yaml 打开 mcp 和 mcp_daily 的 enabled")
    else:
        tools_on = _ai_enabled("mcp")
    steps = []
    answer = ""
    last_content = ""
    for _round in range(12 if mode == "daily" else 8):
        payload = {"model": model, "messages": messages, "temperature": 0.3}
        if tools_on:
            if mode == "daily":
                payload["tools"] = _daily_tools()
            elif mode == "vmlog":
                payload["tools"] = [item for item in _custom_tools() if item["function"]["name"] not in ("query_alerts", "list_projects")]
            else:
                payload["tools"] = _custom_tools()
            payload["tool_choice"] = "auto"
        result = _ai_chat_call(base + "/chat/completions", payload, headers, timeout=300)
        _ai_record_usage(username, mode or "custom", model, result.get("usage") if isinstance(result, dict) else None)
        if isinstance(result, dict) and result.get("error"):
            raise ValueError(str((result["error"] or {}).get("message") or result["error"])[:180])
        choice = (result.get("choices") or [{}])[0] if isinstance(result, dict) else {}
        msg = choice.get("message") or {}
        calls = msg.get("tool_calls") or []
        last_content = str(msg.get("content") or "")
        if not calls:
            answer = last_content
            break
        messages.append({"role": "assistant", "content": last_content or "", "tool_calls": calls})
        for call in calls:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "")
            try:
                args = json_lib.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {}
            steps.append("第%d轮 查询 %s：%s" % (_round + 1, name, json_lib.dumps(args, ensure_ascii=False)[:200]))
            if progress:
                progress("\n".join(steps))
            try:
                outcome = _custom_tool_call(name, args, username)
            except Exception as exc:
                outcome = {"error": str(exc)[:200]}
            messages.append({"role": "tool", "tool_call_id": str(call.get("id") or ""), "content": json_lib.dumps(outcome, ensure_ascii=False)[:12000]})
    if not answer:
        messages.append({"role": "user", "content": "请基于以上查询结果直接给出最终结论，不要再调用工具。"})
        result = _ai_chat_call(base + "/chat/completions", {"model": model, "messages": messages, "temperature": 0.3}, headers, timeout=300)
        choice = (result.get("choices") or [{}])[0] if isinstance(result, dict) else {}
        answer = str((choice.get("message") or {}).get("content") or "") or last_content or "千问没有返回结论（已达最大查询轮数）。"
    history = (history + [{"role": "user", "content": str(message)[:4000]}, {"role": "assistant", "content": answer[:4000]}])[-12:]
    state["custom_history"] = history
    _ai_state_save(username, client)
    return {"answer": answer[:200000], "steps": "\n".join(steps)[:8000]}


def _rootcause_date(message):
    from datetime import timedelta, timezone
    match = re.search(r"(20\d{6})", str(message or ""))
    if match:
        return match.group(1)
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y%m%d")


def ask_rootcause(username, message, task_id, progress=None, client="", images=None):
    import json as json_lib
    if not _ai_enabled("rootcause"):
        raise ValueError("汇总根因未启用，请在 config.yaml 打开 ai.rootcause.enabled")
    if not _ai_enabled("custom"):
        raise ValueError("汇总根因需要启用千问（custom）")
    setting = _ai_setting("custom")
    base = str(setting.get("base_url") or "").strip().rstrip("/")
    key = str(setting.get("api_key") or "").strip()
    model = str(setting.get("model") or "qwen-plus").strip()
    if not base or not key:
        raise ValueError("请先在 config.yaml 填写 custom 的 base_url 和 api_key")
    _ai_check_quota(username)
    date = _rootcause_date(message)
    scan_prompt = (
        "请扫描 %s（北京时间当天 00:00-24:00）的异常情况。只输出异常清单，每条一行，字段用 | 分隔："
        "时间 | 严重级(高/中/低) | 组件或服务 | 现象 | 证据来源 | 关键指标。"
        "最多列 15 条最重要的；没有异常就回复『当日未发现明显异常』。不要输出无关内容。" % date
    )
    subs = []
    if _mcp_enabled("vmlog"):
        subs.append(("vmlog", "日志", lambda: ask_custom(username, scan_prompt + "请用 log_stats/search_logs 工具查真实日志。", None, (client or "") + "rcvmlog", None, "vmlog")))
    if _mcp_enabled("daily"):
        subs.append(("daily", "日报", lambda: ask_custom(username, scan_prompt + "请用 digest_daily_reports/read_daily_report 工具查当天日报。", None, (client or "") + "rcdaily", None, "daily")))
    if _ai_enabled("nightingale"):
        subs.append(("nightingale", "夜莺", lambda: ask_nightingale(username, scan_prompt, None, (client or "") + "rcng")))
    if _ai_enabled("aliyun"):
        subs.append(("aliyun", "阿里云", lambda: ask_aliyun(username, scan_prompt, None, (client or "") + "rcali")))
    if not subs:
        raise ValueError("没有可用的分析渠道，请先启用日志/日报/夜莺/阿里云")
    results = {}

    def run(scan_key, label, fn):
        _ai_note(task_id, username, scan_key, {"answer": "", "steps": label + "渠道扫描中…"})
        try:
            value = fn()
            text = value.get("answer") if isinstance(value, dict) else str(value)
            results[scan_key] = {"ok": True, "label": label, "text": (text or "")[:6000]}
            note = label + "扫描完成：\n" + (text or "")[:1500]
        except Exception as exc:
            results[scan_key] = {"ok": False, "label": label, "text": "", "error": str(exc)[:160]}
            note = label + "扫描失败：" + str(exc)[:160]
        _ai_note(task_id, username, scan_key, {"answer": "", "steps": note})
        task = _AI_TASKS.get(username, {}).get(task_id)
        if task is not None:
            task.setdefault("steps", []).append(note)
            _ai_task_save(username, task_id)

    threads = []
    for scan_key, label, fn in subs:
        worker = threading.Thread(target=run, args=(scan_key, label, fn), daemon=True)
        worker.start()
        threads.append(worker)
    for worker in threads:
        worker.join(1200)
    blocks = []
    for scan_key, label, fn in subs:
        item = results.get(scan_key) or {"ok": False, "label": label, "error": "超时未完成"}
        if item.get("ok"):
            blocks.append("【%s渠道】\n%s" % (label, item.get("text") or "（无输出）"))
        else:
            blocks.append("【%s渠道】扫描失败：%s（会诊时请注明缺此渠道证据）" % (label, item.get("error") or "超时"))
    scan_summary = "\n\n".join(blocks)
    _ai_note(task_id, username, "synthesis", {"answer": "", "steps": "四渠道扫描完成，开始会诊根因分析…"})
    system = (
        "你是 TraceLog 的资深 SRE 会诊专家。下面给出同一天（%s，北京时间）四个渠道各自的异常扫描结果。"
        "请做跨渠道根因分析：1)先按时间对齐，梳理故障时间线；2)去重并交叉验证，区分『相关』与『因果』；"
        "3)定位根因，每条根因必须附证据出处（来自哪个渠道/哪份报告/哪条日志/哪个指标）并给置信度(高/中/低)；"
        "4)必要时调用工具回查原始日志或日报求证，不要凭空推断；5)给出解决方案与后续建议。"
        "若某渠道扫描失败，明确说明证据缺口。用中文，先结论后依据，必要时用表格。" % date
    )
    user_content = "用户关注：%s\n\n===== 四渠道异常扫描结果 =====\n%s" % (str(message or "当天整体异常")[:500], scan_summary)
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user_content}]
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + key}
    tools = [item for item in _custom_tools() if item["function"]["name"] in ("search_logs", "log_stats", "trace_lookup")] + _daily_tools()
    steps = ["四渠道扫描：\n" + scan_summary[:3000]]
    answer = ""
    last = ""
    for _round in range(10):
        payload = {"model": model, "messages": messages, "temperature": 0.2, "tools": tools, "tool_choice": "auto"}
        result = _ai_chat_call(base + "/chat/completions", payload, headers, timeout=300)
        _ai_record_usage(username, "rootcause", model, result.get("usage") if isinstance(result, dict) else None)
        if isinstance(result, dict) and result.get("error"):
            raise ValueError(str((result["error"] or {}).get("message") or result["error"])[:180])
        choice = (result.get("choices") or [{}])[0] if isinstance(result, dict) else {}
        msg = choice.get("message") or {}
        calls = msg.get("tool_calls") or []
        last = str(msg.get("content") or "")
        if not calls:
            answer = last
            break
        messages.append({"role": "assistant", "content": last or "", "tool_calls": calls})
        for call in calls:
            fn = call.get("function") or {}
            name = str(fn.get("name") or "")
            try:
                args = json_lib.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {}
            steps.append("会诊求证 查询 %s：%s" % (name, json_lib.dumps(args, ensure_ascii=False)[:200]))
            _ai_note(task_id, username, "synthesis", {"answer": "", "steps": "\n".join(steps[-6:])})
            try:
                outcome = _custom_tool_call(name, args, username)
            except Exception as exc:
                outcome = {"error": str(exc)[:200]}
            messages.append({"role": "tool", "tool_call_id": str(call.get("id") or ""), "content": json_lib.dumps(outcome, ensure_ascii=False)[:12000]})
    if not answer:
        messages.append({"role": "user", "content": "请基于以上信息直接给出最终会诊结论：故障时间线、根因(附证据与置信度)、解决方案、建议。不要再调用工具。"})
        result = _ai_chat_call(base + "/chat/completions", {"model": model, "messages": messages, "temperature": 0.2}, headers, timeout=300)
        choice = (result.get("choices") or [{}])[0] if isinstance(result, dict) else {}
        answer = str((choice.get("message") or {}).get("content") or "") or last or "会诊未能给出结论。"
    return {"answer": answer[:200000], "steps": "\n\n".join(steps)[:12000]}


def handle_mcp(self):
    import json as json_lib
    if not _ai_enabled("mcp"):
        return self._json(404, {"error": "MCP 未启用"})
    setting = _ai_setting("mcp")
    token = str(setting.get("token") or "").strip()
    given = str(self.headers.get("X-MCP-Token") or "").strip()
    auth = str(self.headers.get("Authorization") or "")
    if not given and auth.startswith("Bearer "):
        given = auth[7:].strip()
    if not token or given != token:
        return self._json(401, {"error": "MCP token 无效，请在 config.yaml 配置 mcp.token 并在请求头携带"})
    try:
        length = int(self.headers.get("Content-Length") or 0)
        req = json_lib.loads(self.rfile.read(length).decode("utf-8") or "{}")
    except Exception:
        return self._json(200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
    method = str(req.get("method") or "")
    rid = req.get("id")
    if method.startswith("notifications/"):
        self.send_response(202)
        self.end_headers()
        return
    if method == "initialize":
        params = req.get("params") or {}
        result = {"protocolVersion": str(params.get("protocolVersion") or "2025-03-26"), "capabilities": {"tools": {}}, "serverInfo": {"name": "TraceLog", "version": "1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        tools = [item for item in _custom_tools() if item["function"]["name"] not in ("query_alerts", "list_projects") and _mcp_enabled("vmlog")]
        if _mcp_enabled("daily"):
            tools = tools + _daily_tools()
        result = {"tools": [{"name": item["function"]["name"], "description": item["function"]["description"], "inputSchema": item["function"]["parameters"]} for item in tools]}
    elif method == "tools/call":
        if not _ai_rate_ok("mcp:" + token, 60):
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": "调用过于频繁，请稍后再试"}})
        params = req.get("params") or {}
        try:
            if str(params.get("name") or "") in ("query_alerts", "list_projects"):
                raise ValueError("MCP 只查询 vmlog 日志，不查询 TraceLog 数据")
            if str(params.get("name") or "") in ("search_logs", "log_stats", "trace_lookup") and not _mcp_enabled("vmlog"):
                raise ValueError("vmlog MCP 未启用")
            if str(params.get("name") or "") in ("list_daily_reports", "read_daily_report", "digest_daily_reports") and not _mcp_enabled("daily"):
                raise ValueError("日报 MCP 未启用")
            outcome = _custom_tool_call(str(params.get("name") or ""), params.get("arguments") or {}, "mcp")
            result = {"content": [{"type": "text", "text": json_lib.dumps(outcome, ensure_ascii=False)}], "isError": False}
        except Exception as exc:
            result = {"content": [{"type": "text", "text": str(exc)[:300]}], "isError": True}
    else:
        return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}})
    self._json(200, {"jsonrpc": "2.0", "id": rid, "result": result})


_mcp_prev_post = Handler.do_POST


def Handler_do_POST_mcp(self):
    path = urlparse(self.path).path.split("?")[0]
    if path == "/mcp":
        return handle_mcp(self)
    return _mcp_prev_post(self)


Handler.do_POST = Handler_do_POST_mcp


if __name__ == "__main__":
    init_db()
    import summary
    summary.start()
    host = CFG["server"].get("host") or "0.0.0.0"
    port = int(CFG["server"].get("port") or 8789)
    print("TraceLog 监听 http://%s:%s" % (host, port))
    ThreadingHTTPServer((host, port), Handler).serve_forever()

