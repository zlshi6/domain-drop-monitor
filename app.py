import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from email.header import Header as EmailHeader
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# =========================================================
# 基础配置、持久化存储与安全认证设置
# =========================================================
TZ_CN = timezone(timedelta(hours=8))
DATA_DIR = Path(os.getenv("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
STORE_FILE = DATA_DIR / "store.json"

ENV_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "").strip()
REQUIRE_LOGIN_FOR_ALL = os.getenv("REQUIRE_LOGIN_FOR_ALL", "false").strip().lower() in ("1", "true", "yes", "on")
SESSION_COOKIE_NAME = "ddm_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600  # 登录态 7 天有效
MASK_TOKEN = "********"

store_lock = threading.RLock()
login_attempts_lock = threading.Lock()
login_attempts: Dict[str, List[float]] = {}  # ip -> [timestamps]

DEFAULT_STORE: Dict[str, Any] = {
    "auth": {
        "session_secret": "",
        "password_salt": "",
        "password_hash": "",
    },
    "settings": {
        "check_interval_minutes": 30,
        "notify": {
            "email": {
                "enabled": False,
                "smtp_host": "smtp.qq.com",
                "smtp_port": 465,
                "smtp_user": "",
                "smtp_pass": "",
                "to_email": "",
                "use_ssl": True,
            },
            "wecom": {
                "enabled": False,
                "webhook_url": "",
            },
            "telegram": {
                "enabled": False,
                "bot_token": "",
                "chat_id": "",
                "api_base": "https://api.telegram.org",
            },
            "serverchan": {
                "enabled": False,
                "sendkey": "",
            },
            "webhook": {
                "enabled": False,
                "url": "",
            },
        },
    },
    "domains": [],
    "logs": [],
}


def now_cn() -> datetime:
    return datetime.now(TZ_CN)


def now_str() -> str:
    return now_cn().strftime("%Y-%m-%d %H:%M:%S")


def load_store() -> Dict[str, Any]:
    with store_lock:
        if not STORE_FILE.exists():
            data = json.loads(json.dumps(DEFAULT_STORE))
            data["auth"]["session_secret"] = secrets.token_hex(32)
            save_store(data)
            return data
        try:
            data = json.loads(STORE_FILE.read_text(encoding="utf-8"))
        except Exception:
            data = json.loads(json.dumps(DEFAULT_STORE))

        changed = False
        if "auth" not in data or not isinstance(data["auth"], dict):
            data["auth"] = dict(DEFAULT_STORE["auth"])
            changed = True
        for k, v in DEFAULT_STORE["auth"].items():
            if k not in data["auth"]:
                data["auth"][k] = v
                changed = True
        if not data["auth"].get("session_secret"):
            data["auth"]["session_secret"] = secrets.token_hex(32)
            changed = True

        data.setdefault("settings", {})
        data["settings"].setdefault("check_interval_minutes", 30)
        data["settings"].setdefault("notify", {})
        for k, v in DEFAULT_STORE["settings"]["notify"].items():
            data["settings"]["notify"].setdefault(k, dict(v))
            for sub_k, sub_v in v.items():
                data["settings"]["notify"][k].setdefault(sub_k, sub_v)
        data.setdefault("domains", [])
        data.setdefault("logs", [])

        if changed:
            save_store(data)
        return data


def save_store(data: Dict[str, Any]) -> None:
    with store_lock:
        tmp = STORE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        tmp.replace(STORE_FILE)


def append_log(level: str, domain: str, message: str) -> None:
    with store_lock:
        data = load_store()
        data["logs"].insert(
            0,
            {
                "time": now_str(),
                "level": level,
                "domain": domain,
                "message": message,
            },
        )
        data["logs"] = data["logs"][:200]
        save_store(data)


# =========================================================
# 密码哈希、防爆破限流、签名 Session Cookie 与敏感字段脱敏
# =========================================================
def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
    return salt_hex, dk.hex()


def is_password_configured(store: Optional[Dict[str, Any]] = None) -> bool:
    if ENV_ADMIN_PASSWORD:
        return True
    s = store or load_store()
    return bool(s.get("auth", {}).get("password_hash"))


def verify_password(candidate: str, store: Optional[Dict[str, Any]] = None) -> bool:
    if not candidate:
        return False
    if ENV_ADMIN_PASSWORD:
        return hmac.compare_digest(candidate, ENV_ADMIN_PASSWORD)
    s = store or load_store()
    auth = s.get("auth", {})
    salt = auth.get("password_salt", "")
    stored_hash = auth.get("password_hash", "")
    if not salt or not stored_hash:
        return False
    _, calc_hash = hash_password(candidate, salt)
    return hmac.compare_digest(calc_hash, stored_hash)


def get_session_secret(store: Optional[Dict[str, Any]] = None) -> str:
    s = store or load_store()
    base = s.get("auth", {}).get("session_secret", "fallback")
    # 将当前密码摘要混入签名密钥：改密码后旧 Session 自动全部失效
    pwd_fp = hashlib.sha256(ENV_ADMIN_PASSWORD.encode("utf-8")).hexdigest()[:16] if ENV_ADMIN_PASSWORD else s.get("auth", {}).get("password_hash", "")[:16]
    return f"{base}:{pwd_fp}"


def create_session_token(store: Optional[Dict[str, Any]] = None) -> str:
    exp = int(time.time()) + SESSION_TTL_SECONDS
    nonce = secrets.token_hex(8)
    payload = f"{exp}.{nonce}"
    sig = hmac.new(get_session_secret(store).encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    raw = f"{payload}.{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def verify_session_token(token: Optional[str], store: Optional[Dict[str, Any]] = None) -> bool:
    if not token or not is_password_configured(store):
        return False
    try:
        decoded = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
        exp_str, nonce, sig = decoded.split(".", 2)
        if int(exp_str) < int(time.time()):
            return False
        payload = f"{exp_str}.{nonce}"
        expected = hmac.new(get_session_secret(store).encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def check_login_rate_limit(ip: str) -> None:
    now_ts = time.time()
    window = 300.0  # 5 分钟窗口
    with login_attempts_lock:
        recent = [t for t in login_attempts.get(ip, []) if now_ts - t < window]
        login_attempts[ip] = recent
        if len(recent) >= 5:
            raise HTTPException(status_code=429, detail="连续密码错误次数过多，请 5 分钟后再试")


def record_failed_login(ip: str) -> None:
    with login_attempts_lock:
        login_attempts.setdefault(ip, []).append(time.time())


def clear_failed_login(ip: str) -> None:
    with login_attempts_lock:
        login_attempts.pop(ip, None)


def is_authenticated(request: Request, x_admin_password: Optional[str] = None) -> bool:
    store = load_store()
    if not is_password_configured(store):
        return False
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if verify_session_token(cookie_token, store):
        return True
    # 兼容脚本通过 Header 传管理员密码调用 API
    if x_admin_password and verify_password(x_admin_password, store):
        return True
    return False


def require_admin(request: Request, x_admin_password: Optional[str] = None) -> None:
    if not is_authenticated(request, x_admin_password):
        raise HTTPException(status_code=401, detail="需要管理员登录后才能访问后台监控与推送配置")


def mask_secret_value(val: str) -> str:
    return MASK_TOKEN if (val or "").strip() else ""


SECRET_NOTIFY_FIELDS = (
    ("email", "smtp_pass"),
    ("wecom", "webhook_url"),
    ("telegram", "bot_token"),
    ("serverchan", "sendkey"),
    ("webhook", "url"),
)


def sanitize_settings_for_client(settings: Dict[str, Any]) -> Dict[str, Any]:
    """返回给前端时将敏感凭据脱敏为 ********，避免明文暴露在浏览器中。"""
    safe = json.loads(json.dumps(settings))
    notify = safe.get("notify", {})
    for channel, field in SECRET_NOTIFY_FIELDS:
        if channel in notify and field in notify[channel]:
            raw_val = notify[channel].get(field, "")
            notify[channel][field] = mask_secret_value(raw_val)
            notify[channel][f"has_{field}"] = bool((raw_val or "").strip())
    return safe


def merge_notify_secrets(existing_notify: Dict[str, Any], incoming_notify: Dict[str, Any]) -> Dict[str, Any]:
    """保存设置时：若前端传回 ******** 掩码占位符，则保留后端原密钥不覆盖；若传空字符串则清空。"""
    merged = json.loads(json.dumps(existing_notify))
    for channel, default_cfg in DEFAULT_STORE["settings"]["notify"].items():
        if channel not in incoming_notify or not isinstance(incoming_notify[channel], dict):
            continue
        merged.setdefault(channel, dict(default_cfg))
        for k, v in incoming_notify[channel].items():
            if k.startswith("has_"):
                continue
            merged[channel][k] = v

    for channel, field in SECRET_NOTIFY_FIELDS:
        if channel in incoming_notify and isinstance(incoming_notify[channel], dict):
            inc_val = incoming_notify[channel].get(field)
            if inc_val == MASK_TOKEN:
                merged[channel][field] = existing_notify.get(channel, {}).get(field, "")
    return merged


# =========================================================
# EPP 状态码释义 & 生命周期核心推演引擎
# =========================================================
EPP_STATUS_MAP = {
    "ok": "正常活跃状态",
    "active": "正常活跃状态",
    "clienthold": "注册商暂停解析 (常见于过期停服/欠费)",
    "serverhold": "注册局暂停解析 (常见于过期或合规冻结)",
    "autorenewperiod": "注册局自动续费宽限期 (常见+1年伪延期)",
    "redemptionperiod": "高价赎回期 (固定30天，原持有人基本放弃)",
    "pendingdelete": "删除等待期 (固定5天，不可赎回，即将释放！)",
    "clienttransferprohibited": "禁止转移",
    "clientdeleteprohibited": "禁止删除",
    "clientupdateprohibited": "禁止修改",
    "clientrenewprohibited": "禁止续费",
    "servertransferprohibited": "注册局禁止转移",
    "serverdeleteprohibited": "注册局禁止删除",
    "serverupdateprohibited": "注册局禁止修改",
}


def normalize_status(s: str) -> str:
    return re.sub(r"[\s_-]+", "", (s or "").lower())


def parse_iso_date(date_str: Optional[str]) -> Optional[datetime]:
    if not date_str:
        return None
    s = date_str.strip()
    try:
        if len(s) == 10:
            return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=TZ_CN)
        s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(TZ_CN)
    except Exception:
        m = re.search(r"(\d{4}-\d{2}-\d{2})", s)
        if m:
            return datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=TZ_CN)
        return None


def subtract_one_year(dt: datetime) -> datetime:
    try:
        return dt.replace(year=dt.year - 1)
    except ValueError:
        return dt.replace(year=dt.year - 1, day=28)


def evaluate_lifecycle(
    raw_expiry_str: Optional[str],
    statuses: List[str],
    available: bool = False,
    grace_days: int = 35,
    auto_renew_fix: Optional[bool] = None,
    custom_expiry: Optional[str] = None,
    last_changed_str: Optional[str] = None,
) -> Dict[str, Any]:
    grace_days = max(30, min(45, int(grace_days or 35)))
    norm_statuses = [normalize_status(s) for s in (statuses or [])]
    today = now_cn()

    if available:
        return {
            "phase": "available",
            "phase_label": "可注册 (404 未注册/已释放)",
            "phase_step": 5,
            "pseudo_renew_suspected": False,
            "auto_renew_applied": False,
            "raw_expiry": None,
            "effective_expiry": None,
            "days_expired": None,
            "grace_end_min": None,
            "grace_end_max": None,
            "redemption_end_min": None,
            "redemption_end_max": None,
            "earliest_drop": today.strftime("%Y-%m-%d"),
            "latest_drop": today.strftime("%Y-%m-%d"),
            "target_drop": today.strftime("%Y-%m-%d"),
            "days_to_earliest_drop": 0,
            "auction_risk": False,
            "summary": "RDAP 返回未找到该域名，当前可能已开放注册，建议立即前往注册商核实并抢注！",
        }

    raw_dt = parse_iso_date(custom_expiry) if custom_expiry else parse_iso_date(raw_expiry_str)
    has_hold_or_autorenew = any(
        k in norm_statuses for k in ("clienthold", "serverhold", "autorenewperiod")
    )
    has_redemption = "redemptionperiod" in norm_statuses
    has_pending_delete = "pendingdelete" in norm_statuses

    pseudo_renew_suspected = False
    if raw_dt and not custom_expiry:
        days_until_raw = (raw_dt - today).days
        if 260 <= days_until_raw <= 400 and has_hold_or_autorenew:
            pseudo_renew_suspected = True

    apply_fix = pseudo_renew_suspected if auto_renew_fix is None else bool(auto_renew_fix)
    effective_dt = subtract_one_year(raw_dt) if (raw_dt and apply_fix and not custom_expiry) else raw_dt

    if not effective_dt:
        return {
            "phase": "unknown",
            "phase_label": "未知到期日",
            "phase_step": 0,
            "pseudo_renew_suspected": pseudo_renew_suspected,
            "auto_renew_applied": apply_fix,
            "raw_expiry": raw_expiry_str,
            "effective_expiry": None,
            "days_expired": None,
            "grace_end_min": None,
            "grace_end_max": None,
            "redemption_end_min": None,
            "redemption_end_max": None,
            "earliest_drop": None,
            "latest_drop": None,
            "target_drop": None,
            "days_to_earliest_drop": None,
            "auction_risk": False,
            "summary": "未能从 RDAP 解析到期时间，请手动输入实际到期日进行推算。",
        }

    days_expired = (today.date() - effective_dt.date()).days

    grace_end_min = effective_dt + timedelta(days=30)
    grace_end_max = effective_dt + timedelta(days=45)
    grace_end_target = effective_dt + timedelta(days=grace_days)

    redemption_end_min = grace_end_min + timedelta(days=30)
    redemption_end_max = grace_end_max + timedelta(days=30)
    redemption_end_target = grace_end_target + timedelta(days=30)

    earliest_drop_dt = redemption_end_min + timedelta(days=5)
    latest_drop_dt = redemption_end_max + timedelta(days=5)
    target_drop_dt = redemption_end_target + timedelta(days=5)

    changed_dt = parse_iso_date(last_changed_str)
    if has_pending_delete:
        phase = "pending_delete"
        phase_label = "删除等待期 (pendingDelete · 5天内释放)"
        phase_step = 4
        if changed_dt and 0 <= (today.date() - changed_dt.date()).days <= 7:
            earliest_drop_dt = changed_dt + timedelta(days=5)
            latest_drop_dt = changed_dt + timedelta(days=6)
            target_drop_dt = earliest_drop_dt
        summary = "域名已进入最后 5 天删除等待期，彻底不可续费赎回，请锁定北京时间凌晨 02:00~03:00 准备抢注！"
    elif has_redemption:
        phase = "redemption"
        phase_label = "高价赎回期 (redemptionPeriod · 固定30天)"
        phase_step = 3
        if changed_dt and 0 <= (today.date() - changed_dt.date()).days <= 35:
            earliest_drop_dt = changed_dt + timedelta(days=35)
            latest_drop_dt = changed_dt + timedelta(days=36)
            target_drop_dt = earliest_drop_dt
        summary = "域名已进入高价赎回期，说明宽限期已过且未被拍走，距开放注册约 35 天内。"
    elif days_expired < 0:
        phase = "active"
        phase_label = "正常有效期内"
        phase_step = 1
        summary = f"域名尚在有效期内，距离到期还有 {-days_expired} 天。"
    elif days_expired <= 45:
        phase = "grace_auto_renew" if apply_fix else "grace"
        phase_label = (
            f"自动续费伪延期 / 宽限期 (实际已过期 {days_expired} 天)"
            if apply_fix
            else f"续费宽限期 (已过期 {days_expired} 天)"
        )
        phase_step = 2
        summary = (
            f"实际到期日为 {effective_dt.strftime('%Y-%m-%d')}（已过期 {days_expired} 天）。"
            f"若原持有人未续费且未被过期拍卖拍走，预计将于 {earliest_drop_dt.strftime('%Y-%m-%d')} ~ {latest_drop_dt.strftime('%Y-%m-%d')} 开放注册。"
        )
    elif days_expired <= 75:
        phase = "redemption"
        phase_label = f"预计处于赎回期阶段 (已过期 {days_expired} 天)"
        phase_step = 3
        summary = "按时间推算已进入或临近赎回期，请密切留意状态是否变为 redemptionPeriod。"
    else:
        phase = "pending_delete"
        phase_label = f"临近删除/释放窗口 (已过期 {days_expired} 天)"
        phase_step = 4
        summary = "已超过常规宽限+赎回周期，请密切关注删除等待期及释放状态。"

    days_to_earliest = max(0, (earliest_drop_dt.date() - today.date()).days)
    auction_risk = phase in ("grace", "grace_auto_renew") and (15 <= days_expired <= 45)

    return {
        "phase": phase,
        "phase_label": phase_label,
        "phase_step": phase_step,
        "pseudo_renew_suspected": pseudo_renew_suspected,
        "auto_renew_applied": apply_fix,
        "raw_expiry": raw_dt.strftime("%Y-%m-%d") if raw_dt else None,
        "effective_expiry": effective_dt.strftime("%Y-%m-%d"),
        "days_expired": days_expired,
        "grace_end_min": grace_end_min.strftime("%Y-%m-%d"),
        "grace_end_max": grace_end_max.strftime("%Y-%m-%d"),
        "redemption_end_min": redemption_end_min.strftime("%Y-%m-%d"),
        "redemption_end_max": redemption_end_max.strftime("%Y-%m-%d"),
        "earliest_drop": earliest_drop_dt.strftime("%Y-%m-%d"),
        "latest_drop": latest_drop_dt.strftime("%Y-%m-%d"),
        "target_drop": target_drop_dt.strftime("%Y-%m-%d"),
        "days_to_earliest_drop": days_to_earliest,
        "auction_risk": auction_risk,
        "summary": summary,
    }


# =========================================================
# RDAP + WHOIS 端口43 兜底查询引擎
# =========================================================
def extract_registrar(entities: List[Dict[str, Any]]) -> str:
    for ent in entities or []:
        roles = [r.lower() for r in ent.get("roles", [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        return str(item[3])
            if ent.get("handle"):
                return str(ent["handle"])
    return "未知注册商"


def whois_fallback_query(domain: str) -> Optional[Dict[str, Any]]:
    def raw_socket_query(server: str, query: str) -> str:
        with socket.create_connection((server, 43), timeout=8) as s:
            s.sendall((query + "\r\n").encode("utf-8"))
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
            return b"".join(chunks).decode("utf-8", errors="ignore")

    try:
        iana_resp = raw_socket_query("whois.iana.org", domain)
        m = re.search(r"refer:\s*(\S+)", iana_resp, re.IGNORECASE)
        if not m:
            return None
        whois_server = m.group(1).strip()
        resp = raw_socket_query(whois_server, domain)
        lower = resp.lower()
        if any(k in lower for k in ("no match for", "not found", "no entries found", "domain not found", "status: free")):
            return {
                "domain": domain,
                "available": True,
                "source": f"WHOIS ({whois_server})",
                "registrar": None,
                "statuses": [],
                "status_details": [],
                "created": None,
                "updated": None,
                "raw_expiry": None,
                "nameservers": [],
            }
        registrar_m = re.search(r"Registrar:\s*(.+)", resp, re.IGNORECASE)
        exp_m = re.search(r"(?:Registry Expiry Date|Expiration Date|Expiry Date|paid-till):\s*(.+)", resp, re.IGNORECASE)
        crt_m = re.search(r"Creation Date:\s*(.+)", resp, re.IGNORECASE)
        upd_m = re.search(r"Updated Date:\s*(.+)", resp, re.IGNORECASE)
        statuses = [s.split()[0].strip() for s in re.findall(r"(?:Domain Status|Status):\s*(.+)", resp, re.IGNORECASE)]
        nss = list(dict.fromkeys([ns.strip().lower() for ns in re.findall(r"Name Server:\s*(\S+)", resp, re.IGNORECASE)]))
        return {
            "domain": domain,
            "available": False,
            "source": f"WHOIS ({whois_server})",
            "registrar": registrar_m.group(1).strip() if registrar_m else "未知注册商",
            "statuses": statuses,
            "status_details": [
                {"code": st, "desc": EPP_STATUS_MAP.get(normalize_status(st), "标准 EPP 状态码")}
                for st in statuses
            ],
            "created": crt_m.group(1).strip() if crt_m else None,
            "updated": upd_m.group(1).strip() if upd_m else None,
            "raw_expiry": exp_m.group(1).strip() if exp_m else None,
            "nameservers": nss,
        }
    except Exception:
        return None


def query_domain_info(
    domain: str,
    grace_days: int = 35,
    auto_renew_fix: Optional[bool] = None,
    custom_expiry: Optional[str] = None,
) -> Dict[str, Any]:
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].strip()
    if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9-]{2,})+$", domain):
        raise ValueError("域名格式不正确，请输入如 example.com 的标准域名")

    rdap_url = f"https://rdap.org/domain/{domain}"
    base_info: Optional[Dict[str, Any]] = None
    rdap_error: Optional[str] = None

    try:
        with httpx.Client(follow_redirects=True, timeout=12.0, headers={"Accept": "application/rdap+json"}) as client:
            resp = client.get(rdap_url)
            if resp.status_code == 404:
                base_info = {
                    "domain": domain,
                    "available": True,
                    "source": "RDAP (rdap.org)",
                    "registrar": None,
                    "statuses": [],
                    "status_details": [],
                    "created": None,
                    "updated": None,
                    "raw_expiry": None,
                    "nameservers": [],
                }
            elif resp.status_code == 200:
                j = resp.json()
                events = j.get("events", [])
                created = next((e.get("eventDate") for e in events if e.get("eventAction") == "registration"), None)
                updated = next((e.get("eventDate") for e in events if e.get("eventAction") in ("last changed", "last update of RDAP database")), None)
                expiry = next((e.get("eventDate") for e in events if e.get("eventAction") == "expiration"), None)
                statuses = j.get("status", [])
                nss = [ns.get("ldhName", "").lower() for ns in j.get("nameservers", []) if ns.get("ldhName")]
                base_info = {
                    "domain": domain,
                    "available": False,
                    "source": "RDAP (rdap.org)",
                    "registrar": extract_registrar(j.get("entities", [])),
                    "statuses": statuses,
                    "status_details": [
                        {"code": st, "desc": EPP_STATUS_MAP.get(normalize_status(st), "标准 EPP 状态码")}
                        for st in statuses
                    ],
                    "created": created,
                    "updated": updated,
                    "raw_expiry": expiry,
                    "nameservers": nss,
                }
            else:
                rdap_error = f"RDAP HTTP {resp.status_code}"
    except Exception as e:
        rdap_error = str(e)

    if base_info is None:
        base_info = whois_fallback_query(domain)

    if base_info is None:
        raise RuntimeError(f"RDAP 与 WHOIS 均查询失败 ({rdap_error or '网络超时'})，请稍后重试或检查容器出网连通性")

    lifecycle = evaluate_lifecycle(
        raw_expiry_str=base_info.get("raw_expiry"),
        statuses=base_info.get("statuses", []),
        available=base_info.get("available", False),
        grace_days=grace_days,
        auto_renew_fix=auto_renew_fix,
        custom_expiry=custom_expiry,
        last_changed_str=base_info.get("updated"),
    )
    return {**base_info, "lifecycle": lifecycle, "checked_at": now_str()}


# =========================================================
# 多渠道推送引擎 (邮箱 / 企业微信 / Telegram / 软糖Server酱 / Webhook)
# =========================================================
def send_notifications(title: str, content_md: str, payload_extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    store = load_store()
    cfg = store["settings"]["notify"]
    results: Dict[str, Any] = {}

    # 1. 邮箱 SMTP
    em = cfg.get("email", {})
    if em.get("enabled") and em.get("smtp_host") and em.get("smtp_user") and em.get("to_email"):
        try:
            msg = MIMEText(content_md, "plain", "utf-8")
            msg["Subject"] = EmailHeader(title, "utf-8")
            msg["From"] = em["smtp_user"]
            msg["To"] = em["to_email"]
            port = int(em.get("smtp_port", 465))
            if em.get("use_ssl", True) or port == 465:
                with smtplib.SMTP_SSL(em["smtp_host"], port, timeout=15) as server:
                    server.login(em["smtp_user"], em.get("smtp_pass", ""))
                    server.sendmail(em["smtp_user"], [e.strip() for e in em["to_email"].split(",") if e.strip()], msg.as_string())
            else:
                with smtplib.SMTP(em["smtp_host"], port, timeout=15) as server:
                    server.starttls()
                    server.login(em["smtp_user"], em.get("smtp_pass", ""))
                    server.sendmail(em["smtp_user"], [e.strip() for e in em["to_email"].split(",") if e.strip()], msg.as_string())
            results["email"] = {"ok": True, "msg": "发送成功"}
        except Exception as e:
            results["email"] = {"ok": False, "msg": str(e)}

    # 2. 企业微信群机器人
    wc = cfg.get("wecom", {})
    if wc.get("enabled") and wc.get("webhook_url"):
        try:
            r = httpx.post(
                wc["webhook_url"],
                json={"msgtype": "markdown", "markdown": {"content": f"### {title}\n{content_md}"}},
                timeout=10.0,
            )
            j = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            ok = r.status_code == 200 and j.get("errcode", 0) == 0
            results["wecom"] = {"ok": ok, "msg": "发送成功" if ok else f"HTTP {r.status_code}"}
        except Exception as e:
            results["wecom"] = {"ok": False, "msg": type(e).__name__}

    # 3. Telegram Bot
    tg = cfg.get("telegram", {})
    if tg.get("enabled") and tg.get("bot_token") and tg.get("chat_id"):
        try:
            api_base = (tg.get("api_base") or "https://api.telegram.org").rstrip("/")
            url = f"{api_base}/bot{tg['bot_token'].strip()}/sendMessage"
            r = httpx.post(
                url,
                json={"chat_id": tg["chat_id"].strip(), "text": f"{title}\n\n{content_md}", "disable_web_page_preview": True},
                timeout=12.0,
            )
            j = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            ok = r.status_code == 200 and j.get("ok", False)
            results["telegram"] = {"ok": ok, "msg": "发送成功" if ok else f"HTTP {r.status_code}"}
        except Exception as e:
            results["telegram"] = {"ok": False, "msg": type(e).__name__}

    # 4. 软糖 / 方糖 (Server酱 Turbo & Server酱3 自动兼容)
    sc = cfg.get("serverchan", {})
    if sc.get("enabled") and sc.get("sendkey"):
        try:
            key = sc["sendkey"].strip()
            m_v3 = re.match(r"^sctp(\d+)t", key, re.IGNORECASE)
            if m_v3:
                url = f"https://{m_v3.group(1)}.push.ft07.com/send/{key}.send"
            else:
                url = f"https://sctapi.ftqq.com/{key}.send"
            r = httpx.post(url, data={"title": title, "desp": content_md}, timeout=10.0)
            j = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            ok = r.status_code == 200 and j.get("code", 0) == 0
            results["serverchan"] = {"ok": ok, "msg": "发送成功" if ok else f"HTTP {r.status_code}"}
        except Exception as e:
            results["serverchan"] = {"ok": False, "msg": type(e).__name__}

    # 5. 自定义 Webhook
    wh = cfg.get("webhook", {})
    if wh.get("enabled") and wh.get("url"):
        try:
            body = {"title": title, "content": content_md, "timestamp": now_str(), **(payload_extra or {})}
            r = httpx.post(wh["url"].strip(), json=body, timeout=10.0)
            ok = 200 <= r.status_code < 300
            results["webhook"] = {"ok": ok, "msg": f"HTTP {r.status_code}"}
        except Exception as e:
            results["webhook"] = {"ok": False, "msg": type(e).__name__}

    return results


# =========================================================
# 定时巡检任务
# =========================================================
def compute_status_hash(info: Dict[str, Any]) -> str:
    sig = {
        "available": info.get("available"),
        "raw_expiry": info.get("raw_expiry"),
        "statuses": sorted([normalize_status(s) for s in info.get("statuses", [])]),
        "phase": info.get("lifecycle", {}).get("phase"),
    }
    return hashlib.md5(json.dumps(sig, sort_keys=True).encode("utf-8")).hexdigest()


def check_single_monitored_domain(item: Dict[str, Any]) -> Dict[str, Any]:
    domain = item["domain"]
    old_hash = item.get("last_status_hash")
    old_phase = item.get("phase")
    old_statuses = item.get("statuses", [])

    try:
        info = query_domain_info(
            domain=domain,
            grace_days=item.get("grace_days", 35),
            auto_renew_fix=item.get("auto_renew_fix"),
            custom_expiry=item.get("custom_expiry") or None,
        )
    except Exception as e:
        append_log("ERROR", domain, f"巡检查询失败: {e}")
        return {"domain": domain, "ok": False, "error": str(e)}

    lc = info["lifecycle"]
    new_hash = compute_status_hash(info)

    item["registrar"] = info.get("registrar") or "-"
    item["raw_expiry"] = lc.get("raw_expiry") or "-"
    item["effective_expiry"] = lc.get("effective_expiry") or "-"
    item["statuses"] = info.get("statuses", [])
    item["phase"] = lc.get("phase")
    item["phase_label"] = lc.get("phase_label")
    item["pseudo_renew_suspected"] = lc.get("pseudo_renew_suspected", False)
    item["auto_renew_fix"] = lc.get("auto_renew_applied", False)
    item["earliest_drop"] = lc.get("earliest_drop") or "-"
    item["latest_drop"] = lc.get("latest_drop") or "-"
    item["days_to_earliest_drop"] = lc.get("days_to_earliest_drop")
    item["auction_risk"] = lc.get("auction_risk", False)
    item["last_checked"] = info["checked_at"]
    item["last_status_hash"] = new_hash

    alert_title = None
    alert_level = "INFO"

    if lc["phase"] == "available" and old_phase != "available":
        alert_title = f"🚨【紧急抢注】{domain} 已开放注册！"
        alert_level = "CRITICAL"
    elif lc["phase"] == "pending_delete" and old_phase != "pending_delete":
        alert_title = f"🔥【5天删除期】{domain} 进入 pendingDelete，即将释放！"
        alert_level = "HIGH"
    elif lc["phase"] == "redemption" and old_phase != "redemption":
        alert_title = f"⚡【进入赎回期】{domain} 确认未续费，已进入 redemptionPeriod！"
        alert_level = "HIGH"
    elif old_hash and old_hash != new_hash:
        alert_title = f"🔔【状态变更】{domain} WHOIS 状态或到期日发生变化"
        alert_level = "WARN"
    elif (
        lc.get("days_to_earliest_drop") is not None
        and 0 < lc["days_to_earliest_drop"] <= 3
        and item.get("last_window_alert_date") != now_cn().strftime("%Y-%m-%d")
    ):
        alert_title = f"⏰【释放倒计时】{domain} 距离最早释放窗口仅剩 {lc['days_to_earliest_drop']} 天"
        alert_level = "WARN"
        item["last_window_alert_date"] = now_cn().strftime("%Y-%m-%d")

    if alert_title:
        msg = (
            f"域名：{domain}\n"
            f"当前阶段：{lc['phase_label']}\n"
            f"EPP状态：{', '.join(info.get('statuses') or ['无/已释放'])}\n"
            f"变更前状态：{', '.join(old_statuses or ['首次检测'])}\n"
            f"WHOIS到期日：{item['raw_expiry']}\n"
            f"校正后到期日：{item['effective_expiry']} {'(已应用伪延期-1年)' if item['auto_renew_fix'] else ''}\n"
            f"预计开放注册窗口：{item['earliest_drop']} ~ {item['latest_drop']}\n"
            f"说明：{lc['summary']}\n"
            f"检测时间：{info['checked_at']}"
        )
        res = send_notifications(alert_title, msg, {"domain": domain, "phase": lc["phase"], "level": alert_level})
        append_log(alert_level, domain, f"{alert_title} | 推送结果: {json.dumps(res, ensure_ascii=False)}")
    else:
        append_log("INFO", domain, f"巡检完成，状态无变化 [{lc['phase_label']}]")

    return {"domain": domain, "ok": True, "phase": lc["phase"], "alerted": bool(alert_title)}


def run_scheduled_check() -> List[Dict[str, Any]]:
    with store_lock:
        data = load_store()
        domains = data.get("domains", [])
    if not domains:
        return []
    results = []
    for idx in range(len(domains)):
        res = check_single_monitored_domain(domains[idx])
        results.append(res)
    with store_lock:
        fresh = load_store()
        updated_map = {d["domain"]: d for d in domains}
        for i, d in enumerate(fresh["domains"]):
            if d["domain"] in updated_map:
                fresh["domains"][i] = updated_map[d["domain"]]
        save_store(fresh)
    return results


# =========================================================
# FastAPI 应用与调度器初始化
# =========================================================
app = FastAPI(title="DomainDrop Monitor", version="2.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

scheduler = BackgroundScheduler(timezone=TZ_CN)


def reschedule_job(minutes: int) -> None:
    minutes = max(5, min(1440, int(minutes or 30)))
    if scheduler.get_job("domain_check_job"):
        scheduler.reschedule_job("domain_check_job", trigger="interval", minutes=minutes)
    else:
        scheduler.add_job(run_scheduled_check, "interval", minutes=minutes, id="domain_check_job", replace_existing=True)


@app.on_event("startup")
def on_startup():
    store = load_store()
    interval = store["settings"].get("check_interval_minutes", 30)
    reschedule_job(interval)
    if not scheduler.running:
        scheduler.start()
    append_log("INFO", "SYSTEM", f"服务已启动 (v2.2 安全加固版)，后台巡检间隔：{interval} 分钟")


@app.on_event("shutdown")
def on_shutdown():
    if scheduler.running:
        scheduler.shutdown(wait=False)


# =========================================================
# Pydantic 请求模型
# =========================================================
class LoginReq(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)


class SetupPasswordReq(BaseModel):
    password: str = Field(..., min_length=6, max_length=128)


class ChangePasswordReq(BaseModel):
    old_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=6, max_length=128)


class AddDomainReq(BaseModel):
    domain: str
    grace_days: int = Field(default=35, ge=30, le=45)
    auto_renew_fix: Optional[bool] = None
    custom_expiry: Optional[str] = ""
    notes: Optional[str] = ""


class UpdateDomainReq(BaseModel):
    grace_days: Optional[int] = Field(default=None, ge=30, le=45)
    auto_renew_fix: Optional[bool] = None
    custom_expiry: Optional[str] = None
    notes: Optional[str] = None


class SettingsReq(BaseModel):
    check_interval_minutes: int = Field(default=30, ge=5, le=1440)
    notify: Dict[str, Any]


# =========================================================
# 认证与基础 API 路由
# =========================================================
@app.get("/api/health")
def health():
    return {"status": "ok", "version": "2.2.0", "time": now_str()}


@app.get("/api/auth/status")
def auth_status(request: Request, x_admin_password: Optional[str] = Header(default=None)):
    store = load_store()
    return {
        "authenticated": is_authenticated(request, x_admin_password),
        "password_configured": is_password_configured(store),
        "managed_by_env": bool(ENV_ADMIN_PASSWORD),
        "require_login_for_all": REQUIRE_LOGIN_FOR_ALL,
    }


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )


@app.post("/api/auth/setup")
def auth_setup(req: SetupPasswordReq, request: Request, response: Response):
    """首次未设置密码时，在网页端初始化管理员密码（仅允许执行一次）。"""
    with store_lock:
        store = load_store()
        if is_password_configured(store):
            raise HTTPException(status_code=403, detail="管理员密码已初始化，请直接登录")
        salt, pwd_hash = hash_password(req.password.strip())
        store["auth"]["password_salt"] = salt
        store["auth"]["password_hash"] = pwd_hash
        save_store(store)
        token = create_session_token(store)

    _set_session_cookie(response, request, token)
    append_log("INFO", "AUTH", "管理员已在网页端完成首次密码初始化")
    return {"ok": True}


@app.post("/api/auth/login")
def auth_login(req: LoginReq, request: Request, response: Response):
    ip = get_client_ip(request)
    check_login_rate_limit(ip)
    store = load_store()
    if not is_password_configured(store):
        raise HTTPException(status_code=400, detail="尚未初始化管理员密码，请先设置密码")
    if not verify_password(req.password, store):
        record_failed_login(ip)
        raise HTTPException(status_code=401, detail="管理员密码错误")

    clear_failed_login(ip)
    token = create_session_token(store)
    _set_session_cookie(response, request, token)
    append_log("INFO", "AUTH", f"管理员登录成功 (IP: {ip})")
    return {"ok": True}


@app.post("/api/auth/logout")
def auth_logout(response: Response):
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.post("/api/auth/change-password")
def auth_change_password(
    req: ChangePasswordReq,
    request: Request,
    response: Response,
    x_admin_password: Optional[str] = Header(default=None),
):
    require_admin(request, x_admin_password)
    if ENV_ADMIN_PASSWORD:
        raise HTTPException(status_code=400, detail="当前密码由环境变量 ADMIN_PASSWORD 托管，请在 docker-compose.yml 中修改后重启容器")
    with store_lock:
        store = load_store()
        if not verify_password(req.old_password, store):
            raise HTTPException(status_code=401, detail="当前原密码输入错误")
        salt, pwd_hash = hash_password(req.new_password.strip())
        store["auth"]["password_salt"] = salt
        store["auth"]["password_hash"] = pwd_hash
        save_store(store)
        token = create_session_token(store)

    _set_session_cookie(response, request, token)
    append_log("INFO", "AUTH", "管理员已修改后台登录密码")
    return {"ok": True}


# =========================================================
# 业务 API 路由（后台管理接口全部强制校验登录态）
# =========================================================
@app.get("/api/whois")
def api_whois(
    request: Request,
    domain: str = Query(..., min_length=3),
    grace_days: int = Query(35, ge=30, le=45),
    auto_renew_fix: Optional[bool] = Query(None),
    custom_expiry: Optional[str] = Query(None),
    x_admin_password: Optional[str] = Header(default=None),
):
    if REQUIRE_LOGIN_FOR_ALL:
        require_admin(request, x_admin_password)
    try:
        return query_domain_info(domain, grace_days=grace_days, auto_renew_fix=auto_renew_fix, custom_expiry=custom_expiry)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))


@app.get("/api/state")
def api_get_state(request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    data = load_store()
    job = scheduler.get_job("domain_check_job")
    next_run = job.next_run_time.strftime("%Y-%m-%d %H:%M:%S") if (job and job.next_run_time) else "-"
    return {
        "settings": sanitize_settings_for_client(data["settings"]),
        "domains": data["domains"],
        "logs": data["logs"][:100],
        "next_run_time": next_run,
        "server_time": now_str(),
    }


@app.post("/api/domains")
def api_add_domain(req: AddDomainReq, request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    domain = re.sub(r"^https?://", "", req.domain.strip().lower()).split("/")[0]
    try:
        info = query_domain_info(
            domain,
            grace_days=req.grace_days,
            auto_renew_fix=req.auto_renew_fix,
            custom_expiry=req.custom_expiry or None,
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    lc = info["lifecycle"]
    record = {
        "domain": domain,
        "grace_days": req.grace_days,
        "auto_renew_fix": lc["auto_renew_applied"],
        "pseudo_renew_suspected": lc["pseudo_renew_suspected"],
        "custom_expiry": req.custom_expiry or "",
        "notes": req.notes or "",
        "registrar": info.get("registrar") or "-",
        "raw_expiry": lc.get("raw_expiry") or "-",
        "effective_expiry": lc.get("effective_expiry") or "-",
        "statuses": info.get("statuses", []),
        "phase": lc["phase"],
        "phase_label": lc["phase_label"],
        "earliest_drop": lc.get("earliest_drop") or "-",
        "latest_drop": lc.get("latest_drop") or "-",
        "days_to_earliest_drop": lc.get("days_to_earliest_drop"),
        "auction_risk": lc.get("auction_risk", False),
        "last_checked": info["checked_at"],
        "last_status_hash": compute_status_hash(info),
        "added_at": now_str(),
    }

    with store_lock:
        data = load_store()
        data["domains"] = [d for d in data["domains"] if d["domain"] != domain]
        data["domains"].insert(0, record)
        save_store(data)

    append_log("INFO", domain, f"已加入 24/7 监控队列 [{lc['phase_label']}]")
    return {"ok": True, "item": record}


@app.patch("/api/domains/{domain}")
def api_update_domain(domain: str, req: UpdateDomainReq, request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    domain = domain.strip().lower()
    with store_lock:
        data = load_store()
        target = next((d for d in data["domains"] if d["domain"] == domain), None)
        if not target:
            raise HTTPException(status_code=404, detail="未找到该监控域名")
        if req.grace_days is not None:
            target["grace_days"] = req.grace_days
        if req.auto_renew_fix is not None:
            target["auto_renew_fix"] = req.auto_renew_fix
        if req.custom_expiry is not None:
            target["custom_expiry"] = req.custom_expiry
        if req.notes is not None:
            target["notes"] = req.notes
        save_store(data)

    check_single_monitored_domain(target)
    with store_lock:
        data = load_store()
        for i, d in enumerate(data["domains"]):
            if d["domain"] == domain:
                data["domains"][i] = target
                break
        save_store(data)
    return {"ok": True, "item": target}


@app.delete("/api/domains/{domain}")
def api_delete_domain(domain: str, request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    domain = domain.strip().lower()
    with store_lock:
        data = load_store()
        before = len(data["domains"])
        data["domains"] = [d for d in data["domains"] if d["domain"] != domain]
        save_store(data)
    if len(data["domains"]) < before:
        append_log("INFO", domain, "已移出监控列表")
    return {"ok": True}


@app.post("/api/domains/{domain}/check")
def api_check_one(domain: str, request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    domain = domain.strip().lower()
    with store_lock:
        data = load_store()
        target = next((d for d in data["domains"] if d["domain"] == domain), None)
        if not target:
            raise HTTPException(status_code=404, detail="未找到该监控域名")
        item_copy = dict(target)

    res = check_single_monitored_domain(item_copy)
    with store_lock:
        data = load_store()
        for i, d in enumerate(data["domains"]):
            if d["domain"] == domain:
                data["domains"][i] = item_copy
                break
        save_store(data)
    return {"ok": res.get("ok", False), "result": res, "item": item_copy}


@app.post("/api/check-now")
def api_check_all(request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    results = run_scheduled_check()
    return {"ok": True, "checked_count": len(results), "results": results}


@app.post("/api/settings")
def api_save_settings(req: SettingsReq, request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    with store_lock:
        data = load_store()
        data["settings"]["check_interval_minutes"] = req.check_interval_minutes
        data["settings"]["notify"] = merge_notify_secrets(data["settings"].get("notify", {}), req.notify)
        save_store(data)
    reschedule_job(req.check_interval_minutes)
    append_log("INFO", "SYSTEM", f"已更新推送渠道配置，巡检间隔变更为 {req.check_interval_minutes} 分钟")
    return {"ok": True}


@app.post("/api/notify/test")
def api_test_notify(request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    title = "✅ DomainDrop Monitor 推送通道测试"
    content = (
        f"这是一条来自 Docker 后端服务的测试通知。\n"
        f"如果您收到此消息，说明推送通道已正常联通！\n"
        f"服务端时间：{now_str()}"
    )
    results = send_notifications(title, content, {"event": "test"})
    if not results:
        return {"ok": False, "msg": "未启用任何推送渠道，请先勾选开启并保存配置", "results": {}}
    append_log("INFO", "SYSTEM", f"执行测试推送: {json.dumps(results, ensure_ascii=False)}")
    return {"ok": True, "results": results}


@app.delete("/api/logs")
def api_clear_logs(request: Request, x_admin_password: Optional[str] = Header(default=None)):
    require_admin(request, x_admin_password)
    with store_lock:
        data = load_store()
        data["logs"] = []
        save_store(data)
    return {"ok": True}


# 静态前端托管
STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon():
    return FileResponse(str(STATIC_DIR / "favicon.ico"), media_type="image/x-icon")


@app.get("/")
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))
