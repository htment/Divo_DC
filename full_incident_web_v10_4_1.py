#!/usr/bin/env python3
"""ДИВО ДС / Акола — локальная веб-панель 10.4.1. Стандартная библиотека Python 3.9+.
Windows: py -3 full_incident_web_v10_4_1.py [порт] или двойной щелчок по .py,
если файлы Python открываются через Python Launcher / Python.
Linux/macOS: chmod +x full_incident_web_v10_4_1.py   (один раз после скачивания)
Запуск: ./full_incident_web_v10_4_1.py [порт] или python3 full_incident_web_v10_4_1.py
--check-vpn    проверить доступность трёх контуров без входа
--direct       использовать маршруты ОС без системного HTTP-прокси
--open-browser открыть вкладку автоматически (по умолчанию)
--no-browser   не открывать вкладку (например, при работе по SSH)
--self-test    самопроверка без Аколы и запуска браузера
--demo-chat    автономная демонстрация с вымышленными данными (demo / demo)
PD33: при несовпадении имени можно подтвердить сертификат на один сеанс.
Срок действия и цепочка доверия проверяются при каждом подключении.
"""
import argparse
import hashlib
import io
import json
import os
import re
import secrets
import ssl
import socket
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import sys
import tempfile
import threading
import time
import unicodedata
import uuid
import webbrowser
from collections import OrderedDict
from collections.abc import MutableMapping
from copy import deepcopy
from html import escape, unescape
from http.cookiejar import CookieJar, Cookie
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import build_opener, HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request

# Set only if the API timezone for naive SLA deadlines is confirmed (e.g. 'Europe/Moscow').
SLA_NAIVE_TIMEZONE = ''
AUTO_GROUP = ''
AUTO_AGENT = ''
base = 'https://udpsupport.gistech.ru'
PD33 = 'https://divosm.pd33.udp.gtn'
PD33_HOST = urlsplit(PD33).hostname
CONTOURS = (base, 'https://support.gistech.ru', PD33)
DEFAULT_TITLE = 'В системе мониторинга сработал алерт по сервису 1.XXXX () в регионе PDXX.'
DEFAULT_DESCRIPTION = 'В системе мониторинга сработал алерт по сервису 1.XXX () в регионе PDXX.\nПроводится анализ алерта.'
MODEL = '0693eda8-4cde-716d-8000-7b354bb0a9ee'
TASK_TYPE = '066b4a81-9c5f-78f8-8000-cd7aa6b6d2c9'
INITIAL = {
    'FormID': str(uuid.uuid4()),
    'addit': {'custom_addit_inst': '06a1032d-325c-74cc-8000-f27bd2985d7e', 'custom_addit_org': '06a15b7d-2385-7893-8000-ef0dad9af21d'},
    'additional_values': None,
    'address': '069452be-7530-7736-8000-56d29873cbe6',
    'agent': '',
    'beforecreation': True,
    'category': '0693f19b-be5d-76fd-8000-a940b1bcccb0',
    'critically': '066c4a99-560f-7a44-8000-490ecd4739af',
    'customer': '069cbc1c-b9bb-7f17-8000-82f74506423e',
    'description': DEFAULT_DESCRIPTION,
    'external_number': None,
    'filesmessage': None,
    'impact': '066fabff-2c27-7b34-8000-bb5e62b35e01',
    'incident_start_time': None,
    'initiator': '069cbc1c-b9bb-7f17-8000-82f74506423e',
    'ke': None,
    'link': None,
    'major': False,
    'major_incident': None,
    'occurence_time': None,
    'parent': None,
    'planned_recovery_time': None,
    'portal_form': '[]',
    'priority': '066fac05-9492-751d-8000-24819afc9499',
    'request': '069af77f-7f94-776d-8000-ec1c881d5cbf',
    'service': '069ac80a-c91b-7a08-8000-89ffcae1e631',
    'source': '067fcd09-994f-75f3-8000-1ae521f401a5',
    'spam': False,
    'state': '06964b26-6e1d-795c-8000-8d9689c7f5d8',
    'state_model': MODEL,
    'table': 'incident',
    'target_elimination_time': None,
    'task_policy': '069b2837-f044-7ae7-8000-74f919675193',
    'task_type': TASK_TYPE,
    'title': DEFAULT_TITLE,
    'work_group': '069466fc-efbf-7242-8000-f718b42ade9a',
}
DIRECT = ('custom_addit_inst', 'custom_addit_org')

DESCRIPTION_BREAK = re.compile(r"<br[ \t]*/?>", re.I)

def description_text(raw):
    # Treat only explicit line breaks as markup. Preserve literal technical text.
    return DESCRIPTION_BREAK.sub("\n", (raw or "").replace("\r\n","\n").replace("\r","\n"))

def wire(data):
    result = dict(data)
    other = dict(result.pop('addit', {}) or {})
    for key in DIRECT:
        if key in other:
            result[key] = other.pop(key)
    if other:
        result['addit'] = other
    return result

class NoRedirect(HTTPRedirectHandler):

    def redirect_request(self, *args):
        return None

class Failure(Exception):
    pass


class Disconnected(Failure):
    """Transport failure. A pending write may have succeeded."""


def network_opener(direct=False, jar=None, tls=None):
    """Use OS VPN routes. Optional direct mode skips the OS HTTP proxy, not TLS."""
    handlers=[ProxyHandler({} if direct else None),NoRedirect()]
    if jar is not None:handlers.append(HTTPCookieProcessor(jar))
    if tls is not None:handlers.append(tls)
    return build_opener(*handlers)


def network_error_message(error):
    reason=getattr(error,"reason",error)
    if isinstance(reason,ssl.SSLCertVerificationError):
        return "Не удалось проверить сертификат HTTPS. Проверьте доверенный корпоративный сертификат."
    if isinstance(reason,ssl.SSLError):
        return "Ошибка TLS. Проверьте корпоративный VPN и настройки HTTPS."
    if isinstance(reason,socket.gaierror):
        return "DNS не разрешает адрес. Проверьте подключение OpenVPN и корпоративный DNS."
    if isinstance(reason,TimeoutError):
        return "Истекло время ожидания. Проверьте OpenVPN и маршруты до контура."
    if isinstance(reason,ConnectionRefusedError):
        return "Соединение отклонено. Проверьте доступ к контуру и настройки сети."
    return "Нет соединения с контуром. Проверьте OpenVPN, маршруты и системный прокси."


def check_contour(contour,direct=False):
    """A fixed allowlist, HTTPS HEAD only, no credentials, no redirects, no mutations."""
    if contour not in CONTOURS:raise Failure("Неизвестный контур")
    host=urlsplit(contour).hostname
    result={"host":host,"ok":False,"status":"error"}
    try:
        # Exactly the same proxy/TLS policy as the authenticated API; no cookies.
        request=Request(contour+"/",method="HEAD",headers={"Accept":"*/*"})
        try:
            response=network_opener(direct).open(request,timeout=6)
        except HTTPError as error:
            response=error
        with response:
            code=response.code
        result["http"]=code
        if 200<=code<400 or code in (401,405):
            result.update(ok=True,status="reachable",message=f"HTTPS отвечает (HTTP {code}).")
        elif code==403:
            result.update(status="restricted",message="HTTPS отвечает, но доступ запрещён (HTTP 403).")
        elif code==407:
            result.update(message="Прокси требует авторизацию (HTTP 407).")
        else:
            result.update(message=f"HTTPS ответил HTTP {code}; доступ к порталу не подтверждён.")
    except (OSError,URLError,HTTPException) as error:
        reason=getattr(error,"reason",error)
        if contour==PD33 and is_name_mismatch(reason):
            result.update(status="certificate", message="Имя в сертификате не совпадает. Сертификат можно проверить при входе в PD33.")
        else:
            result["message"]=network_error_message(error)
    return result


def check_contours(direct=False):
    # At most three independent, read-only probes; no background scans.
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as pool:
        results=list(pool.map(lambda contour:check_contour(contour,direct),CONTOURS))
    return {"mode":"direct" if direct else "system","contours":results}



def is_name_mismatch(reason):
    return (isinstance(reason,ssl.SSLCertVerificationError)
            and (getattr(reason,"verify_code",None)==62 or "hostname mismatch" in str(reason).lower()))


class PD33NameMismatch(Failure):
    """A strict TLS handshake for the initial PD33 login rejected the DNS name."""


class CertificatePreview(Exception):
    """End a preview handshake before the first HTTP byte is sent."""


class PD33Connection(HTTPSConnection):
    """Authenticate PD33 by the session's exact leaf certificate and a verified chain."""

    def __init__(self, *args, approved_digest, **kwargs):
        super().__init__(*args, **kwargs)
        self.approved_digest = approved_digest

    def connect(self):
        host, port = (self._tunnel_host, self._tunnel_port) if self._tunnel_host else (self.host, self.port)
        if host != PD33_HOST or port != 443 or self._context.verify_mode != ssl.CERT_REQUIRED:
            raise Failure("Подтверждённый сертификат применяется только к PD33 на порту 443.")
        try:
            super().connect()
            der = self.sock.getpeercert(binary_form=True)
            if not der:
                raise Failure("PD33 не предоставил сертификат.")
            actual = hashlib.sha256(der).digest()
            if self.approved_digest is None:
                raise CertificatePreview(actual, self.sock.getpeercert())
            if not secrets.compare_digest(actual, self.approved_digest):
                raise Failure("Сертификат PD33 изменился. Передача остановлена. Проверьте адрес у администратора.")
        except BaseException:
            self.close()
            raise


class PD33Handler(HTTPSHandler):
    def __init__(self, approved_digest):
        if approved_digest is not None and (not isinstance(approved_digest,bytes) or len(approved_digest)!=32):
            raise Failure("Некорректное подтверждение сертификата PD33.")
        context = ssl.create_default_context()
        # PD33Connection performs the identity check on the same socket before HTTP.
        # The CA signature, validity period and server usage remain mandatory.
        context.check_hostname = False
        super().__init__(context=context)
        self.approved_digest = approved_digest

    def https_open(self, req):
        url = urlsplit(req.full_url)
        if url.scheme != "https" or url.netloc != PD33_HOST:
            raise Failure("Этот сертификат можно использовать только для PD33.")
        return self.do_open(PD33Connection, req, context=self._context,
                            approved_digest=self.approved_digest)


def pd33_preview(direct=False):
    # Use the same proxy configuration as login, with no cookies or credentials.
    try:
        with network_opener(direct, tls=PD33Handler(None)).open(PD33 + "/", timeout=15):
            raise Failure("Не удалось получить сведения о сертификате PD33.")
    except CertificatePreview as preview:
        digest, cert = preview.args
        def field(section, key):
            return next((safe(v)[:150] for entry in cert.get(section,()) for k,v in entry if k==key), "")
        names = [safe(v)[:150] for k,v in cert.get("subjectAltName",()) if k=="DNS"]
        return digest, {
            "host": PD33_HOST, "names": ", ".join(names[:5]) or field("subject","commonName") or "—",
            "issuer": field("issuer","commonName") or field("issuer","organizationName") or "—",
            "expiry": safe(cert.get("notAfter","—")), "fingerprint": digest.hex(":").upper()
        }
    except (OSError, URLError, HTTPException) as exc:
        reason = getattr(exc,"reason",exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            raise Failure("PD33 не прошёл проверку цепочки доверия или срока действия сертификата. "
                          + safe(reason.verify_message)) from None
        raise Failure("Не удалось прочитать сертификат PD33. Проверьте подключение к VPN.") from None


class AttachmentFailure(Failure):
    """Stop before publishing a comment when a file was not acknowledged."""


class EditRejected(Failure):
    """The portal explicitly refused an update before accepting the change."""

MAX_FILES = 10
MAX_UPLOAD = 25 * 1024 * 1024

def check_manifest(items):
    if not isinstance(items,list) or len(items)>MAX_FILES:
        raise Failure(f"Можно выбрать до {MAX_FILES} файлов.")
    total, seen = 0, set()
    for entry in items:
        if not isinstance(entry,dict):
            raise Failure("Некорректное описание файла.")
        name, size, digest = (entry.get(k) for k in ("name","size","sha256"))
        if (not isinstance(name,str) or not name.strip() or name in (".","..") or len(name.encode())>255
                or not name.isprintable() or any(ch in name for ch in ('/',chr(92),'"'))
                or type(size) is not int or size < 1 or not isinstance(digest,str)
                or not re.fullmatch("[a-f0-9]{64}",digest)):
            raise Failure("Проверьте имя и размер вложения. Пустые файлы не принимаются.")
        if name.casefold() in seen:
            raise Failure("Выбраны файлы с одинаковым именем.")
        seen.add(name.casefold())
        total += size
    if total > MAX_UPLOAD:
        raise Failure("Общий размер вложений превышает 25 МиБ.")
    return total

class MultipartFile:
    """POST /api/file: one binary part named filename, UTF-8 like browser FormData."""
    def __init__(self, name, content):
        self.name = name
        boundary = "----Divo" + secrets.token_hex(20)
        self.content_type = "multipart/form-data; boundary=" + boundary
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="filename"; filename="{name}"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n')
        self.body = b"".join((head.encode(),content,f"\r\n--{boundary}--\r\n".encode()))


def rows(obj):
    if isinstance(obj, dict):
        for key in ('results', 'data', 'result'):
            if key in obj and isinstance(obj[key], (list, dict)):
                return rows(obj[key])
        return [obj]
    if isinstance(obj, list) and all((isinstance(x, dict) for x in obj)):
        return obj
    raise Failure('Неизвестный формат ответа')

def kind(x):
    t = x.get('sys_type')
    return t.get('id') if isinstance(t, dict) else t

def safe(v):
    return ''.join((c if c.isprintable() else ' ' for c in str(v)))

def ref(v):
    return v.get('id') if isinstance(v, dict) else v

def label(v):
    if isinstance(v, dict):
        return safe(v.get('sys_label') or v.get('name') or v.get('code') or v.get('id') or '')
    return safe(v or '')

def valid(v):
    try:
        return isinstance(v, str) and str(uuid.UUID(v)) == v.lower()
    except ValueError:
        return False
spec = [('title', 'Тема', ''), ('description', 'Описание', ''), ('category', 'Категория', 'task_category'), ('service', 'Услуга', 'service'), ('request', 'Сервисная операция', 'requests'), ('work_group', 'Группа поддержки', 'workgroup'), ('agent', 'Исполнитель', 'agent'), ('priority', 'Приоритет', 'priority'), ('critically', 'Критичность', 'criticality'), ('impact', 'Влияние', 'impact'), ('source', 'Источник', 'sourcedata'), ('address', 'Адрес', 'address'), ('customer', 'Потребитель', 'customer'), ('initiator', 'Инициатор', 'customer'), ('custom_addit_inst', 'Стенд', 'ext_dict_instance'), ('custom_addit_org', 'Организация', 'ext_dict_organisation'), ('task_policy', 'Политика SLA', 'sla_ola_uc'), ('state_model', 'Модель статусов', 'statemodel'), ('state', 'Начальный статус', 'state')]
tables = {k: t for k, n, t in spec}
names = {k: n for k, n, t in spec}
opcols = ['name', 'category', 'service', 'requests_type', 'task_state_model', 'default_support_group', 'default_impact', 'sla']

def normalized(text):
    text = unicodedata.normalize('NFKC', text).casefold().replace('ё', 'е')
    return ' '.join(text.lstrip(' ✓').split())

def natural(text):
    return tuple(((0, len(p.lstrip('0')), p.lstrip('0')) if p.isdecimal() else (1, p) for p in re.findall('\\d+|\\D+', text)))
editable = ('title', 'description', 'work_group', 'agent', 'priority', 'critically', 'impact', 'source', 'address', 'customer', 'initiator')
detail = list(editable) + ['state', 'category', 'service', 'request', 'state_model', 'task_policy']

def links(v):
    if isinstance(v, list):
        return [x for entry in v for x in links(entry)]
    if isinstance(v, dict) and 'results' in v:
        return links(v['results'])
    uid = ref(v)
    if not isinstance(uid, str):
        return []
    try:
        return [(str(uuid.UUID(uid)), v)]
    except ValueError:
        return []
extra_defaults = {'custom_addit_inst': ('Бизнес-область (стенд)', 'ext_dict_instance'), 'custom_addit_org': ('Организация', 'ext_dict_organisation'), 'custom_addit_ext_num': ('Номер во внешней системе', ''), 'external_number': ('Внешний номер (external_number)', '')}

def extra_text(r, k):
    if k not in r:
        return 'не возвращено API'
    v = r[k]
    if isinstance(v, bool):
        return 'Да' if v else 'Нет'
    if isinstance(v, list):
        return ', '.join((label(x) for x in v)) or '—'
    if isinstance(v, (int, float)):
        return str(v)
    return label(v) or '—'

def extra_editable(r):
    return [k for k, (_, link, mode, _) in r.get('_fields', {}).items() if k in r and mode != 'view' and (not isinstance(r[k], list)) and (mode != 'link' or not r[k] or valid(ref(r[k])))]

def value(v):
    v = ref(v)
    return None if v == '' else v

def changes(old, new):
    return {k: value(new[k]) for k in editable + ('state',) + tuple(extra_editable(old)) if k in old and k in new and (value(new[k]) != value(old[k]))}

def group_ids(agentrow):
    gs = agentrow.get('workgroups')
    if isinstance(gs, dict) and 'results' in gs:
        gs = gs['results']
    return [ref(g) for g in gs] if isinstance(gs, list) else []

class TTLCache(MutableMapping):
    """Bounded, monotonic TTL cache. Access is protected by the owning session lock."""
    def __init__(self, limit, ttl):
        self.limit, self.ttl = limit, ttl
        self.data = OrderedDict()

    def __getitem__(self, key):
        expires, value = self.data[key]
        if expires <= time.monotonic():
            del self.data[key]
            raise KeyError(key)
        self.data.move_to_end(key)
        return value

    def __setitem__(self, key, value):
        self.data[key] = (time.monotonic() + self.ttl, value)
        self.data.move_to_end(key)
        while len(self.data) > self.limit:
            self.data.popitem(last=False)

    def __delitem__(self, key):
        del self.data[key]

    def __iter__(self):
        now = time.monotonic()
        for key, (expires, _) in list(self.data.items()):
            if expires <= now:
                self.data.pop(key, None)
        return iter(self.data)

    def __len__(self):
        return sum(1 for _ in self)

    def clear(self):
        self.data.clear()


def atomic_json(path, data):
    """Protect templates from partial writes and concurrent replacement."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as f:
            tmp = Path(f.name)
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


# Striped locks bound memory; different tickets usually proceed independently.
TICKET_LOCKS = tuple(threading.Lock() for _ in range(64))


class Session:
    """One browser page = one independent login, draft, cache and ticket snapshot."""

    def __init__(self,direct=False):
        self.direct = direct
        self.br_id = str(uuid.uuid4())
        self.pending_otp = None
        self.otp_until = self.otp_tries = 0
        self.edited_comments = TTLCache(500,3600)
        self.lock = threading.RLock()
        self.active = 0
        self.last_seen = time.monotonic()
        self.login = self.password = self.token = self.title = ""
        self.base = base
        self.current_customer = None
        self.portal_source = None
        self.jar = CookieJar()
        self.client = network_opener(self.direct,self.jar)
        self.pd33_confirmed = False
        self.STATE = {"at": 0, "table": None, "old": None}
        self.ticket_revision = ""
        self.confirmation = None
        self.write_approval = None
        self.body = deepcopy(INITIAL)
        self.reset_draft()
        self.labels = TTLCache(10000, 600)
        self.RECORDS = TTLCache(12000, 900)
        self.NAMES = TTLCache(2000, 600)
        self.extra_cache = TTLCache(32, 300)
        self.metadata = TTLCache(64, 300)
        self.option_cache = TTLCache(20, 90)
        self.chat_targets = TTLCache(1000, 1800)
        self.edit_snapshots = TTLCache(64, 1800)
        self.EMAILS = TTLCache(20000, 600)
        self.bulk_mail = TTLCache(1, 600)
        self.log_buffer = io.StringIO()

    def log(self, *args, **kwargs):
        # Never change process stdout; concurrent sessions must not mix log messages.
        if self.log_buffer.tell() < 64000:
            print(*args, file=self.log_buffer)

    def close(self):
        self.token = self.password = self.login = ""
        self.pending_otp = None
        self.otp_until = self.otp_tries = 0
        self.edited_comments.clear()
        if self.pd33_confirmed:
            self.client = network_opener(self.direct,self.jar)
            self.pd33_confirmed = False
        self.jar.clear()
        self.STATE = {"at": 0, "table": None, "old": None}
        self.confirmation = None
        self.write_approval = None
        self.body.clear()
        for cache in (self.labels, self.RECORDS, self.NAMES, self.extra_cache,
                      self.metadata, self.option_cache, self.EMAILS, self.bulk_mail,
                      self.chat_targets, self.edit_snapshots):
            cache.clear()
        self.log_buffer = io.StringIO()

    def api(self, path, params=None, body=None, method=None, *, reply_headers=None, if_match=None):
        url = self.base + path + ('?' + urlencode(params) if params else '')
        req = Request(url, method=method, headers={'Accept': 'application/json', 'brId': self.br_id})
        if if_match:
            req.add_header('If-Match', if_match)
        if reply_headers is not None:
            req.add_header("Cache-Control", "no-cache")
        if self.token:
            self.jar.add_cookie_header(req)
            # A browser identifier or CSRF cookie alone does not authenticate a user.
            cookie_names = {x.split("=",1)[0].strip().lower() for x in req.get_header("Cookie","").split(";")}
            if not (cookie_names - {"", "brid", "csrftoken", "refresh", "refresh_token"}) or os.getenv('BEARER') == '1':
                req.add_header('Authorization', 'Bearer ' + self.token)
            if body is not None or method in ('PUT','PATCH','POST','DELETE'):
                req.add_header('Referer', self.base + '/')
                for c in self.jar:
                    if c.name == 'csrftoken':
                        req.add_header('X-CSRFToken', c.value)
        if isinstance(body, MultipartFile):
            req.add_header("Content-Type",body.content_type)
            req.data = body.body
        elif body is not None:
            req.add_header('Content-Type', 'application/json')
            req.data = json.dumps(body, ensure_ascii=False).encode()
        try:
            try:
                resp = self.client.open(req, timeout=30)
            except HTTPError as e:
                resp = e
            with resp:
                raw = resp.read()
                if reply_headers is not None:
                    for header in ("Allow", "ETag", "Accept-Patch"):
                        if header in resp.headers:
                            reply_headers[header] = resp.headers[header]
                if req.get_method() != 'GET' or resp.code >= 400:
                    self.log(req.get_method(), path, 'HTTP', resp.code, resp.headers.get_content_type(), flush=True)
        except (OSError, URLError, HTTPException) as e:
            reason = getattr(e,"reason",e)
            if (self.base == PD33 and path == "/api/token/" and not self.pd33_confirmed
                    and is_name_mismatch(reason)):
                raise PD33NameMismatch("Имя в сертификате не совпадает с адресом PD33.") from None
            exc = Failure if isinstance(reason, ssl.SSLCertVerificationError) else Disconnected
            raise exc(network_error_message(e)) from None
        if resp.code in (408, 429, 500, 502, 503, 504) and (resp.code != 500 or path in ('/api/token/refresh/', '/api/user/me')):
            raise Disconnected(f'Контур временно недоступен (HTTP {resp.code}).')
        if resp.code == 401 and not path.startswith('/api/token/'):
            if getattr(self, '_renewing', False):
                self.token = ''
                raise Failure('Сессия истекла. Войдите заново.')
            self._renewing = True
            try:
                self.refresh_auth()
                if req.get_method() in ('GET', 'OPTIONS') and body is None:
                    return self.api(path, params, method=method, reply_headers=reply_headers, if_match=if_match)
                raise Failure('Сессия обновлена. Запрос не повторён. Проверьте результат.')
            finally:
                self._renewing = False
        if path.startswith('/api/table/messagecenter_message') and method in ('PATCH', 'OPTIONS', 'GET'):
            if resp.code in (401, 403):
                raise EditRejected("Акола отклонила запрос. Проверьте права на этот комментарий и срок сессии.")
            if resp.code in (409, 412):
                raise EditRejected("Комментарий уже изменён. Обновите чат и сверьте текст.")
            if resp.code == 405:
                raise EditRejected("Акола не разрешает этот метод для комментария.")
            if method == 'PATCH' and resp.code in (400, 404, 415, 422):
                raise EditRejected(f"Акола отклонила изменение (HTTP {resp.code}). Проверьте схему и обновите чат.")
            if not raw.strip() and 200 <= resp.code < 300 and method in ("PATCH", "OPTIONS"):
                return {}
        try:
            obj = json.loads(raw)
        except (ValueError, UnicodeError):
            obj = None
        if resp.code not in range(200, 300) or obj is None:
            if path == "/api/file":
                raise Failure(f"Ответ загрузки файла: HTTP {resp.code}.")
            msg = 'Ошибка входа' if not self.token else self.clean(raw.decode('utf8', 'replace'))
            raise Failure(msg or 'Пустой ответ')
        return obj

    def show(self, x):
        self.log('ID =', x.get('id'), '| Номер =', x.get('number_task') or x.get('num'), '| Тип =', kind(x), '| Тема =', x.get('title'))

    def redact(self, s):
        for secret in [self.token, self.password, self.pending_otp] + [c.value for c in self.jar]:
            if secret:
                s = s.replace(secret, '***')
        return s

    def clean(self, s):
        return self.redact(s)[:1200]

    def find(self, attr, val):
        f = {'type': 'operator', 'data': {'attribute': attr, 'operator': '=', 'value': val}}
        obj = self.api('/api/table/task', {'filters': json.dumps(f), 'fields': 'id,number_task,sys_created_on,sys_type,task_type,state,title', 'limit': 10, 'offset': 0})
        if isinstance(obj, dict) and (not isinstance(obj.get('results'), list) or obj.get('error')):
            raise Failure('Неожиданный ответ поиска. ' + self.clean(str(obj)))
        items = rows(obj)
        if any((str(x.get(attr)) != str(val) for x in items)):
            raise Failure('Сервер не подтвердил фильтр')
        if not items and isinstance(obj, dict) and (obj.get('count') not in (None, 0, '0')):
            raise Failure('Проверьте результат поиска')
        for x in items:
            self.show(x)
        return items

    def verify(self, items):
        if len(items) != 1:
            raise Failure('Несколько совпадений. Уточните заявку в Аколе.')
        x = items[0]
        if str(kind(x)).lower() != 'incident' or not x.get('id'):
            raise Failure('Тип incident не подтверждён.')
        self.remember(x.get('number_task'))
        uid = x['id']
        try:
            f = {'type': 'operator', 'data': {'attribute': 'id', 'operator': '=', 'value': uid}}
            data = self.api('/api/table/incident', {'fields': 'id,num,number_task,title,state_model,task_type,state,service,request,work_group', 'filters': json.dumps(f), 'limit': 1})
            for r in rows(data):
                if r.get('id') == uid and r.get('num'):
                    self.remember(r.get('number_task') or x.get('number_task') or r['num'])
                    self.log('Номер инцидента:', r['num'])
                    for key, label, expected in (('state_model', 'Модель', self.body['state_model']), ('task_type', 'Тип заявки', TASK_TYPE), ('state', 'Статус', None), ('service', 'Услуга', self.body['service']), ('request', 'Операция', self.body['request']), ('work_group', 'Группа', self.body['work_group'])):
                        value = r.get(key)
                        ref = value.get('id') if isinstance(value, dict) else value
                        name = value.get('name') or value.get('sys_label') if isinstance(value, dict) else None
                        self.log(label, name or ref or 'не указан')
                        if expected and ref != expected:
                            self.log('Внимание: не подтверждено поле', key, 'ожидалось', expected, 'получено', ref)
                    return
        except Failure as e:
            self.log('Не удалось прочитать num:', e)
        if not x.get('number_task'):
            raise Failure('Тип incident подтверждён, номер пока не получен.')
        self.log('Тип incident подтверждён. Номер заявки:', x['number_task'], 'Отдельный num не получен.')

    def getval(self, d, k):
        return (d['addit'] if k in d['addit'] else d)[k]

    def assign(self, d, k, v):
        (d['addit'] if k in d['addit'] else d)[k] = ref(v)
        if isinstance(v, dict) and ref(v):
            self.labels[tables[k], ref(v)] = label(v)

    def display(self, d, k):
        v = self.getval(d, k)
        if not v:
            return '—'
        if not tables[k]:
            return safe(v)
        key = (tables[k], v)
        if key not in self.labels:
            try:
                self.labels[key] = label(self.one(tables[k], v, [])) or v
            except Failure:
                self.labels[key] = v
        return self.labels[key]

    def fetch(self, table, cols, attr=None, value=None, offset=0, limit=40, rule=None):
        params = dict(fields=','.join(dict.fromkeys(['id'] + cols)), limit=limit, offset=offset, orderBy='id')
        if attr:
            params['filters'] = json.dumps({'type': 'operator', 'data': {'attribute': attr, 'operator': '=', 'value': value}})
        if rule is not None:
            params['filters'] = json.dumps(rule)
        data = self.api('/api/table/' + table, params)
        page = data.get('results') if isinstance(data, dict) else data
        if not isinstance(page, list) or not all((isinstance(r, dict) and r.get('id') for r in page)):
            raise Failure('Не удалось прочитать ' + table)
        return page

    def one(self, table, uid, cols):
        page = self.fetch(table, cols, 'id', uid, limit=1)
        if not page or page[0]['id'] != uid:
            raise Failure('Запись не найдена в ' + table)
        return page[0]

    def seed(self):
        keys = [k for k, n, t in spec if t and (not k.startswith('custom_'))]
        try:
            page = self.fetch('incident', ['num'] + keys, 'num', 'INC0001162', limit=1)
            if page and page[0].get('num') == 'INC0001162':
                for k in keys:
                    v = page[0].get(k)
                    if isinstance(v, dict) and ref(v):
                        self.labels[tables[k], ref(v)] = label(v)
        except Failure:
            pass
        for k, n, t in spec:
            v = self.getval(self.body, k)
            if t and v and (self.labels.get((t, v), v) == v):
                try:
                    self.labels[t, v] = label(self.one(t, v, ['name'] if k not in ('agent', 'address', 'initiator', 'customer', 'custom_addit_inst', 'custom_addit_org') else []))
                except Failure:
                    self.labels[t, v] = v

    def choices(self, k, attr, value, rule=None):
        table = tables[k]
        cols = ['name'] if k not in ('agent', 'customer', 'initiator', 'address', 'custom_addit_inst', 'custom_addit_org') else []
        if k == 'request':
            cols = opcols
        if k == 'category':
            cols += ['active']
        if k == 'agent':
            cols = ['customer', 'workgroups']
        offset = 0
        seen = set()
        while offset < 20000:
            try:
                batch = self.fetch(table, cols, attr, value, offset, rule=rule)
            except Failure:
                if k == 'request' and 'sla' in cols:
                    cols = [c for c in cols if c != 'sla']
                    batch = self.fetch(table, cols, attr, value, offset, rule=rule)
                elif k == 'agent':
                    cols = ['customer']
                    batch = self.fetch(table, cols, 'workgroups', value, offset)
                else:
                    raise
            if not batch:
                return
            before = len(seen)
            for r in batch:
                uid = r['id']
                if uid in seen:
                    continue
                seen.add(uid)
                if not valid(uid):
                    continue
                if k == 'request' and (ref(r.get('requests_type')) != TASK_TYPE or ref(r.get(attr)) != value):
                    continue
                if k == 'category' and r.get('active') is False:
                    continue
                if k == 'agent':
                    groups = r.get('workgroups')
                    if isinstance(groups, list) and value not in [ref(g) for g in groups]:
                        continue
                name = label(r)
                if k == 'agent' and name == uid:
                    name = label(r.get('customer')) or uid
                if k == 'request':
                    name += ' · ' + label(r.get('service'))
                self.labels[table, uid] = name
                yield r
            if len(seen) == before:
                raise Failure('API повторяет страницу. Уточните выбор.')
            offset += len(batch)
            if len(batch) < 40:
                return
            yield None
        raise Failure('Слишком много страниц справочника. Уточните выбор.')

    def apply_operation(self, r):
        if r['id'] == self.body['request'] and all(
            ref(r.get(src)) == self.body[k] for k, src in
            (('category','category'), ('service','service'), ('state_model','task_state_model'))
        ):
            return
        d = deepcopy(self.body)
        if ref(r.get('requests_type')) != TASK_TYPE:
            raise Failure('Операция не относится к инцидентам')
        self.assign(d, 'request', r)
        for key, src in (('category', 'category'), ('service', 'service'), ('state_model', 'task_state_model'), ('work_group', 'default_support_group'), ('impact', 'default_impact'), ('task_policy', 'sla')):
            v = r.get(src)
            if isinstance(v, list):
                v = v[0] if len(v) == 1 else None
            self.assign(d, key, v if valid(ref(v)) else None)
        if not all((d[k] for k in ('category', 'service', 'state_model'))):
            raise Failure('Для операции не определены категория, услуга или статусная модель. Форма сохранена.')
        model = self.one('statemodel', d['state_model'], ['first_state'])
        if not valid(ref(model.get('first_state'))):
            raise Failure('Нет начального статуса. Форма сохранена.')
        self.assign(d, 'state', model['first_state'])
        d['agent'] = ''
        self.log('Предлагаемые значения операции')
        for k in ('category', 'service', 'request', 'state_model', 'state', 'work_group', 'agent', 'impact', 'task_policy'):
            self.log(names[k], self.display(self.body, k), '→', self.display(d, k))
        self.log('Проверьте группу, влияние и SLA.')
        self.body.update(d)

    def last_number(self):
        try:
            s = self.last_path.read_text(encoding='ascii').strip()
        except (OSError, ValueError):
            return ''
        return s if re.fullmatch('[A-Z0-9_-]{1,64}', s) else ''

    def remember(self, num):
        if not isinstance(num, str) or not re.fullmatch('[A-Z0-9_-]{1,64}', num):
            return
        try:
            self.last_path.parent.mkdir(mode=448, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.last_path.parent, mode='w', delete=False) as tmp:
                tmp.write(num + '\n')
            os.replace(tmp.name, self.last_path)
        except OSError as e:
            self.log('Не удалось сохранить номер:', e)

    def transition_fields(self, debug):
        fields = self.meta('statetransitions')
        if debug:
            self.log('Поля statetransitions:')
            for key, f in fields.items():
                self.log(key, safe(f.get('title', '')), f.get('table', ''), f.get('type', ''))

        def identify(candidates, target, words):
            for k in candidates:
                if k in fields and fields[k].get('table') in (target, None, ''):
                    return k
            matches = [k for k, f in fields.items() if f.get('table') == target and (not words or any((w in str(f.get('title', '')).lower() for w in words)))]
            if len(matches) == 1:
                return matches[0]
            raise Failure('Не распознано поле ' + candidates[0] + '. Проверьте метаданные переходов')
        model = identify(('state_model', 'statemodel', 'model', 'task_state_model', 'status_model'), 'statemodel', ())
        src = identify(('state_from', 'from_state', 'source_state', 'start_state', 'state_before', 'initial_state', 'current_state', 'state_from_id'), 'state', ('исходн', 'начальн', 'из статус', 'текущ', 'статус из'))
        dst = identify(('state_to', 'to_state', 'target_state', 'end_state', 'destination_state', 'state_after', 'next_state', 'new_state', 'state_to_id'), 'state', ('конечн', 'целев', 'в статус', 'следующ', 'статус в', 'новый статус'))
        if src == dst:
            raise Failure('Не удалось различить направление перехода.')
        return (model, src, dst, [k for k in ('active', 'is_active', 'enabled', 'disabled', 'available', 'is_available', 'can_execute') if k in fields])

    def transitions(self, row, debug=False):
        from collections import Counter
        model = value(row.get('state_model'))
        state = value(row.get('state'))
        if debug:
            self.log('Модель', model, 'текущий статус', state, label(row.get('state')))
        m, a, b, flags = self.transition_fields(debug)
        if not valid(model) or not valid(state):
            raise Failure('Нужны ID текущего статуса и статусной модели.')
        model, state = (str(uuid.UUID(model)), str(uuid.UUID(state)))
        if debug:
            self.log('Модель / откуда / куда / признаки:', m, a, b, flags)
        allowed = {}
        seen = set()
        stats = Counter()
        variants = Counter()
        samples = []

        def describe(v):
            ids = links(v)
            return ','.join((label(x) or i for i, x in ids)) if ids else 'пусто' if not v else type(v).__name__

        def scan(field, key):
            offset = 0
            pages = set()
            for page in range(100):
                batch = self.fetch('statetransitions', [m, a, b] + flags, field, key, offset, 40)
                if debug:
                    self.log('Фильтр', field, 'offset', offset, 'строк', len(batch))
                if not batch:
                    return
                signature = tuple((item['id'] for item in batch))
                if signature in pages:
                    return
                pages.add(signature)
                for item in batch:
                    if item['id'] in seen:
                        continue
                    seen.add(item['id'])
                    models = dict(links(item.get(m)))
                    sources = dict(links(item.get(a)))
                    targets = dict(links(item.get(b)))
                    if len(samples) < 3:
                        samples.append({k: item.get(k) for k in [m, a, b] + flags})
                    if model not in models:
                        stats['иная модель' if models else 'модель не распознана'] += 1
                        continue
                    stats['в модели'] += 1
                    variants[describe(item.get(a))] += 1
                    if state in targets:
                        stats['входящие'] += 1
                    if state not in sources:
                        continue
                    stats['исходящие'] += 1
                    disabled = any((str(item.get(k)).lower() in (('true', '1') if k == 'disabled' else ('false', '0')) for k in flags))
                    if disabled:
                        stats['отключены'] += 1
                        continue
                    if not targets:
                        stats['цель не распознана'] += 1
                    for uid, target in targets.items():
                        if uid == state or uid in allowed:
                            continue
                        if not isinstance(target, dict) or not (target.get('name') or target.get('sys_label')):
                            target = self.one('state', uid, ['name'])
                        if label(target) not in ('', uid):
                            allowed[uid] = target
                        else:
                            stats['нет названия'] += 1
                if len(batch) == 0:
                    return
                offset += len(batch)
            raise Failure('Слишком много страниц переходов. Нужен фильтр формы.')
        scan(m, model)
        if not allowed:
            try:
                scan(a, state)
            except Failure as e:
                if debug:
                    self.log('Проверка по исходному статусу:', safe(e))
        if debug:
            self.log('Получено строк', len(seen), 'вариантов', len(allowed))
            self.log('Разбор', dict(stats))
            self.log('Исходные статусы', variants.most_common(30))
            if not allowed:
                for sample in samples:
                    self.log('Пример', safe(json.dumps(sample, ensure_ascii=False))[:850])
            for uid, v in sorted(allowed.items(), key=lambda x: natural(normalized(label(x[1])))):
                self.log(uid, label(v))
        if not allowed:
            if not stats['в модели']:
                reason = 'Нет записей с подходящей моделью.'
            elif not stats['исходящие']:
                reason = 'Нет исходящих переходов из этого статуса.'
            else:
                reason = 'Не удалось получить доступные целевые статусы.'
            raise Failure(reason + ' Строк модели: ' + str(stats['в модели']) + ', входящих: ' + str(stats['входящие']) + ', исходящих: ' + str(stats['исходящие']) + ', отключено: ' + str(stats['отключены']) + '. Заявка: ' + row['number_task'])
        return allowed

    def extra_fields(self, table):
        if table in self.extra_cache:
            return self.extra_cache[table]
        try:
            meta = self.meta(table)
        except (Failure, AttributeError):
            meta = {}
        keys = list(extra_defaults)
        for k, f in meta.items():
            if k.startswith('custom_addit_') and k not in keys and re.fullmatch('\\w+', k):
                keys.append(k)
        result = {}
        for k in keys:
            f = meta.get(k, {})
            if not f and k in ('external_number', 'custom_addit_ext_num'):
                other = 'external_number' if k == 'custom_addit_ext_num' else 'custom_addit_ext_num'
                if other in meta:
                    continue
            title, link = extra_defaults.get(k, (k, ''))
            link = f.get('table') or link
            if not re.fullmatch('[a-zA-Z0-9_]*', link):
                continue
            title = safe(f.get('title') or title)
            typ = f.get('type', 'ForeignKey' if link else 'CharField')
            if typ in ('ManyToOneRel', 'ManyToManyRel'):
                continue
            mode = 'view'
            if f.get('editable', k in extra_defaults) is True:
                if typ == 'ForeignKey' and link:
                    mode = 'link'
                elif typ in ('CharField', 'TextField', 'StringField', 'URLField') and (not f.get('choices')):
                    mode = 'text'
            result[k] = (title, link, mode, f.get('max_length'))
        self.extra_cache[table] = result
        return result

    def attach_extras(self, table, r):
        fields = self.extra_fields(table)
        if not fields:
            return

        def load(cols):
            if not cols:
                return
            try:
                data = self.one(table, r['id'], cols)
            except Failure:
                if len(cols) > 1 and any((k in extra_defaults for k in cols)):
                    half = len(cols) // 2
                    load(cols[:half])
                    load(cols[half:])
                return
            nested = data.get('addit')
            if isinstance(nested, str):
                try:
                    nested = json.loads(nested)
                except ValueError:
                    nested = {}
            for k in cols:
                if k in data and data[k] is not None:
                    r[k] = data[k]
                elif isinstance(nested, dict) and k in nested:
                    r[k] = nested[k]
                elif k in data:
                    r[k] = data[k]
        keys = list(fields)
        load([k for k in keys if k in extra_defaults])
        rest = [k for k in keys if k not in extra_defaults]
        for i in range(0, len(rest), 20):
            load(rest[i:i + 20])
        if any((k not in r and k.startswith('custom_') for k in fields if k in extra_defaults)):
            try:
                raw = self.one(table, r['id'], ['addit']).get('addit')
                if isinstance(raw, str):
                    raw = json.loads(raw)
                if isinstance(raw, dict):
                    for k in fields:
                        if k in raw and k not in r:
                            r[k] = raw[k]
            except (Failure, ValueError):
                pass
        r['_fields'] = fields
        for k, (title, link, mode, limit) in fields.items():
            if k not in r:
                continue
            v = r[k]
            if link and valid(ref(v)) and (label(v) == ref(v)):
                try:
                    r[k] = self.one(link, ref(v), [])
                except Failure:
                    pass

    def ticket(self, number):
        number = number.strip().upper()
        if not re.fullmatch('[A-Z0-9_-]{1,64}', number):
            raise Failure('Проверьте номер заявки')
        found = self.find('number_task', number)
        if len(found) != 1 or not valid(found[0].get('id')):
            raise Failure('Не удалось однозначно определить заявку по номеру')
        item = found[0]
        table = 'incident' if kind(item) == 'incident' else 'task'
        uid = item['id']
        for cols in (detail + ['sys_version', 'sys_updated_on'], detail, list(editable) + ['state', 'state_model'], ['title', 'description', 'state', 'state_model', 'agent', 'work_group'], ['title', 'description', 'state', 'agent', 'work_group']):
            try:
                record = self.one(table, uid, ['number_task'] + cols)
                if record.get('number_task') != number:
                    raise Failure('Номер записи не совпал')
                self.attach_extras(table, record)
                self.remember(number)
                return (table, record)
            except Failure:
                if 'state_model' not in cols:
                    raise

    def show_ticket(self, r):
        self.log('\nЗаявка', r['number_task'], '  ID', r['id'])
        for k in detail:
            if k not in r:
                continue
            text = label(r[k]) or '—'
            if k == 'description':
                text = '\n'.join((safe(x) for x in description_text(r[k]).splitlines())) or '—'
            self.log(f"{(names[k] if k != 'state' else 'Статус'):22} {text}")
        if r.get('_fields'):
            self.log('\nДополнительные поля')
            for k, (title, link, mode, limit) in r['_fields'].items():
                if k in r or k in extra_defaults:
                    self.log(f'{title:32} {extra_text(r, k)}')
        if r.get('sys_updated_on'):
            self.log('Обновлено', safe(r['sys_updated_on']))

    def diff(self, old, new):
        patch = changes(old, new)
        if not patch:
            self.log('Нет изменений')
        for k in patch:

            def fmt(v):
                if k == 'description':
                    return description_text(v)
                if k in ('title', 'description') or (k in old.get('_fields', {}) and old['_fields'][k][2] == 'text'):
                    return json.dumps(v, ensure_ascii=False)
                return label(v) + ' [' + str(ref(v)) + ']' if ref(v) else '—'
            self.log('Статус' if k == 'state' else old.get('_fields', {}).get(k, (names.get(k, k),))[0], fmt(old[k]), '→', fmt(new[k]))
        return patch

    def member(self, group, agent):
        if not valid(group) or not valid(agent):
            return False
        try:
            if group in group_ids(self.one('agent', agent, ['workgroups'])):
                return True
        except Failure:
            pass
        try:
            gs = self.one('workgroup', group, ['agents']).get('agents')
            if isinstance(gs, dict):
                gs = gs.get('results')
            if isinstance(gs, list) and agent in [ref(a) for a in gs]:
                return True
        except Failure:
            pass
        return False

    def compare_extra(self, actual, expected):
        ok = True
        for k in DIRECT:
            if k not in expected:
                continue
            current = value(actual.get(k))
            match = k in actual and current == value(expected[k])
            ok = ok and match
            self.log(extra_defaults[k][0], '✓' if match else 'НЕ ПОДТВЕРЖДЕНО', '| ожидалось', label(expected[k]) or '—', '| прочитано', extra_text(actual, k), '| ID', current or '—')
        return ok

    def created_extras(self, x):
        try:
            actual = {'id': x['id']}
            self.attach_extras('incident', actual)
            if not self.compare_extra(actual, self.body['addit']):
                self.log('Инцидент уже создан. Проверьте дополнительные поля в режиме «Открыть заявку». Повторного создания нет.')
        except Failure as e:
            self.log('Не удалось проверить дополнительные поля:', safe(e))

    def commit(self, table, old, new):
        patch = self.diff(old, new)
        if not patch:
            return False
        if not all((k in old for k in ('work_group', 'agent'))) and ('work_group' in patch or 'agent' in patch):
            raise Failure('Нет данных назначения')
        if 'work_group' in patch or 'agent' in patch:
            g, a = (value(new['work_group']), value(new['agent']))
            if a and (not self.member(g, a)):
                raise Failure('Акола не подтвердила принадлежность исполнителя группе. Запись отменена.')
            if not valid(g):
                raise Failure('Не выбрана группа')
            patch.update(work_group=g, agent=a)
        table2, latest = self.ticket(old['number_task'])
        if table2 != table or latest['id'] != old['id'] or any((k not in latest or value(latest[k]) != value(old.get(k)) for k in list(patch) + [x for x in ('sys_version', 'sys_updated_on', 'state', 'state_model', 'request') if x in old])):
            conflicts = [k for k in list(patch) + ['sys_version', 'sys_updated_on', 'state', 'state_model', 'request'] if k in old and (k not in latest or value(latest[k]) != value(old[k]))]
            raise Failure('Сохранение остановлено до PATCH. Изменились поля: ' + ', '.join(conflicts or ['ID']) + '. Откройте заявку заново.')
        if 'state' in patch and patch['state'] not in self.transitions(latest):
            raise Failure('Переход больше не доступен. Откройте заявку заново.')
        path = '/api/table/' + table + '/' + old['id']
        try:
            payload = {k: v for k, v in patch.items() if not k.startswith('custom_addit_')}
            custom = {k: v for k, v in patch.items() if k.startswith('custom_addit_')}
            if custom:
                payload['addit'] = custom
            payload = wire(payload)
            if any((k in patch for k in DIRECT)):
                self.log('Поля PATCH:', {k: payload[k] for k in DIRECT if k in payload})
            result = self.api(path, body=payload, method='PATCH')
            if any((k in patch for k in DIRECT)) and isinstance(result, dict):
                self.log('Ответ PATCH:', self.clean(str({k: result[k] for k in ('Status', 'id', 'error', 'message') if k in result})))
            if isinstance(result, dict) and (result.get('error') or result.get('Status') == 'Error'):
                self.log('Ответ API:', safe(self.clean(str(result.get('error') or result.get('Status')))))
        except Failure as e:
            self.log('Ответ PATCH:', safe(e))
        try:
            actual = {}
            for delay in (0, 2, 4) if any((k in patch for k in DIRECT)) else (0, 2):
                time.sleep(delay)
                actual = self.one(table, old['id'], ['number_task'] + [k for k in patch if k not in old.get('_fields', {})])
                if any((k in old.get('_fields', {}) for k in patch)):
                    self.attach_extras(table, actual)
                if actual.get('number_task') == old['number_task'] and all((k in actual and value(actual[k]) == v for k, v in patch.items())):
                    self.log('Изменения подтверждены чтением', old['number_task'])
                    self.compare_extra(actual, patch)
                    self.show_ticket(actual)
                    return True
        except Failure as e:
            self.log('Проверка:', safe(e))
        self.compare_extra(actual, patch)
        raise Failure('Результат PATCH не подтверждён. Проверьте заявку по номеру. Автоповтора нет.')

    def choose_pair(self, d, automatic=True):
        if not automatic:
            raise Failure('Используйте выбор в браузере')
        if automatic:
            group = AUTO_GROUP
            if not group:
                op = ref(d.get('request'))
                if not valid(op):
                    raise Failure('Не найдена сервисная операция. Выберите группу вручную.')
                group = ref(self.one('requests', op, ['default_support_group']).get('default_support_group'))
            if not valid(group):
                raise Failure('Нет группы по умолчанию. Выберите её вручную.')
            g = self.one('workgroup', group, ['name'])
            if AUTO_AGENT:
                if not valid(AUTO_AGENT):
                    raise Failure('Проверьте AUTO_AGENT')
                a = self.one('agent', AUTO_AGENT, ['customer', 'workgroups'])
            else:
                me_rule = {'type': 'operator', 'data': {'attribute': 'customer.user', 'operator': 'me', 'value': ''}}
                mine = self.fetch('agent', ['customer', 'workgroups'], rule=me_rule, limit=2)
                if len(mine) != 1:
                    raise Failure('Не удалось определить текущего исполнителя. Выберите его из списка.')
                a = mine[0]
            if not self.member(group, a['id']):
                raise Failure('Не подтверждено членство в группе. Выберите пару вручную.')
        d.update(work_group=g, agent=a)

    def submit(self):
        self.log('Поиск:', self.title, flush=True)
        items = self.find('title', self.title)
        if items:
            if len(items) == 1:
                self.remember(items[0].get('number_task'))
            self.log('Найдена существующая запись. Отправка пропущена.')
            return self.verify(items)
        path = '/api/table/incident'
        method = 'PUT'
        locks = Path.home() / '.akola-sent'
        locks.mkdir(mode=448, exist_ok=True)
        marker = locks / hashlib.sha256((self.base + '|' + self.login + '|' + self.title).encode()).hexdigest()
        try:
            marker.touch(mode=384, exist_ok=False)
        except FileExistsError:
            raise Failure('Уже была попытка отправки с такой темой. Проверьте существующую заявку в Аколе. Метка: ' + str(marker))
        self.log('Одна попытка:', method, path, flush=True)
        ident = None
        try:
            result = self.api(path, body=wire(self.body), method=method)
            self.log('Ответ:', self.clean(json.dumps(result, ensure_ascii=False)))
            if isinstance(result, str):
                ident = result
            else:
                entries = rows(result)
                if len(entries) == 1:
                    ident = entries[0].get('id')
        except Failure as e:
            self.log('Ответ не подтверждает создание:', e)
        for delay in (0, 2, 5):
            time.sleep(delay)
            if isinstance(ident, str) and re.fullmatch('[a-fA-F0-9-]{36}', ident):
                try:
                    match = self.find('id', ident)
                    if match and match[0].get('title') == self.title:
                        self.verify(match)
                        self.created_extras(match[0])
                        return match[0]
                except Failure as e:
                    self.log('Поиск по ID:', e)
            match = self.find('title', self.title)
            if match:
                self.verify(match)
                return self.created_extras(match[0])
        raise Failure('Создание не подтверждено. Проверьте тему в Аколе. Повторной отправки не было.')

    def _accept_auth(self, r):
        if not isinstance(r, dict) or not isinstance(r.get('access'), str) or not r['access']:
            raise Failure('Токен доступа не получен')
        self.token, self.STATE['at'] = r['access'], time.monotonic()

    def auth(self):
        self.token = ''
        self.jar.clear()
        host = urlsplit(self.base).hostname
        self.jar.set_cookie(Cookie(0, "brId", self.br_id, None, False, host, False,
                                   False, "/api", True, True, None, True, None, None, {}, False))
        r = self.api('/api/token/', body={'username': self.login, 'password': self.password})
        self.password = ''
        if isinstance(r, dict) and isinstance(r.get('ephemeral_token'), str) and r['ephemeral_token']:
            self.pending_otp = r['ephemeral_token']
            self.otp_until = time.monotonic() + 300
            self.otp_tries = 0
            return False
        self._accept_auth(r)
        return True

    def confirm_auth(self, d):
        if not self.pending_otp or time.monotonic() >= self.otp_until or self.otp_tries >= 5:
            self.pending_otp = None
            raise Failure('Подтверждение входа истекло. Войдите заново.')
        code = d.get('code')
        if not isinstance(code, str) or not re.fullmatch(r'[0-9A-Za-z-]{4,32}', code):
            raise Failure('Введите код подтверждения')
        self.otp_tries += 1
        try:
            r = self.api('/api/token/confirm/', body={'ephemeral_token': self.pending_otp, 'code': code})
            self._accept_auth(r)
        except Failure:
            if self.otp_tries >= 5:
                self.pending_otp = None
                raise Failure("Не удалось подтвердить код за пять попыток. Войдите заново.") from None
            raise Failure("Не удалось подтвердить код. Проверьте его или войдите заново.") from None
        self.pending_otp = None
        try:
            return self.finish_login()
        except Exception:
            self.token = ''
            raise

    def refresh_auth(self):
        # Refresh before a request, never retry a potentially completed write.
        try:
            r = self.api('/api/token/refresh/', method='POST')
            self._accept_auth(r)
        except Disconnected:
            self.STATE['at'] = time.monotonic() - 241
            raise
        except Failure:
            self.token = ''
            raise Failure('Не удалось обновить сессию. Войдите заново.') from None

    def finish_login(self):
        self.current_customer = self.resolve_customer()
        self.portal_source = self.resolve_portal_source()
        self.reset_draft()
        h = hashlib.sha256
        self.folder = Path.home() / '.akola-templates' / h((self.base + self.login).encode()).hexdigest()[:12]
        self.last_path = Path.home() / '.akola' / (h((self.base + '|' + self.login).encode()).hexdigest()[:16] + '.last')
        self.seed()
        return self.draft_result(queue_key=self.folder.name, last=self.last_number(), message="" if self.current_customer else "Не удалось однозначно определить потребителя текущего пользователя. Выберите потребителя и инициатора вручную.")

    def resolve_customer(self):
        # The existing API uses operator me for the authenticated account.
        try:
            rule = {'type': 'operator', 'data': {'attribute': 'user', 'operator': 'me', 'value': ''}}
            page = self.fetch('customer', ['user'], rule=rule, limit=2)
            if len(page) == 1 and valid(page[0]['id']):
                return page[0]['id']
            if len(page) > 1:
                return None
        except Failure:
            pass
        try:
            rule = {'type': 'operator', 'data': {'attribute': 'customer.user', 'operator': 'me', 'value': ''}}
            page = self.fetch('agent', ['customer'], rule=rule, limit=2)
            if len(page) == 1 and valid(ref(page[0].get('customer'))):
                return ref(page[0]['customer'])
        except Failure:
            pass
        return None

    def resolve_portal_source(self):
        # Resolve the actual directory record in the selected environment.
        try:
            matches = [r for r in self.every('sourcedata', ['name'])
                       if valid(r['id']) and normalized(label(r)) == 'портал']
            if len(matches) == 1:
                self.labels['sourcedata', matches[0]['id']] = label(matches[0])
                return matches[0]['id']
        except Failure as e:
            self.log('Источник Портал не найден:', e)
        self.log('Не удалось однозначно определить источник Портал. Выберите источник вручную.')
        return None

    def reset_draft(self):
        self.body.clear()
        self.body.update(deepcopy(INITIAL), FormID=str(uuid.uuid4()),
                         customer=self.current_customer, initiator=self.current_customer,
                         source=self.portal_source)

    def draft_view(self):
        b = self.body
        return [{'k': k, 'name': n, 'ref': bool(t), 'v': self.getval(b, k) or '', 'text': self.with_mail(k, self.getval(b, k), self.display(b, k))} for k, n, t in spec]

    @staticmethod
    def notification_hosts(title):
        """Use the first complete, non-nested pair of parentheses in the saved title."""
        if not isinstance(title, str):
            return ""
        _, opening, tail = title.partition("(")
        if not opening:
            return ""
        hosts, closing, _ = tail.partition(")")
        if not closing or "(" in hosts:
            return ""
        return hosts.strip()

    def notification_view(self, r):
        """Use only the current saved ticket. Missing links remain blank, not UUIDs."""
        def readable(k):
            raw = r.get(k)
            if raw is None and isinstance(r.get("addit"), dict):
                raw = r["addit"].get(k)
            text = label(raw)
            if valid(text):
                try:
                    text = self.shown(k, text)
                except Failure:
                    text = ""
            return "" if not text or valid(text) or text in ("—", "не возвращено API") else text
        uid, number = r.get("id"), r.get("number_task")
        if self.base not in CONTOURS or not valid(uid) or not isinstance(number, str):
            raise Failure("Не подтверждён открытый тикет")
        # A unique explicit GTOPS reference can be prefilled; otherwise let the user provide it.
        candidates = set(re.findall(r"(?i)\bGTOPS-[0-9]+\b",
            " ".join(str(r.get(k) or "") for k in ("title", "description", "external_number", "custom_addit_ext_num"))))
        keys = {x.upper() for x in candidates}
        return {"title": label(r.get("title")), "hosts": self.notification_hosts(label(r.get("title"))),
                "region": readable("custom_addit_inst"),
                "service": readable("service"), "department": readable("custom_addit_org"),
                "gtops": next(iter(keys)) if len(keys) == 1 else "",
                "inc_url": self.base + "/portal/Divo2_0/TaskList/Task_NEW?" + urlencode({"id": uid}),
                "number": number}

    def ticket_view(self):
        r = dict(self.STATE['old'])
        if 'description' in r:
            r['description'] = description_text(r['description'])
        out = []
        for k in editable:
            if k in r:
                ref = bool(tables[k])
                display_text = (r[k] if k == 'description' else label(r[k])) or '—'
                if k == 'priority' and valid(display_text):
                    display_text = self.shown(k, display_text)
                out.append({'k': k, 'name': names[k], 'ref': ref, 'v': value(r[k]) or '', 'text': self.with_mail(k, value(r[k]), display_text)})
        for k in ('category', 'service', 'request', 'state_model', 'task_policy'):
            if k in r:
                out.append({'k': k, 'name': names[k], 'ref': True, 'ro': True, 'v': value(r[k]) or '', 'text': label(r[k]) or '—'})
        ok = extra_editable(r)
        for k, (title, link, mode, _) in r.get('_fields', {}).items():
            if k in r:
                out.append({'k': k, 'name': title, 'ref': mode == 'link', 'ro': k not in ok, 'v': value(r[k]) if not isinstance(r[k], list) else '', 'text': extra_text(r, k)})
        status = label(r.get('state'))
        if valid(status):
            status = self.shown('state', status)
        return {'number': r['number_task'], 'id': r['id'], 'revision': self.ticket_revision,
                'state': status, 'fields': out, 'template_keys': self.template_keys(), 'notification': self.notification_view(r),
                'sla_metrics': self.ticket_sla(r['id'],status)}

    def meta(self, table):
        if not re.fullmatch(r"[a-zA-Z0-9_]+", table):
            raise Failure("Недопустимая таблица")
        if table not in self.metadata:
            doc = self.api('/api/table/' + table, method='OPTIONS')
            if not isinstance(doc, dict):
                raise Failure("Метаданные не возвращены")
            self.metadata[table] = {f['name']: f for f in doc.get('fields', [])
                                    if isinstance(f, dict) and f.get('name')}
        return self.metadata[table]

    def every(self, table, cols):
        off, seen = 0, set()
        while off < 20000:
            page = self.fetch(table, cols, offset=off, limit=200)
            if not page:
                return
            fresh = [r for r in page if r['id'] not in seen]
            if not fresh:
                raise Failure("API повторяет страницу " + table)
            seen.update(r['id'] for r in fresh)
            yield from fresh
            off += len(page)

    def emails(self):
        """Bulk fallback only for large person lists, not for rendering a single field."""
        if 'all' not in self.bulk_mail:
            link, col = self.mail_schema()
            if not col:
                return {}
            users = {r['id']: r[col] for r in self.every(link, [col]) if r.get(col)}
            found = {}
            for r in self.every('customer', ['user']):
                mail = users.get(ref(r.get('user')))
                if mail:
                    found[r['id']] = str(mail)
            self.bulk_mail['all'] = found
        return self.bulk_mail['all']

    def mail_schema(self):
        link = self.meta('customer').get('user', {}).get('table') or 'user'
        if not isinstance(link, str):
            raise Failure("Некорректная таблица пользователя")
        fields = self.meta(link)
        col = next((n for n in fields if 'mail' in n.lower()), None)
        return link, col

    def mail_for_customer(self, cust):
        if not valid(cust):
            return ""
        if cust in self.EMAILS:
            return self.EMAILS[cust]
        bulk = self.bulk_mail.get('all', {})
        if cust in bulk:
            return bulk[cust]
        link, col = self.mail_schema()
        mail = ""
        if col:
            user = self.one('customer', cust, ['user']).get('user')
            if isinstance(user, dict) and user.get(col):
                mail = user[col]
            elif valid(ref(user)):
                mail = self.one(link, ref(user), [col]).get(col) or ""
        self.EMAILS[cust] = str(mail)
        return self.EMAILS[cust]

    def with_mail(self, k, uid, text):
        if k not in ('agent', 'customer', 'initiator') or not uid:
            return text
        try:
            cust = uid
            if k == 'agent':
                agent = self.RECORDS.get(('agent', uid))
                if agent is None or 'customer' not in agent:
                    agent = self.one('agent', uid, ['customer'])
                    self.RECORDS['agent', uid] = agent
                cust = ref(agent.get('customer'))
            mail = self.mail_for_customer(cust)
            return f'{text} <{mail}>' if mail else text
        except Failure as e:
            self.log('Почта не загружена:', e)
            return text

    def options(self, k, mode, by):
        r = self.STATE['old'] if mode == 'edit' else None
        extra = r and r.get('_fields', {}).get(k)
        if mode == 'edit' and (k not in (editable + tuple(extra_editable(r))) or k not in r):
            raise Failure("Поле недоступно")
        if mode == 'create' and k in ('state', 'state_model'):
            raise Failure("Статус определяется операцией")
        table = extra[1] if extra else tables.get(k)
        if not table:
            raise Failure("Поле не является справочником")
        attr = value = None
        if k == 'agent':
            attr, value = 'workgroups.id', by
            if not valid(by):
                raise Failure('Сначала выберите группу')
        if k == 'request':
            if by not in (None, 'category', 'service'):
                raise Failure("Некорректный фильтр операции")
            attr = by or 'service'
            value = self.body[attr]
        cache_key = (table, k, attr, value)
        cached = self.option_cache.get(cache_key)
        if cached is not None and all((table, o['id']) in self.RECORDS for o in cached):
            return deepcopy(cached)
        if extra:
            def pages():
                off = 0
                while off < 2000:
                    page = self.fetch(table, [], offset=off)
                    yield from page
                    if len(page) < 40:
                        return
                    off += len(page)
            source = pages()
        else:
            source = self.choices(k, attr, value)
        out, seen = [], set()
        for item in source:
            if item is None or not valid(item['id']) or item['id'] in seen:
                continue
            seen.add(item['id'])
            self.RECORDS[table, item['id']] = item
            text = self.labels.get((table, item['id'])) or label(item)
            out.append({'id': item['id'], 'text': text})
            if len(out) >= 2000:
                self.log("Список ограничен первыми 2000 значениями API.")
                break
        if k in ('agent', 'customer', 'initiator'):
            bulk = {}
            if len(out) > 24:
                try:
                    bulk = self.emails()
                except Failure as e:
                    self.log("Массовая загрузка почты недоступна:", e)
            for o in out:
                if len(out) <= 24:
                    o['text'] = self.with_mail(k, o['id'], o['text'])
                else:
                    uid = ref(self.RECORDS[table, o['id']].get('customer')) if k == 'agent' else o['id']
                    if bulk.get(uid):
                        o['text'] += f" <{bulk[uid]}>"
        out.sort(key=lambda o: natural(normalized(o['text'])))
        self.option_cache[cache_key] = deepcopy(out)
        return out

    def build_new(self, patch):
        old = self.STATE['old']
        new = deepcopy(old)
        for k, v in patch.items():
            extra = old.get('_fields', {}).get(k)
            if k not in old or (k not in editable and k not in extra_editable(old)):
                raise Failure('Поле недоступно: ' + k)
            table = extra[1] if extra else tables[k]
            if not isinstance(v, str):
                raise Failure("Некорректное значение поля " + k)
            if table and v:
                if not valid(v):
                    raise Failure("Некорректный UUID")
                record = self.RECORDS.get((table, v))
                if record is None:
                    raise Failure("Справочник устарел. Выберите значение заново.")
                new[k] = record
            elif table:
                new[k] = None
            else:
                if k == 'description':
                    v = description_text(v)
                    if v == description_text(old[k]):
                        continue
                    br = DESCRIPTION_BREAK.search(old[k] or '')
                    if br:
                        v = v.replace('\n', br.group())
                limit = extra[3] if extra and isinstance(extra[3], int) else 100000
                if len(v) > limit:
                    raise Failure("Превышена длина поля " + k)
                new[k] = v
        return new

    def shown(self, field, v):
        key = field.removesuffix('_id')
        table = 'state' if key == 'state' else tables.get(key)
        if v in (None, ''):
            return '—'
        if not table or not valid(v):
            return str(v)
        if (table, v) not in self.NAMES:
            try:
                item = self.one(table, v, [])
                self.NAMES[table, v] = self.with_mail(key, v, self.labels.get((table, v)) or label(item))
            except Failure:
                self.NAMES[table, v] = v
        return self.NAMES[table, v]

    def history(self, offset):
        r, table = (self.STATE['old'], self.STATE['table'] + '_history')
        cols = ('obj_id', 'sys_created_on', 'sys_updated_by', 'new', 'old', 'field', 'reason')
        data = self.api('/api/table/' + table, body={'fields': [{'name': c} for c in cols], 'limit': 20, 'offset': offset, 'orderBy': '-sys_created_on', 'filters': {'type': 'operator', 'data': {'attribute': 'obj_id', 'operator': '=', 'value': r['id']}}})
        rows = data.get('results')
        if not isinstance(rows, list) or any((x.get('obj_id') != r['id'] for x in rows)):
            raise Failure('Неожиданный ответ ' + table)
        out = []
        for x in rows:
            f = str(x.get('field') or '')
            key = f.removesuffix('_id')
            out.append({'at': x.get('sys_created_on'), 'by': str(x.get('sys_updated_by') or ''), 'field': 'Статус' if key == 'state' else names.get(key, f), 'old': self.shown(f, x.get('old')), 'new': self.shown(f, x.get('new')), 'reason': str(x.get('reason') or '')})
        return out

    # Confirmed from the captured portal traffic: two PUTs, same FormID.
    # OpenAPI declares GET only for comment items. Verify PATCH on demand, per record.
    def comment_capabilities(self, task_id):
        denied = {"actor": None, "create": False, "edit": False}
        try:
            if not self.token or not valid(task_id) or self.base not in CONTOURS:
                raise Failure("Сначала войдите и откройте заявку")
            schema = self.meta("messagecenter_message_simple")
            field = schema.get("author", {})
            message = schema.get("messages",{})
            editable = not (message.get("editable") is False or message.get("read_only") or message.get("readOnly"))
            target = field.get("table")
            if target not in ("agent", "customer", "user"):
                raise Failure("Не подтверждена таблица автора комментария")
            rule = {"type": "operator", "data": {"attribute": "customer.user", "operator": "me", "value": ""}}
            mine = self.fetch("agent", ["customer"], rule=rule, limit=2)
            if len(mine) != 1 or not valid(mine[0].get("id")):
                raise Failure("Текущий сотрудник не определён однозначно")
            customer = ref(mine[0].get("customer"))
            if not valid(customer) or customer != self.current_customer:
                raise Failure("Не подтверждена связь сотрудника с текущим пользователем")
            actor = {"agent": mine[0]["id"], "customer": customer}.get(target)
            if target == "user":
                actor = ref(self.one("customer", customer, ["user"]).get("user"))
            if not valid(actor):
                raise Failure("Не подтверждён UUID автора")
            # "edit" enables the prepare step. It never grants write permission.
            return {"actor": actor, "create": True, "edit": editable}
        except Failure:
            return {**denied, "reason": "Не удалось подтвердить автора-сотрудника и схему записи комментариев в этом контуре."}

    @staticmethod
    def comment_plain(value):
        # Strip tags before decoding entities so literal user input is preserved.
        text = re.sub(r"(?i)<br\s*/?>|</(?:p|div|li)>", "\n", str(value or ""))
        return unescape(re.sub(r"<[^>]+>", "", text)).replace("\r\n", "\n").replace("\r", "\n").strip()

    @staticmethod
    def comment_visibility(row):
        direct = row.get("extint")
        nested = row.get("messagecenter_message_simple")
        nested = nested.get("extint") if isinstance(nested, dict) else None
        if type(direct) is bool and type(nested) is bool and direct != nested:
            return None
        return direct if type(direct) is bool else nested if type(nested) is bool else None

    def comment_lookup(self, task_id, message_id):
        """Read only, strictly scoped to task and returned ID / simple-message FK."""
        fields = [{"name": n} for n in ("id", "task", "messages")]
        fields.append({"name": "messagecenter_message_simple", "fields": [{"name": "id"}, {"name": "extint"}]})
        fields.append({"name": "author", "fields": [{"name": "id"}]})
        for delay in (0, 1, 2):
            if delay:
                time.sleep(delay)
            offset, seen = 0, set()
            while offset < 1000:
                query = {"fields": fields, "filters": {"type": "operator", "data": {
                        "attribute": "task", "operator": "=", "value": task_id}},
                    "limit": 50, "offset": offset, "orderBy": "-sys_created_on"}
                direct = [{"name": n} for n in ("id", "task", "messages", "extint", "messagecenter_message_simple")]
                direct.append({"name": "author", "fields": [{"name": "id"}]})
                try:
                    data = self.api("/api/table/messagecenter_message", body=query)
                except Failure:
                    if not self.token:
                        raise
                    data = self.api("/api/table/messagecenter_message", body={**query, "fields": direct})
                candidate = data.get("results") if isinstance(data, dict) else None
                if isinstance(candidate, list) and any(isinstance(x, dict) and
                        (x.get("id") == message_id or ref(x.get("messagecenter_message_simple")) == message_id)
                        and type(x.get("extint")) is not bool
                        and (not isinstance(x.get("messagecenter_message_simple"), dict) or
                             type(x["messagecenter_message_simple"].get("extint")) is not bool)
                        for x in candidate):
                    data = self.api("/api/table/messagecenter_message", body={**query, "fields": direct})
                page = data.get("results") if isinstance(data, dict) else None
                if not isinstance(page, list) or any(not isinstance(x, dict) or
                        ref(x.get("task")) != task_id or not valid(x.get("id")) for x in page):
                    raise Failure("Ответ чата не совпал с заявкой")
                for row in page:
                    if row["id"] in seen:
                        raise Failure("API повторяет записи чата")
                    seen.add(row["id"])
                found = [x for x in page if x["id"] == message_id or
                         ref(x.get("messagecenter_message_simple")) == message_id]
                if len(found) > 1:
                    raise Failure("Неоднозначный ID комментария")
                if found:
                    x = found[0]
                    return {"id": message_id, "task_id": ref(x.get("task")),
                            "author_id": ref(x.get("author")),
                            "text": self.comment_plain(x.get("messages")),
                            "extint": self.comment_visibility(x), "editable": False}
                if len(page) < 50:
                    break
                offset += len(page)
        raise Failure("Созданный комментарий не найден в чате")

    def comment_create_remote(self, task_id, text, request_id, extint, actor):
        def confirmed(result):
            if (not isinstance(result, dict) or result.get("Status") != "Ok"
                    or not valid(result.get("id"))):
                raise Failure("API не вернул Status Ok и UUID")
            return result["id"]
        # request_id is a per-attempt UUID, shared across both observed PUTs.
        container = confirmed(self.api("/api/table/filesmessage", method="PUT",
            body={"task": task_id, "filesmessage": None, "FormID": request_id}))
        html = "<p>" + escape(text).replace("\n", "<br>") + "</p>"
        return confirmed(self.api("/api/table/messagecenter_message_simple", method="PUT",
            body={"task": task_id, "agent": True, "author": actor,
                  "extint": extint, "filemes": container, "messages": html,
                  "messagecenter": None, "FormID": request_id}))

    @staticmethod
    def patch_available(doc, headers):
        """Use a server-declared method, not just an editable field or a CORS header."""
        doc = doc if isinstance(doc, dict) else {}
        if doc.get("error") or str(doc.get("Status", "")).lower() == "error":
            raise EditRejected("Акола отклонила проверку доступных действий.")
        actions = doc.get("actions") or {}
        patch = actions.get("PATCH") if isinstance(actions, dict) else None
        allow = {name.strip().upper() for name in headers.get("Allow", "").split(",") if name.strip()}
        if (allow and "PATCH" not in allow) or (not allow and not isinstance(patch, dict)):
            return False
        media = headers.get("Accept-Patch", "")
        if media and not any(x.split(";")[0].strip().lower() in
                ("application/json", "*/*") for x in media.split(",")):
            return False
        fields = doc.get("fields") or []
        if isinstance(fields, list):
            fields = {f.get("name"): f for f in fields if isinstance(f, dict) and isinstance(f.get("name"), str)}
        if isinstance(patch, dict) and patch and "messages" not in patch:
            return False
        for source in (fields, patch):
            if isinstance(source, dict):
                field = source.get("messages")
                if isinstance(field, dict) and (field.get("read_only") or field.get("readOnly")
                                                or field.get("editable") is False):
                    raise EditRejected("Поле текста этого комментария доступно только для чтения.")
        return True

    def comment_route(self, target):
        # Both resource names are defined by OpenAPI. Only check the selected item.
        # A denial, a validation error or a failed PATCH never triggers an alternate write.
        for table, ident in (("messagecenter_message_simple", target["simple"]),
                             ("messagecenter_message", target["parent"])):
            path = f"/api/table/{table}/{ident}"
            headers = {}
            doc = self.api(path, method="OPTIONS", reply_headers=headers)
            if self.patch_available(doc, headers):
                return path
        raise Failure("Акола не объявила PATCH для этого комментария. Изменения не отправлены.")

    def edit_record(self, target, path):
        """Load a single simple message, also verifying its parent if that is the edit route."""
        simple_path = "/api/table/messagecenter_message_simple/" + target["simple"]
        fields = "id,task,author,messages,sys_version,sys_updated_on"
        def read(url, extra, expected_id):
            headers = {}
            obj = self.api(url, params={"fields": fields + extra}, method="GET", reply_headers=headers)
            row = obj.get("result", obj) if isinstance(obj, dict) else None
            if (not isinstance(row, dict) or row.get("id") != expected_id
                    or ref(row.get("task")) != target["task"] or not valid(ref(row.get("author")))
                    or not isinstance(row.get("messages"), str)):
                raise Failure("Не удалось подтвердить текст, автора или заявку комментария.")
            etag = headers.get("ETag", "")
            return row, etag if re.fullmatch(r'"[!#-~]*"', etag) else None

        simple, etag = read(simple_path, ",extint,messagecenter_message_ptr", target["simple"])
        parent = ref(simple.get("messagecenter_message_ptr"))
        if parent != target["parent"] and not (parent is None and target["simple"] == target["parent"]):
            raise Failure("Не удалось подтвердить связь с исходным сообщением.")
        author = ref(simple["author"])
        if (simple.get("editable") is False or simple.get("can_edit") is False):
            raise EditRejected("Редактирование этого комментария недоступно.")
        if type(simple.get("extint")) is not bool:
            raise Failure("Видимость комментария не подтверждена.")
        raw = simple["messages"]
        # Never flatten embedded images, links, tables or other rich content.
        if re.search(r"<[!/?a-zA-Z]", re.sub(r"(?i)</?(?:p|div)\s*>|<br\s*/?>", "", raw)):
            raise Failure("В комментарии есть сложное форматирование или вложенный объект. Используйте редактор ДИВО ДС.")
        selected = simple
        if path != simple_path:
            selected, etag = read(path, "", target["parent"])
            if ref(selected["author"]) != author or selected["messages"] != raw:
                raise Failure("Данные сообщения и его родительской записи расходятся.")
        return {"author": author, "extint": simple["extint"], "text": self.comment_plain(raw),
                "raw": raw, "etag": etag, "version": selected.get("sys_version"),
                "updated": selected.get("sys_updated_on"), "simple_version": simple.get("sys_version")}

    def prepare_comment(self, task_id, parent_id):
        caps = self.comment_access(task_id)
        if not caps["edit"] or not valid(parent_id):
            raise Failure(caps["reason"] or "Редактирование недоступно.")
        target = self.chat_targets.get((task_id, parent_id))
        if not target:
            raise Failure("Обновите чат и снова выберите комментарий.")
        path = self.comment_route(target)
        current = self.edit_record(target, path)
        if (current["text"] != target["text"]
                or (target["author"] and target["author"] != current["author"])
                or (target["extint"] is not None and target["extint"] is not current["extint"])):
            raise Failure("Сообщение изменилось после загрузки. Обновите чат.")
        if not current["text"] or len(current["text"]) > 5000:
            raise Failure("Редактор поддерживает текст от 1 до 5000 символов.")
        token = secrets.token_urlsafe(24)
        self.edit_snapshots[token] = (target, path, current, caps["actor"])
        return {"editing":{"id":parent_id, "text":current["text"], "revision":token,
                           "extint":current["extint"], "foreign":current["author"] != caps["actor"],
                           "by":target["by"], "at":target["at"]}}

    def check_edit(self, task_id, message_id, revision, actor, data):
        snapshot = self.edit_snapshots.get(revision) if isinstance(revision, str) else None
        if not snapshot or not valid(message_id):
            raise Failure("Снова откройте комментарий для редактирования.")
        target, path, before, editor = snapshot
        if target["task"] != task_id or target["parent"] != message_id or editor != actor:
            raise Failure("Не совпадают заявка, комментарий или текущий пользователь.")
        if before["author"] != actor and data.get("confirm_foreign") is not True:
            raise Failure("Подтвердите правку комментария другого автора.")
        if data.get("extint") is not before["extint"]:
            raise Failure("Менять видимость при исправлении текста нельзя.")
        if self.comment_route(target) != path or self.edit_record(target, path) != before:
            raise Failure("Комментарий изменился. Обновите чат и сверьте текст перед новой правкой.")
        return snapshot

    def comment_edit_remote(self, snapshot, text):
        target, path, before, _ = snapshot
        # The portal determines rights, including edits to another author's messages.
        # Send only the text. Do not impersonate the author or touch visibility or files.
        html = "<p>" + escape(text).replace("\n", "<br>") + "</p>"
        result = self.api(path, method="PATCH", body={"messages":html}, if_match=before["etag"])
        if isinstance(result, dict) and (result.get("error") or str(result.get("Status", "")).lower() == "error"):
            raise EditRejected("Акола отклонила правку. Проверьте права на изменение сообщения.")
        try:
            after = self.edit_record(target, path)
        except EditRejected as exc:
            # A failed GET after an accepted write is not a rejected PATCH.
            raise Failure("Не удалось повторно прочитать запись после изменения.") from exc
        if (after["text"] != text or after["author"] != before["author"]
                or after["extint"] is not before["extint"]):
            raise Failure("Не удалось подтвердить изменение повторным чтением.")

    def comment_access(self, task_id):
        caps = self.comment_capabilities(task_id)
        actor = caps.get("actor")
        verified = valid(actor)
        return {"actor": actor if verified else None,
                "create": verified and caps.get("create") is True,
                "edit": verified and caps.get("edit") is True,
                "reason": str(caps.get("reason") or "")}

    def checked_comment(self, task_id, message_id, actor):
        if not valid(message_id):
            raise Failure("Некорректный ID комментария")
        row = self.comment_lookup(task_id, message_id)
        if (not isinstance(row, dict) or row.get("id") != message_id
                or row.get("task_id") != task_id or row.get("author_id") != actor):
            raise Failure("Комментарий не принадлежит текущему пользователю или заявке")
        return row

    def comment_write(self, mode, d):
        task_id = self.STATE["old"]["id"]
        text = d.get("text")
        request_id = d.get("request_id")
        extint = d.get("extint")
        if not isinstance(text, str) or not text.strip() or len(text) > 5000 or "\x00" in text:
            raise Failure("Введите от 1 до 5000 символов")
        text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
        if mode == "create" and type(extint) is not bool:
            raise Failure("Выберите видимость комментария")
        if not valid(request_id):
            raise Failure("Некорректный идентификатор отправки")
        message_id = d.get("message_id") if mode == "edit" else None
        revision = d.get("message_revision") if mode == "edit" else None
        # The same operation must be checked and executed under a task lock.
        lock = TICKET_LOCKS[hash(task_id) % len(TICKET_LOCKS)]
        with lock:
            caps = self.comment_access(task_id)
            if not caps["create" if mode == "create" else "edit"]:
                raise Failure(caps["reason"] or "Нет подтверждённых прав на запись комментария")
            actor = caps["actor"]
            if mode == "create":
                fresh = self.one(self.STATE["table"], task_id, ["number_task"])
                if fresh.get("number_task") != self.STATE["old"].get("number_task"):
                    raise Failure("Заявка не подтверждена повторным чтением")
            if mode == "edit":
                snapshot = self.check_edit(task_id, message_id, revision, actor, d)
                if snapshot[2]["text"] == text:
                    return {"message": "Текст не изменился", "comment_id": message_id}
            # Persist hashed request IDs and uncertain content fingerprints.
            # No credentials or comment text are written to the marker files.
            root = Path.home() / ".akola-comment-sent"
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            scope = [self.base, self.login, actor, task_id]
            digest = lambda parts: hashlib.sha256(json.dumps(parts, ensure_ascii=False,
                                                              separators=(",", ":")).encode()).hexdigest()
            request_marker = root / ("request-" + digest(scope + [request_id]))
            content_marker = root / ("pending-" + digest(scope + [mode, message_id, text]))
            if request_marker.exists() or content_marker.exists():
                raise Failure("Запрос уже выполнялся или результат неизвестен. Обновите чат; повторной отправки нет.")
            # Atomically claim the content first (also across local processes).
            try:
                content_marker.touch(mode=0o600, exist_ok=False)
                try:
                    request_marker.touch(mode=0o600, exist_ok=False)
                except FileExistsError:
                    content_marker.unlink(missing_ok=True)
                    raise
            except FileExistsError:
                raise Failure("Повторная отправка заблокирована")
            except OSError:
                raise Failure("Не удалось сохранить защитную метку. Запись не выполнялась.")
            try:
                if mode == "create":
                    if d.get("_uploads"):
                        files = self.upload_files("FormID", request_id, d["_uploads"])
                        if files.get("warning"):
                            raise AttachmentFailure(files["warning"] + " Комментарий не отправлен. "
                                "Чтобы продолжить, обновите выбор вложений и подтвердите отправку заново.")
                    message_id = self.comment_create_remote(task_id, text, request_id, extint, actor)
                    actual = self.checked_comment(task_id, message_id, actor)
                    if actual.get("text") != text or actual.get("extint") is not extint:
                        raise Failure("Текст или видимость не подтверждены повторным чтением")
                else:
                    self.comment_edit_remote(snapshot, text)
                    self.edit_snapshots.pop(revision, None)
                    self.edited_comments[task_id,message_id]=True
            except AttachmentFailure:
                # Only a temporary upload was attempted. No message PUT occurred.
                # Keep the attempt ID blocked, but allow a corrected selection
                # with a fresh form ID and the same comment text.
                content_marker.unlink(missing_ok=True)
                raise
            except EditRejected:
                if mode == "edit":
                    content_marker.unlink(missing_ok=True)
                    request_marker.unlink(missing_ok=True)
                raise
            except Exception:
                # Any uncertain result keeps both markers; no automatic retry.
                raise Failure("Результат записи комментария не подтверждён. Текст сохранён в форме; обновите чат. Автоповтора нет.") from None
            try:
                content_marker.unlink()
            except OSError:
                self.log("Защитная метка сохранена; повтор такой записи заблокирован.")
            msg = "Комментарий подтверждён чтением"
            if mode == "create" and d.get("_uploads"):
                msg += f'. Акола приняла файлов для формы: {len(files["uploaded"])}. Проверьте привязку в ДИВО ДС.'
            return {"comment_id":message_id,"message":msg}

    def comment_metadata(self):
        """Read-only diagnostic: expose schema names/types, never record contents or credentials."""
        fields = self.meta("messagecenter_message")
        keep = ("name", "type", "table", "editable", "required", "read_only", "max_length")
        try:
            simple = self.meta("messagecenter_message_simple")
        except Failure:
            simple = {}
        return {"table": "messagecenter_message",
                "write_schema": [{k: f[k] for k in keep if k in f and
                                  isinstance(f[k], (str, bool, int, type(None)))} for f in simple.values()],
                "fields": [{k: f[k] for k in keep if k in f and
                            isinstance(f[k], (str, bool, int, type(None)))} for f in fields.values()],
                "note": "При открытии редактора проверяется OPTIONS записи. Права на изменение проверяет Акола."}

    def chat(self, offset, caps=None):
        uid = self.STATE['old']['id']
        author = {"name":"author", "fields":[{"name":k} for k in ("id", "first_name", "fio", "last_name")]}
        fields = [author] + [{"name":k} for k in ("sys_created_on", "messages", "task")]
        query = {"filters":{"type":"operator", "data":{"attribute":"task", "operator":"=", "value":uid}},
                 "limit":20, "offset":offset, "orderBy":"-sys_created_on"}
        # Older installations may expose only the common parent fields.
        nested_data = None
        simple = {"name":"messagecenter_message_simple","fields":[{"name":"id"},{"name":"extint"}]}
        for extra in (("id",simple,"sys_updated_on"), ("id",simple),
                      ("id", "extint", "messagecenter_message_simple", "sys_updated_on"),
                      ("id", "messagecenter_message_simple", "sys_updated_on"), ("id", "extint"), ()):
            try:
                request_fields=fields+[{"name":k} if isinstance(k,str) else k for k in extra]
                if not extra:
                    request_fields=[{"name":"author","fields":author["fields"][1:]}]+fields[1:]
                data = self.api("/api/table/messagecenter_message", body={**query,"fields":request_fields})
                if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                    raise Failure("Неверный формат ответа чата")
                if simple in extra and any(self.comment_visibility(x) is None for x in data["results"] if isinstance(x,dict)):
                    nested_data=data
                    continue
                break
            except Failure:
                if not self.token:raise
                if not extra:
                    if nested_data is None:raise
                    data=nested_data
        rows = data.get('results')
        if not isinstance(rows, list) or any(not isinstance(x, dict) or ref(x.get('task')) != uid for x in rows):
            raise Failure('Ответ чата не совпал с заявкой')
        if not offset:
            self.chat_targets.clear()
        out = []
        caps = caps if caps is not None else self.comment_access(uid)
        for x in rows:
            a = x.get('author')
            if isinstance(a, dict):
                a = a.get('fio') or ' '.join(filter(None, (a.get('last_name'), a.get('first_name')))) or a.get('sys_label')
            text = self.comment_plain(x.get("messages"))
            entry = {"at":x.get("sys_created_on"), "by":str(a or ""),
                     "text":text or "(без текста, возможно вложение)", "can_edit":False,
                     "edited": bool(x.get("sys_updated_on") and x["sys_updated_on"] != x.get("sys_created_on")),
                     "extint":self.comment_visibility(x)}
            parent = x.get("id")
            simple = ref(x.get("messagecenter_message_simple")) or parent
            if valid(parent) and (uid,parent) in self.edited_comments:
                entry["edited"]=True
            if (caps["edit"] and text and valid(parent) and valid(simple) and x.get("editable") is not False
                    and x.get("can_edit") is not False and not (type(x.get("extint")) is bool and entry["extint"] is None)):

                self.chat_targets[uid, parent] = {
                    "task":uid, "parent":parent, "simple":simple, "author":ref(x.get("author")),
                    "extint":entry["extint"], "text":text, "at":entry["at"], "by":entry["by"]}
                entry.update(id=parent, can_edit=True)
            out.append(entry)
        return out

    QUEUE_FIELDS = ("id", "number_task", "title", "state", "priority", "task_type",
                    "work_group", "agent", "initiator", "customer", "sys_created_on", "sys_updated_on")
    QUEUE_FILTERS = {"state": "state", "task_type": "tasktype", "work_group": "workgroup", "priority": "priority"}
    EXPLORER_TABLES = frozenset({"task", "incident", "requests", "statemodel", "statetransitions",
                                 "tasktype", "task_category", "sourcedata", "state", "priority",
                                 "impact", "criticality", "service", "workgroup", "sla_ola_uc",
                                 "ext_dict_instance", "ext_dict_organisation", "address"})
    @staticmethod
    def rule(attribute, value, operator="="):
        return {"type": "operator", "data": {"attribute": attribute, "operator": operator, "value": value}}

    def read_page(self, table, fields, offset=0, limit=30, rule=None, order=None):
        body = {"fields": [{"name": f} for f in fields], "offset": offset, "limit": limit}
        if rule is not None:
            body["filters"] = rule
        if order:
            body["orderBy"] = order
        result = self.api("/api/table/" + table, body=body, method="POST")
        page = result.get("results") if isinstance(result, dict) else None
        if (not isinstance(page, list) or len(page) > limit or any(
                not isinstance(r, dict) or not valid(r.get("id")) for r in page)):
            raise Failure("Некорректная страница API")
        if len({r["id"] for r in page}) != len(page):
            raise Failure("API вернул дубли записей")
        count = result.get("count")
        return page, (count if type(count) is int and count >= 0 else None)

    PAGE_SIZE = 30

    def list_page(self, table, fields, offset=0, rule=None, order=None, validate=None):
        """Acola may return count for this page rather than for the whole query."""
        size=self.PAGE_SIZE
        page,count=self.read_page(table,fields,offset,size,rule,order)
        if validate is not None:validate(page)
        returned=len(page)
        next_offset=offset+returned
        has_next=False
        note=""
        if returned==size:
            if next_offset>100000:
                note="Достигнут предел просмотра; уточните фильтры."
            else:
                try:
                    # Do not let count==30 prevent navigation. Read only one more record.
                    peek,_=self.read_page(table,fields,next_offset,1,rule,order)
                    if validate is not None:validate(peek)
                    if peek and peek[0]["id"] in {row["id"] for row in page}:
                        note="API повторил запись при проверке следующей страницы. Обновите список."
                    else:
                        has_next=bool(peek)
                except Failure:
                    if not self.token:raise
                    # A failed lookahead does not discard the current page; allow explicit next.
                    has_next=True
                    note="Не удалось проверить следующую страницу. Можно попробовать перейти."
        # Only a successfully observed end supports a total derived from offset.
        total=None
        if not has_next and not note and (returned or offset==0):
            total=next_offset
        return page,{"offset":offset,"next":has_next,"count":total,
                     "returned":returned,"paging_note":note}

    @staticmethod
    def read_offset(d):
        offset = d.get("offset", 0)
        if type(offset) is not int or not 0 <= offset <= 100000:
            raise Failure("Недопустимое смещение")
        return offset

    @staticmethod
    def sla_deadline_ms(value, tzname=""):
        if not isinstance(value, str) or not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", value):
            return None
        try:
            date = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if date.tzinfo is None:
                zone = tzname or SLA_NAIVE_TIMEZONE
                if not zone:
                    return None
                if re.fullmatch(r"[+-]\d{2}:\d{2}", zone):
                    sign = -1 if zone[0] == "-" else 1
                    date = date.replace(tzinfo=timezone(sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))))
                elif zone.upper() in ("UTC","Z"):
                    date = date.replace(tzinfo=timezone.utc)
                else:
                    date = date.replace(tzinfo=ZoneInfo(zone))
            if not 2000 <= date.year <= 2100:
                return None
            return round(date.timestamp()*1000)
        except (ValueError, OverflowError, OSError, ZoneInfoNotFoundError):
            return None

    @staticmethod
    def sla_seconds(value, unit):
        if type(value) in (int,float) and unit in ("seconds","minutes","hours","milliseconds"):
            result = value * {"seconds":1,"minutes":60,"hours":3600,"milliseconds":0.001}[unit]
            return round(result) if -315360000 <= result <= 315360000 else None
        if unit == "duration" and isinstance(value, str):
            # Standard explicit duration: [-][days ]HH:MM:SS, no guessed numerical units.
            m = re.fullmatch(r"(-)?(?:(\d{1,6})\s+(?:days?[,]?\s+)?)?(\d{1,5}):([0-5]\d):([0-5]\d)(?:\.\d+)?", value.strip())
            if m:
                result = (int(m[2] or 0)*86400 + int(m[3])*3600 + int(m[4])*60 + int(m[5])) * (-1 if m[1] else 1)
                return result if abs(result) <= 315360000 else None
        return None

    # Confirmed by the portal's Network/Payload and Preview:
    # table_obj_id = task UUID; time_manager_type.name = "Выполнение"; active is_true.
    RESOLUTION_FIELDS = ("duration_plan","planned_end_time","state","duration_fact",
                         "end_time","working_time_before","working_time_after","percent",
                         "is_breached","start_time","id","table_obj_id","sys_created_on")

    def resolution_timer(self,row):
        """Map the actual timer, not the incident policy or reaction timer."""
        out={"mode":"unknown","source":"timemanagerinstance"}
        planned=row.get("planned_end_time")
        completed=row.get("end_time")
        if self.sla_deadline_ms(planned) is not None:out["planned_at"]=planned
        if self.sla_deadline_ms(completed) is not None:out["completed_at"]=completed
        target=self.sla_seconds(row.get("duration_plan"),"seconds")
        used=self.sla_seconds(row.get("working_time_before"),"seconds")
        remaining=self.sla_seconds(row.get("working_time_after"),"seconds")
        fact=self.sla_seconds(row.get("duration_fact"),"seconds")
        if target is not None and target>=0:out["target_seconds"]=target
        if used is not None and used>=0:out["used_seconds"]=used
        percent=row.get("percent")
        if type(percent) in (int,float) and 0<=percent<=100:out["percent"]=percent
        breached=row.get("is_breached")
        if type(breached) is bool:out["late"]=breached
        state=ref(row.get("state"))
        if state=="done":
            out["mode"]="done"
            if fact is not None and fact>=0:out["elapsed_seconds"]=fact
        elif state=="in_progress" and not out.get("completed_at"):
            if remaining is not None:
                out.update(mode="remaining",seconds=remaining,field="working_time_after")
            elif breached is True:
                out["mode"]="breached"
            # No wall-clock fallback: a business calendar may pause the countdown.
        return out

    def resolution_timers(self,ids):
        """Read only visible / verified tickets, in one bounded request per page."""
        ids=sorted(set(ids))
        if not ids:return {}
        if len(ids)>30 or any(not valid(uid) for uid in ids):
            raise Failure("Недопустимый набор тикетов SLA")
        ticket_rules=[self.rule("table_obj_id",uid) for uid in ids]
        selector=ticket_rules[0] if len(ids)==1 else {"type":"or","data":ticket_rules}
        filters={"type":"and","data":[selector,self.rule("time_manager_type.name","Выполнение"),
                                      self.rule("active","","is_true")]}
        fields=[{"name":f} for f in self.RESOLUTION_FIELDS]
        fields.insert(-1,{"name":"time_manager","fields":[{"name":"id"},{"name":"name"}]})
        limit=1 if len(ids)==1 else len(ids)*2
        try:
            # Browser uses orderBy="" and limit=1 for a single ticket.
            response=self.api("/api/table/timemanagerinstance",body={
                "orderBy":"","limit":limit,"fields":fields,"filters":filters},method="POST")
            rows=response.get("results") if isinstance(response,dict) else None
            count=response.get("count") if isinstance(response,dict) else None
            if (not isinstance(rows,list) or len(rows)>limit or type(count) is not int
                or count!=len(rows)):
                raise Failure("Неполный ответ таймеров SLA")
            requested=set(ids)
            by_id={}
            ambiguous=set()
            seen=set()
            for row in rows:
                if not isinstance(row,dict) or not valid(row.get("id")):
                    raise Failure("Некорректная запись SLA")
                uid=ref(row.get("table_obj_id"))
                if not isinstance(uid,str) or uid not in requested or row["id"] in seen:
                    raise Failure("API не подтвердил привязку SLA к тикету")
                seen.add(row["id"])
                # If backend returns additional discriminator fields, verify them too.
                if ("active" in row and row["active"] is not True) or (
                    "time_manager_type" in row and label(row["time_manager_type"])!="Выполнение"):
                    raise Failure("API вернул неактивный или другой тип таймера")
                if uid in by_id:ambiguous.add(uid)
                by_id[uid]=self.resolution_timer(row)
            for uid in ambiguous:by_id.pop(uid,None)
            return by_id
        except Failure:
            if not self.token:raise
            self.log("SLA: не удалось подтвердить таймеры выполнения. Значения не подставлены.")
            return {}

    def ticket_sla(self,uid,state):
        timer=self.resolution_timers([uid]).get(uid,{"mode":"unknown"}) if self.token and valid(uid) else {"mode":"unknown"}
        return {"resolution":timer}

    def queue_sla_diagnostics(self):
        return {"schema":{"timemanagerinstance":{"source":"Network: подтверждённый таймер решения",
            "fields":list(self.RESOLUTION_FIELDS),"filters":{"table_obj_id":"UUID тикета","time_manager_type.name":"Выполнение","active":True}}}}

    def profile(self):
        data = self.api("/api/user/me")
        if not isinstance(data, dict):
            raise Failure("Профиль не получен")
        profile = {"login": self.login, "contour": self.base}
        for key in ("id", "username", "fio", "first_name", "last_name", "email", "sys_label"):
            if isinstance(data.get(key), str):
                profile[key] = data[key]
        return {"profile": profile}

    def explorer(self, d):
        table = d.get("table")
        if not isinstance(table, str) or table not in self.EXPLORER_TABLES:
            raise Failure("Таблица не входит в разрешённый список просмотра")
        # Schema projection only; never export credentials or arbitrary sensitive columns.
        schema = self.meta(table)
        safe_fields = {"id", "name", "title", "number_task", "num", "code", "active", "state",
                       "priority", "task_type", "service", "category", "work_group", "sys_created_on", "sys_updated_on"}
        available = sorted(safe_fields & (set(schema) | {"id"}))
        info = [{"name": f, "type": str(schema.get(f, {}).get("type") or ""),
                 "table": str(schema.get(f, {}).get("table") or "")} for f in available]
        if d.get("schema_only") is True:
            return {"schema": info}
        requested = d.get("fields")
        if (not isinstance(requested, list) or not requested or len(requested) > 12 or
            any(not isinstance(f, str) or f not in available for f in requested)):
            raise Failure("Выберите поля из разрешённой схемы")
        fields = list(dict.fromkeys(["id"] + requested))
        offset = self.read_offset(d)
        page, paging = self.list_page(table,fields,offset,order="id")
        clean = [{f: ({"id": ref(r[f]), "label": label(r[f])} if isinstance(r.get(f), dict) else
                      r.get(f) if isinstance(r.get(f), (str, bool, int, float, type(None))) else None)
                  for f in fields} for r in page]
        return {"schema":info,"rows":clean,"fields":fields,**paging}

    def queue_catalog(self):
        """Resolve the current user's scope and visible directories in this session only."""
        cached = self.option_cache.get("queue")
        if cached is not None:
            return cached
        actor, groups, warnings = "", set(), []
        for columns in (["customer","workgroups"], ["customer"]):
            try:
                mine = self.fetch("agent", columns, limit=2, rule=self.rule("customer.user","","me"))
            except Failure:
                if not self.token:
                    raise
                continue
            if (len(mine) == 1 and valid(mine[0].get("id")) and self.current_customer
                    and ref(mine[0].get("customer")) == self.current_customer):
                actor = mine[0]["id"]
                groups = {g for g in group_ids(mine[0]) if valid(g)}
            break
        if not actor:
            warnings.append("Исполнитель не определён. Очередь «Назначено мне» недоступна.")
        elif not groups:
            warnings.append("API не вернул группы текущего исполнителя.")
        catalog = {}
        for k in ("work_group", "state", "priority", "task_type"):
            names_by_id = {}
            try:
                for row in self.every(self.QUEUE_FILTERS[k], ["name"]):
                    if valid(row["id"]):
                        names_by_id[row["id"]] = label(row)
            except Failure:
                if not self.token:
                    raise
                warnings.append("Справочник «" + names.get(k,"Тип заявки") + "» получен не полностью.")
            if k == "work_group":
                for g in groups:
                    names_by_id.setdefault(g, self.labels.get(("workgroup",g)) or g)
            catalog[k] = [{"id":uid,"name":text} for uid,text in sorted(
                names_by_id.items(), key=lambda item: natural(normalized(item[1])))]
        result = dict(options=catalog, groups=sorted(groups), actor=actor, warnings=warnings)
        self.option_cache["queue"] = result
        return result

    QUEUE_COLUMNS = frozenset({"number","title","task_type","state","priority","sla","external",
                               "work_group","agent","created","updated","initiator","customer"})
    NUMBER_TABLES = ("incident","servicerequest","changerequest","problem","task")

    @staticmethod
    def queue_external_value(row):
        """None means unavailable, an empty string means the API returned an empty field."""
        extra=row.get("addit")
        if isinstance(extra,str):
            try:
                extra=json.loads(extra)
            except ValueError:
                extra=None
        known=False
        for key in ("custom_addit_ext_num","external_number"):
            for record in (row,extra):
                if not isinstance(record,dict) or key not in record:
                    continue
                value=record[key]
                if value is None or type(value) in (str,int):
                    known=True
                    text=safe(value).strip() if value is not None else ""
                    if text and text not in ("—","-"):
                        return text
        return "" if known else None

    def queue_number_table(self, row, item):
        # The task envelope inherits the ID of the corresponding type-specific object.
        name=re.sub(r"[^a-z]","",str(kind(row) or "").lower().split(".")[-1])
        if name in self.NUMBER_TABLES and name!="task":
            return name
        type_name=normalized(item.get("task_type",""))
        if "инцидент" in type_name or item["number"].upper().startswith("INC") or ref(row.get("task_type"))==TASK_TYPE:
            return "incident"
        if "обслуживан" in type_name or type_name=="service request":return "servicerequest"
        if "изменен" in type_name or type_name=="change request":return "changerequest"
        if "проблем" in type_name or type_name=="problem":return "problem"
        return "task"

    def queue_numbers(self, page, items):
        """Fetch current numbers in batches scoped to the visible page. Never cache their values."""
        rows_by_id={r["id"]:r for r in page}
        pending={}
        for item in items:
            row=rows_by_id[item["id"]]
            item["external"]=self.queue_external_value(row)
            if item["external"]:continue
            table=self.queue_number_table(row,item)
            if table!="task" and "custom_addit_ext_num" not in row:
                # An empty generic alias does not prove that the typed record is empty.
                item["external"]=None
            pending.setdefault(table,{})[item["id"]]=item
        for table, wanted in pending.items():
            keys=["custom_addit_ext_num"]
            if table in ("incident","task"):
                keys.append("external_number")
            rules=[self.rule("id",uid) for uid in wanted]
            rule=rules[0] if len(rules)==1 else {"type":"or","data":rules}
            # Metadata from older installations may advertise just one alias.
            try:
                meta=self.meta(table)
            except Failure:
                if not self.token:raise
                meta={}
            advertised=[k for k in keys if k in meta]
            if table=="task" and meta and not advertised and "addit" not in meta:
                continue
            fields=advertised or keys
            if not advertised and "addit" in meta:
                fields=["addit"]
            def read_group(projection, protocol):
                cols=["id",*projection]
                if protocol=="post":
                    records,_=self.read_page(table,cols,limit=len(wanted),rule=rule)
                else:
                    records=self.fetch(table,projection,rule=rule,limit=len(wanted))
                mapping={}
                for record in records:
                    uid=record.get("id")
                    if (not valid(uid) or uid not in wanted or uid in mapping or
                        (record.get("number_task") and record["number_task"]!=wanted[uid]["number"])):
                        raise ValueError("Номера не соответствуют списку заявок")
                    mapping[uid]=self.queue_external_value(record)
                return mapping
            attempts=[(fields,"post"),(fields,"get")]
            if len(fields)>1 and not advertised:
                attempts.extend(([key],"post") for key in fields)
            if fields!=["addit"]:
                attempts.append((["addit"],"get"))
            for projection, protocol in attempts:
                try:
                    values=read_group(projection,protocol)
                except Failure:
                    if not self.token:raise
                    continue
                except ValueError:
                    break
                for uid,text in values.items():
                    if text or (text=="" and wanted[uid]["external"] is None):
                        wanted[uid]["external"]=text
                if all(item["external"] is not None for item in wanted.values()):
                    break

    SEARCH_FIELDS = ("number_task","title","description","task_type","state","priority","work_group","agent",
                     "initiator","customer","category","service","request","critically","impact","source",
                     "address","task_policy","state_model","external","custom_addit_inst","custom_addit_org",
                     "extra","sys_created_on","sys_updated_on","sla","id")
    SEARCH_NAMES = {**names,"number_task":"Номер заявки","task_type":"Тип заявки","state":"Статус",
                    "external":"Внешний номер","sys_created_on":"Дата создания","sys_updated_on":"Дата обновления",
                    "sla":"Время решения SLA","extra":"Дополнительные поля","id":"ID заявки"}

    @staticmethod
    def search_values(value,depth=0):
        if value is None or depth>5:return
        if isinstance(value,dict):
            for key in ("sys_label","name","label","display_name","full_name","fio","code","email","number","customer","value","results","id"):
                if key in value:yield from Session.search_values(value[key],depth+1)
        elif isinstance(value,list):
            for part in value:yield from Session.search_values(part,depth+1)
        elif isinstance(value,bool):
            yield "да" if value else "нет"
        else:
            text=str(value)
            yield normalized(text)
            if "<" in text or "&" in text:
                yield normalized(Session.comment_plain(text))
            if re.match(r"^\d{4}-\d\d-\d\d",text):
                try:
                    dt=datetime.fromisoformat(text.replace("Z","+00:00"))
                    if dt.tzinfo:dt=dt.astimezone(timezone(timedelta(hours=3)))
                    yield dt.strftime("%d.%m.%Y %H:%M:%S")
                except (ValueError,OverflowError):pass

    def search_read(self,table,wanted,keys):
        # Only read the IDs already authorized by the queue and verify every response.
        rules=[self.rule("id",uid) for uid in wanted]
        rule=rules[0] if len(rules)==1 else {"type":"or","data":rules}
        best={}
        for post in (True,False):
            try:
                if post:rows,_=self.read_page(table,["id",*keys],limit=len(wanted),rule=rule)
                else:rows=self.fetch(table,keys,rule=rule,limit=len(wanted))
            except Failure:
                if not self.token:raise
                continue
            found={}
            for row in rows:
                uid=row.get("id")
                if uid not in wanted or uid in found or (row.get("number_task") and row["number_task"]!=wanted[uid]):
                    return {}
                found[uid]={k:row[k] for k in keys if k in row}
            for uid,vals in found.items():
                if vals:best.setdefault(uid,{}).update(vals)
            if len(best)==len(wanted):break
        return best

    def search_queue_page(self,page,search,term,display):
        selected=set(self.SEARCH_FIELDS if "all" in search else search)
        aliases={"external_number","custom_addit_ext_num"}
        def custom(k):
            return (isinstance(k,str) and re.fullmatch(r"custom_addit_\w+",k)
                    and not re.search("password|passwd|secret|token|credential|api_key",k,re.I))
        def include(k):
            return k in selected or (k in aliases and "external" in selected) or ("extra" in selected and custom(k))
        def extra_data(row):
            extra=row.get("addit")
            if isinstance(extra,str):
                try:extra=json.loads(extra)
                except ValueError:return {}
            return extra if isinstance(extra,dict) else {}
        partial=False
        matched={}
        grouped={}
        def check(row,meta):
            extra=extra_data(row)
            keys=list(self.SEARCH_FIELDS)+["external_number","custom_addit_ext_num"]
            keys.extend(k for k in (*row,*extra) if custom(k) and k not in keys)
            for k in keys:
                if not include(k) or k in ("extra","sla","external"):continue
                values=[row.get(k),extra.get(k)]
                if k in self.QUEUE_FILTERS or k in tables:
                    values.append(display(row,k))
                    link=tables.get(k) or self.QUEUE_FILTERS.get(k)
                    uid=ref(row.get(k) or extra.get(k))
                    if link and valid(uid):values.append(self.NAMES.get((link,uid)))
                for v in values:
                    if v is None:continue
                    if any(term in text for text in self.search_values(v)):
                        return self.SEARCH_NAMES.get(k) or meta.get(k,{}).get("title") or extra_defaults.get(k,(k,))[0]
            if "work_group" in selected and "work_group" in row and not row["work_group"] and term in "без группы":return "Группа поддержки"
            if "agent" in selected and "agent" in row and not row["agent"] and term in "без исполнителя":return "Исполнитель"
        for row in page:
            hit=check(row,{})
            if hit:
                matched[row["id"]]=hit
                continue
            item=dict(number=str(row.get("number_task") or ""),task_type=display(row,"task_type"))
            table=self.queue_number_table(row,item)
            grouped.setdefault(table,[]).append(row)
        for table,rows in grouped.items():
            if selected.issubset(set(self.QUEUE_FIELDS)|{"sla"}):continue
            try:meta=self.meta(table)
            except Failure:
                if not self.token:raise
                meta={}
            keys=[k for k in detail if k in selected and any(k not in r for r in rows)]
            extra=[k for k in dict.fromkeys([*extra_defaults,*meta]) if include(k) and (custom(k) or k in aliases)]
            if any(k in meta for k in extra):
                extra=[k for k in extra if k in meta or k in aliases]
            if extra or "extra" in selected:
                if "addit" in meta or not meta or "extra" in selected:extra.append("addit")
            # Separate projections so an unavailable additional field cannot hide the description.
            for group in (keys,extra):
                for i in range(0,len(group),20):
                    cols=group[i:i+20]
                    wanted={r["id"]:r.get("number_task") for r in rows if r["id"] not in matched}
                    if not wanted:break
                    info=self.search_read(table,wanted,cols)
                    if not info and len(cols)>1:
                        reduced=[k for k in cols if k in meta]
                        if reduced and reduced!=cols:info=self.search_read(table,wanted,reduced)
                    if not info and group is keys and table!="task":
                        info=self.search_read("task",wanted,cols)
                    if not info and group is keys and "description" in cols:
                        info=self.search_read("task",wanted,["description"])
                    if not info and group is extra and table!="task":
                        info=self.search_read("task",wanted,cols)
                    if not info and group is extra and "addit" not in cols:
                        info=self.search_read(table,wanted,["addit"])
                    if len(info)<len(wanted):partial=True
                    for r in rows:
                        if r["id"] not in info:continue
                        r.update(info[r["id"]])
                        hit=check(r,meta)
                        if hit:matched[r["id"]]=hit
        # Some installations return just a UUID instead of a reference caption.
        refs={}
        for r in page:
            if r["id"] in matched:continue
            nested=extra_data(r)
            for k,link in tables.items():
                if not link or not include(k):continue
                val=r.get(k) or nested.get(k)
                uid=ref(val)
                if not valid(uid) or not valid(label(val)):continue
                if not valid(display(r,k)) and r.get(k):continue
                if (link,uid) not in self.NAMES:
                    refs.setdefault(link,set()).add(uid)
        for link,ids in refs.items():
            ordered=sorted(ids)
            for start in range(0,len(ordered),30):
                batch=ordered[start:start+30]
                rules=[self.rule("id",uid) for uid in batch]
                rule=rules[0] if len(rules)==1 else {"type":"or","data":rules}
                try:
                    rows=self.fetch(link,[],rule=rule,limit=len(batch))
                except Failure:
                    if not self.token:raise
                    partial=True
                    continue
                for record in rows:
                    if record.get("id") in batch and label(record) and not valid(label(record)):
                        self.NAMES[link,record["id"]]=label(record)
        if refs:
            for r in page:
                if r["id"] not in matched:
                    hit=check(r,{})
                    if hit:matched[r["id"]]=hit
        if "sla" in selected:
            ids=[r["id"] for r in page if r["id"] not in matched]
            for uid,timer in self.resolution_timers(ids).items():
                state={"done":"Выполнено","paused":"Пауза","breached":"Просрочено"}.get(timer.get("mode"),"")
                secs=timer.get("seconds",timer.get("elapsed_seconds"))
                if timer.get("late") or (isinstance(secs,(int,float)) and secs<0):state+=" Просрочено"
                if isinstance(secs,(int,float)):
                    m=int(abs(secs)//60)
                    state+=f" {m//60} ч {m%60} мин" if m else f" {int(abs(secs))} с"
                if any(term in text for text in self.search_values([state,timer.get("planned_at"),timer.get("completed_at")])):
                    matched[uid]="Время решения SLA"
        return matched,partial

    def queue(self, d):
        """One queue, two read protocols. Never change protocols halfway through a result set."""
        offset = self.read_offset(d)
        raw, mine = d.get("filters",{}), d.get("mine",False)
        if not isinstance(raw,dict) or set(raw)-self.QUEUE_FILTERS.keys() or type(mine) is not bool:
            raise Failure("Недопустимые фильтры очереди.")
        scope = d.get("scope","related" if mine else "all")
        q = d.get("text",d.get("q",""))
        order = d.get("order","-sys_updated_on")
        source = d.get("source","auto")
        if (scope not in ("all","mine","teams","free","related") or not isinstance(q,str)
            or len(q)>200 or source not in ("auto","post","get")
            or order not in ("-sys_updated_on","-sys_created_on","sys_created_on","number_task")):
            raise Failure("Проверьте параметры очереди.")
        q=q.strip()
        term=normalized(q)
        columns=d.get("columns",["sla"])
        search=d.get("search_fields",["all"])
        if (not isinstance(columns,list) or len(columns)>len(self.QUEUE_COLUMNS)
            or any(not isinstance(k,str) or k not in self.QUEUE_COLUMNS for k in columns)):
            raise Failure("Проверьте выбранные столбцы.")
        if (not isinstance(search,list) or not 1<=len(search)<=len(self.SEARCH_FIELDS)
            or any(k not in (*self.SEARCH_FIELDS,"all") for k in search)):
            raise Failure("Выберите поля поиска.")
        search=list(dict.fromkeys(search))
        broad=bool(term and set(search)-{"number_task","title"})
        # Read both the original single-ID format and the list format.
        filters={}
        for key, selected in {**raw, **{k:d[k] for k in self.QUEUE_FILTERS if d.get(k,"")!=""}}.items():
            values=selected if isinstance(selected,list) else [selected]
            if len(values)>200 or any(not valid(v) for v in values):
                raise Failure("Некорректный фильтр очереди. Выберите до 200 значений на поле.")
            if values:
                filters[key]=tuple(dict.fromkeys(values))
        fields=self.QUEUE_FIELDS+(("sys_type",) if "external" in columns or broad else ())
        cat=self.queue_catalog()
        personal={}
        groups=cat["groups"] if scope=="teams" else []
        if scope=="teams" and not groups:
            raise Failure("Не удалось получить группы текущего исполнителя.")
        if scope=="mine":
            if not cat["actor"]:
                raise Failure("Не удалось определить исполнителя. Общая очередь не подставлена.")
            filters["agent"]=(cat["actor"],)
        if scope=="related":
            if cat["actor"]:personal["agent"]=cat["actor"]
            if valid(self.current_customer):
                personal.update(initiator=self.current_customer,customer=self.current_customer)
            if not personal:raise Failure("Не удалось определить текущего пользователя.")
        if len(groups)==1 and "work_group" not in filters:
            filters["work_group"]=(groups[0],)
        def matches(row):
            return (all(ref(row.get(k)) in values for k,values in filters.items())
                    and (not personal or any(ref(row.get(k))==v for k,v in personal.items()))
                    and (not groups or ref(row.get("work_group")) in groups)
                    and (scope!="free" or ("agent" in row and ref(row["agent"]) in (None,"")))
                    and (broad or not term or any(term in normalized(str(row.get(k) or "")) for k in search)))
        def validate(rows):
            if not all(matches(r) for r in rows):
                raise Failure("API не подтвердил фильтры очереди.")
        def any_of(rules):
            return rules[0] if len(rules)==1 else {"type":"or","data":rules}
        ops=[any_of([self.rule(k,v) for v in values]) for k,values in filters.items()]
        if q and not broad:ops.append(any_of([self.rule(k,q,"*") for k in search]))
        if personal:ops.append(any_of([self.rule(k,v) for k,v in personal.items()]))
        if groups and (not filters.get("work_group") or not set(filters["work_group"]).issubset(groups)):ops.append(any_of([self.rule("work_group",v) for v in groups]))
        rule={"type":"and","data":ops} if len(ops)>1 else ops[0] if ops else None
        if scope=="free":source="get"
        if source!="get":
            try:
                try:
                    page,paging=self.list_page("task",fields,offset,rule,order,validate)
                except Failure as err:
                    if fields==self.QUEUE_FIELDS or not self.token or "не подтвердил фильтры" in str(err):
                        raise
                    page,paging=self.list_page("task",self.QUEUE_FIELDS,offset,rule,order,validate)
            except Failure as err:
                if not self.token or source!="auto" or offset or "не подтвердил фильтры" in str(err):
                    raise
                source="get"
            else:
                source="post"
                cursor=offset+len(page)
        if source=="get":
            # Compatibility with installations supporting only simple GET filters.
            params={"fields":",".join(fields),"limit":100,"orderBy":order+",id"}
            # A single equality may be pushed down safely. Never drop other selected values.
            for k, values in filters.items():
                if len(values)==1:
                    params["filters"]=json.dumps(self.rule(k,values[0]))
                    break
            page,seen,cursor,more=[],set(),offset,True
            for _ in range(5):
                try:
                    data=self.api("/api/table/task",{**params,"offset":cursor})
                except Failure:
                    if not self.token or "sys_type" not in params["fields"]:raise
                    params["fields"]=",".join(self.QUEUE_FIELDS)
                    data=self.api("/api/table/task",{**params,"offset":cursor})
                batch=data.get("results") if isinstance(data,dict) else data
                if not isinstance(batch,list) or (isinstance(data,dict) and data.get("error")):
                    raise Failure("Акола не вернула список заявок.")
                if not batch:
                    more=False
                    break
                for index,row in enumerate(batch):
                    if not isinstance(row,dict) or not valid(row.get("id")) or row["id"] in seen:
                        raise Failure("API вернул неверную или повторную запись. Обновите список.")
                    seen.add(row["id"])
                    cursor+=1
                    if matches(row):page.append(row)
                    if len(page)==self.PAGE_SIZE:break
                count=data.get("count") if isinstance(data,dict) else None
                more=(index+1<len(batch) or len(batch)>=params["limit"]
                      or (type(count) is int and cursor<count))
                if not more or len(page)==self.PAGE_SIZE:break
            paging={"offset":offset,"returned":len(page),"next":more,"count":None,"paging_note":""}
        labels={k:{v["id"]:v["name"] for v in opts} for k,opts in cat["options"].items()}
        def display(row,k):
            value=row.get(k)
            text=label(value)
            if text and valid(text):
                return labels.get(k,{}).get(text) or self.labels.get((self.QUEUE_FILTERS.get(k,k),text)) or text
            return text
        hits={}
        if broad:
            hits,partial=self.search_queue_page(page,search,term,display)
            page=[row for row in page if row["id"] in hits]
            paging.update(count=None,returned=len(page),scanned=cursor-offset,partial=partial)
            if partial:paging["paging_note"]=(paging["paging_note"]+" Часть полей недоступна.").strip()
        result=[]
        for row in page:
            number=row.get("number_task")
            if not isinstance(number,str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}",number):continue
            item={k:display(row,k) for k in ("state","priority","work_group","agent","task_type")}
            item.update(number=number,number_task=number,id=row["id"],title=str(row.get("title") or ""),
                        group=item["work_group"],updated=row.get("sys_updated_on") or row.get("sys_created_on"),
                        sys_created_on=row.get("sys_created_on"),sys_updated_on=row.get("sys_updated_on"))
            for key in ("initiator","customer"):
                if key in columns:
                    item[key]=display(row,key)
            if broad:item["matched_field"]=hits[row["id"]]
            result.append(item)
        if "external" in columns:
            self.queue_numbers(page,result)
        timers=self.resolution_timers([r["id"] for r in result]) if "sla" in columns else {}
        for item in result:
            item["sla"]=timers.get(item["id"],{"mode":"unknown"})
            item["sla_metrics"]={"resolution":item["sla"]}
        paging.update(cursor=cursor,source=source,more=paging["next"])
        # The original flat request exposed the continuation cursor as offset.
        if "scope" in d or "text" in d:paging["offset"]=cursor
        return dict(paging,items=result,rows=result)

    def web_action(self, action, data, binary=b""):
        """Guard writes made by the browser. Ticket commits use their own diff nonce."""
        if not isinstance(data,dict) or any(k.startswith("_") for k in data):
            raise Failure("Неверное содержимое запроса.")
        preparing = action == "preparewrite"
        if preparing:
            action, data = data.get("action"), data.get("payload")
        if action not in ("create", "upload", "commentcreate", "commentedit", "save"):
            if preparing or binary:
                raise Failure("Неизвестная операция подтверждения.")
            return self.act(action, data)
        if not isinstance(data,dict) or any(k.startswith("_") for k in data):
            raise Failure("Неверные параметры записи.")
        if action in ("upload","commentcreate","commentedit") or (action == "save" and data.get("source") == "ticket"):
            self.require_ticket(data)
        elif data.get("form_id") != self.body["FormID"]:
            raise Failure("Форма устарела. Проверьте черновик.")
        data = dict(data)
        nonce = data.pop("approval",None)
        manifest = data.get("files",[])
        total = check_manifest(manifest)
        if (action == "upload" and not manifest) or (manifest and action not in ("upload","create","commentcreate")):
            raise Failure("Для этой операции нужен другой набор файлов.")
        binding = [action, data, self.body if action in ("create","save") else None]
        signature = hashlib.sha256(json.dumps(binding,sort_keys=True,ensure_ascii=False).encode()).digest()
        if preparing:
            if binary:
                raise Failure("Не передавайте файлы до подтверждения.")
            key = secrets.token_urlsafe(24)
            self.write_approval = (key, signature, time.monotonic()+300)
            return {"approval":key}
        expected, self.write_approval = self.write_approval, None
        if not expected or expected[:2] != (nonce,signature) or expected[2] < time.monotonic():
            raise Failure("Подтверждение отсутствует или устарело. Сверьте данные заново.")
        if len(binary) != total:
            raise Failure("Длина содержимого отличается от подтверждённой.")
        uploads, offset = [], 0
        for item in manifest:
            content = memoryview(binary)[offset:offset+item["size"]]
            if hashlib.sha256(content).hexdigest() != item["sha256"]:
                raise Failure("После подтверждения файл изменился. Выберите его заново.")
            uploads.append((item["name"],content))
            offset += len(content)
        return self.act(action,{**data,"_uploads":uploads})

    def upload_files(self, table, uid, files):
        if table not in ("task","incident","FormID") or not valid(uid):
            raise Failure("Не удалось определить запись для вложений.")
        done = []
        for name, content in files:
            try:
                payload = MultipartFile(name, content)
                result = self.api("/api/file", {"table_url_path":table,"table_obj_id":uid,
                                    "type":"file","attachment":"true"}, body=payload, method="POST")
                if not isinstance(result,dict) or result.get("uploaded") is not True or not valid(result.get("id")):
                    raise Failure("Акола не подтвердила загрузку файла.")
                done.append({"name":name, "id":result["id"]})
            except (Failure,OSError,ValueError) as exc:
                self.log("Вложения: подтверждено", len(done), "из", len(files))
                return {"uploaded":done,"warning":(
                    f"Подтверждено файлов: {len(done)} из {len(files)}. Загрузка «{name}» не подтверждена. "
                    "Остальные файлы не отправлены. Проверьте вложения в ДИВО ДС перед повторной отправкой. "
                    + self.clean(str(exc))[:250])}
        return {"uploaded":done}

    def ticket_upload(self, files):
        if not files:
            raise Failure("Выберите файлы.")
        old, table = self.STATE["old"], self.STATE["table"]
        with TICKET_LOCKS[hash(old["id"]) % len(TICKET_LOCKS)]:
            if self.one(table, old["id"], ["number_task"]).get("number_task") != old["number_task"]:
                raise Failure("Не удалось подтвердить номер заявки. Вложения не отправлены.")
            status = self.upload_files(table,old["id"],files)
        return {**status,"message":f'{old["number_task"]} · Загружено файлов: {len(status["uploaded"])}'}

    def attachments(self):
        uid = self.STATE["old"]["id"]
        page = self.fetch("fileinfo",["table_url_path","table_obj_id","name","deleted","temporary"],
                          "table_obj_id",uid,limit=101)
        if any(f.get("table_obj_id") != uid for f in page):
            raise Failure("Акола не подтвердила фильтр вложений.")
        return {"items":[safe(f.get("name") or "Файл") for f in page[:100]
                         if f.get("table_url_path") in ("task",self.STATE["table"])
                         and not f.get("deleted") and not f.get("temporary")], "more":len(page)>100}

    def template_keys(self):
        fields = set(tables) - {"state", "state_model", "customer", "initiator", "service", "category"}
        if self.STATE["table"] != "incident":
            fields -= {"request", "task_policy"}
        return sorted(fields.intersection(self.STATE["old"]))

    def ticket_template(self, d):
        self.require_ticket(d)
        old = self.STATE["old"]
        selected = d.get("fields")
        edits = d.get("edits", {})
        if (not isinstance(selected, list) or not selected or not isinstance(edits, dict)
                or any(k not in self.template_keys() for k in selected)
                or any(k not in selected or k not in (*editable, *extra_editable(old)) for k in edits)):
            raise Failure("Проверьте список полей шаблона")
        x = deepcopy(INITIAL)
        x.update(title="", description="", customer=None, initiator=None, source=self.portal_source)
        for k in selected:
            v = edits.get(k, value(old[k]))
            if k == 'description' and isinstance(v, str):
                v = description_text(v)
            if tables[k]:
                if not valid(v):
                    raise Failure("Проверьте значение поля " + names[k])
            elif not isinstance(v, str):
                raise Failure("Проверьте текст поля " + names[k])
            self.assign(x, k, v)
        if "agent" in selected and "work_group" not in selected:
            raise Failure("Вместе с исполнителем выберите группу поддержки")
        if "task_policy" in selected and "request" not in selected:
            raise Failure("Для переноса SLA выберите сервисную операцию")
        if "request" in selected:
            r = self.one("requests", x["request"], ["category","service","requests_type","task_state_model","sla"])
            if ref(r.get("requests_type")) != x["task_type"]:
                raise Failure("Операция не подходит для инцидента. Снимите выбор операции и SLA.")
            for k, src in (("category","category"), ("service","service"), ("state_model","task_state_model")):
                x[k] = ref(r.get(src))
                if not valid(x[k]):
                    raise Failure("У операции не заполнено поле " + names[k])
            x["state"] = ref(self.one("statemodel", x["state_model"], ["first_state"]).get("first_state"))
            if not valid(x["state"]):
                raise Failure("Не найден начальный статус")
            if "task_policy" not in selected:
                x["task_policy"] = None
        return {k:self.getval(x,k) for k in tables}

    def act(self, a, d):
        b = self.body
        if a == 'login':
            if self.token:
                raise Failure("Вкладка уже авторизована")
            self.login, self.password = d.get('login'), d.get('password')
            if not isinstance(self.login, str) or not isinstance(self.password, str):
                raise Failure("Введите логин и пароль")
            if not self.login.strip() or not self.password or len(self.login) > 256 or len(self.password) > 4096:
                raise Failure("Проверьте логин и пароль")
            selected = d.get('base', base)
            if isinstance(selected, str):
                selected = selected.removesuffix('/')
            if selected not in CONTOURS:
                raise Failure('Недопустимый контур')
            self.base = selected
            self.auth()
            if self.pending_otp:
                return {"two_factor":True,"message":"Введите код подтверждения"}
            return self.finish_login()
        if a == "loginconfirm":
            if self.token:
                raise Failure("Вкладка уже авторизована")
            return self.confirm_auth(d)
        if not self.token:
            raise Failure("Войдите заново")
        edit_action = a in ('upload', 'attachments', 'chat', 'history', 'states', 'diff', 'commit', 'commentcreate', 'commentedit', 'commentprepare', 'commentmeta') or (
            a in ('options', 'auto') and d.get('mode') == 'edit')
        if edit_action:
            self.require_ticket(d)
        if a in ('options', 'auto') and d.get('mode') not in ('create', 'edit'):
            raise Failure("Неизвестный режим")
        if time.monotonic() - self.STATE['at'] > 240:
            self.refresh_auth()
        if a == "heartbeat":
            self.api("/api/user/me")
            return {"connected": True}
        if a == "slameta":
            return self.queue_sla_diagnostics()
        if a == "profile":
            return self.profile()
        if a == "explorertables":
            return {"tables": sorted(self.EXPLORER_TABLES)}
        if a == "explorer":
            return self.explorer(d)
        if a == 'queuemeta':
            return {"filters":{k:[{"id":r["id"],"text":r["name"]} for r in v]
                    for k,v in self.queue_catalog()["options"].items()}}
        if a == 'queuecatalog':
            if d.get("refresh"):
                self.option_cache.pop("queue",None)
            return self.queue_catalog()
        if a == 'queue':
            return self.queue(d)
        if a == 'upload':
            return self.ticket_upload(d.get("_uploads"))
        if a == 'attachments':
            return self.attachments()
        if a == 'options':
            if not isinstance(d.get('k'), str):
                raise Failure("Не указано поле")
            items = self.options(d['k'], d['mode'], d.get('by'))
            return {'items': items, 'limited': len(items) >= 2000}
        if a == 'set':
            k, v = d.get('k'), d.get('v')
            if not isinstance(k, str) or k not in tables or k in ('state', 'state_model') or not isinstance(v, str):
                raise Failure("Недоступное поле или значение")
            if not tables[k]:
                if len(v) > 100000:
                    raise Failure("Слишком длинное значение")
                b[k] = description_text(v) if k == 'description' else v
                # Text edits do not reload the whole form or request mail repeatedly.
                return {'form_id': b['FormID']}
            if v and not valid(v):
                raise Failure("Некорректный UUID")
            record = self.RECORDS.get((tables[k], v)) if v else None
            if v and record is None:
                raise Failure("Справочник устарел. Выберите значение заново.")
            if k == 'request':
                if not record:
                    raise Failure("Выберите сервисную операцию")
                self.apply_operation(record)
            else:
                if k == 'work_group' and v != b[k]:
                    b['agent'] = ''
                self.assign(b, k, record)
            return self.draft_result()
        if a == 'auto':
            if d['mode'] == 'edit':
                x = deepcopy(self.STATE['old'])
                self.choose_pair(x, True)
                out = {}
                for k in ('work_group', 'agent'):
                    self.RECORDS[tables[k], x[k]['id']] = x[k]
                    out[k] = {'id': x[k]['id'], 'text': self.with_mail(k, x[k]['id'], label(x[k]))}
                return {'pair': out, 'revision': self.ticket_revision}
            x = deepcopy(b)
            self.choose_pair(x, True)
            for k in ('work_group', 'agent'):
                self.assign(b, k, x[k])
            return self.draft_result()
        if a == 'reset':
            self.reset_draft()
            return self.draft_result()
        if a == 'preview':
            return {'json': wire(b)}
        if a == 'templates':
            return {'names': sorted(p.stem for p in self.folder.glob('*.json'))}
        if a in ('save', 'load'):
            name = d.get('name')
            if not isinstance(name, str) or not re.fullmatch(r'[\w .-]{1,64}', name) or name in ('.', '..'):
                raise Failure("Недопустимое имя шаблона")
            path = self.folder / (name + '.json')
            if a == 'save':
                record = self.ticket_template(d) if d.get("source") == "ticket" else {k: self.getval(b, k) for k in tables}
                atomic_json(path, record)
                return {'message': 'Шаблон сохранён'}
            if path.stat().st_size > 1000000:
                raise Failure("Слишком большой шаблон")
            data = json.loads(path.read_text('utf-8'))
            if not isinstance(data, dict) or set(data) != set(tables):
                raise Failure("Неверный формат шаблона")
            x = deepcopy(INITIAL)
            for k, v in data.items():
                if tables[k]:
                    if v not in (None, '') and not valid(v):
                        raise Failure("Неверный UUID " + k)
                elif not isinstance(v, str):
                    raise Failure("Неверный тип поля " + k)
                self.assign(x, k, description_text(v) if k == 'description' else v)
            x['FormID'] = str(uuid.uuid4())
            x.update(customer=self.current_customer, initiator=self.current_customer)
            b.update(x)
            self.seed()
            return self.draft_result()
        if a == 'create':
            if d.get('form_id') != b['FormID']:
                raise Failure("Черновик уже изменён или отправлен. Проверьте форму.")
            need = ('title', 'description', 'category', 'request', 'service', 'state_model', 'state', 'customer', 'initiator', 'source')
            miss = [names[k] for k in need if not str(self.getval(b, k) or '').strip()]
            if miss:
                raise Failure("Заполните поля: " + ', '.join(miss))
            pairs = (('service', 'service'), ('category', 'category'), ('state_model', 'task_state_model'), ('task_type', 'requests_type'))
            # Defaults are intentionally preserved; verify any deviation in the operation chain.
            if self.base != base or any(b[k] != INITIAL[k] for k in ('request', 'state', *(k for k, _ in pairs))):
                r = self.one('requests', b['request'], ['category', 'service', 'requests_type', 'task_state_model'])
                if any(ref(r.get(src)) != b[k] for k, src in pairs):
                    raise Failure("Проверьте операцию и её связи")
                first = self.one('statemodel', b['state_model'], ['first_state']).get('first_state')
                if ref(first) != b['state']:
                    raise Failure("Начальный статус изменился")
            if self.base != base:
                for k, _, table in spec:
                    v = self.getval(b, k)
                    if table and v:
                        self.one(table, v, [])
            if b['agent'] and not self.member(b['work_group'], b['agent']):
                raise Failure("Исполнитель не подтверждён в группе")
            self.title = b['title']
            created = self.submit()
            files, status = d.get("_uploads",[]), {}
            if files:
                # A title match can be an unrelated or pre-existing incident.
                # Only an ID returned by this PUT and verified by reading is a safe target.
                if created and valid(created.get("id")):
                    status = self.upload_files("incident", created["id"], files)
                    if status.get("warning"):
                        status["pending_ticket"] = created["id"]
                        status["warning"] += " Откройте созданную заявку. Неподтверждённые файлы оставлены в её списке отправки."
                else:
                    status = {"uploaded":[], "warning":"Нет подтверждённого ID новой записи. "
                              "Файлы не отправлены. Проверьте номер и выберите файлы заново в открытой заявке."}
            self.reset_draft()
            number = self.last_number()
            msg = ("Инцидент создан" if created else "Найдена или подтверждена запись") + (": " + number if number else "")
            if status.get("uploaded"):
                msg += f'. Загружено файлов: {len(status["uploaded"])}'
            return self.draft_result(last=number, message=msg, **status)
        if a == 'read':
            if not isinstance(d.get('number'), str):
                raise Failure("Введите номер заявки")
            table, old = self.ticket(d['number'])
            if d.get('expected_id') and old['id'] != d['expected_id']:
                raise Failure("Заявка не совпадает с записью в очереди. Обновите список.")
            self.set_ticket(table, old)
            return {'ticket': self.ticket_view()}
        if a == 'commentprepare':
            return self.prepare_comment(self.STATE["old"]["id"], d.get("message_id"))
        if a in ('commentcreate', 'commentedit'):
            return self.comment_write("create" if a == "commentcreate" else "edit", d)
        if a == 'commentmeta':
            return {"schema": self.comment_metadata()}
        if a in ('chat', 'history'):
            offset = d.get('offset', 0)
            if type(offset) is not int or not 0 <= offset <= 100000:
                raise Failure("Недопустимое смещение")
            try:
                caps = self.comment_access(self.STATE["old"]["id"]) if a == "chat" else None
                rows = self.chat(offset, caps) if a == "chat" else self.history(offset)
                result = {"rows": rows}
                if a == 'chat':
                    result["comment"] = {k: v for k, v in caps.items() if k != "actor"}
                return result
            except Failure as e:
                return {'rows': [], 'note': str(e), 'comment': {"create": False, "edit": False,
                                                                   "reason": "Не удалось прочитать чат"}}
        if a == 'states':
            found = self.transitions(self.STATE['old'])
            for uid, v in found.items():
                self.RECORDS['state', uid] = v
            return {'items': [{'id': u, 'text': label(v)} for u, v in found.items()]}
        if a in ('diff', 'commit'):
            patch = d.get('changes')
            if not isinstance(patch, dict) or len(patch) > 200:
                raise Failure("Некорректный список изменений")
            fingerprint = json.dumps(patch, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
            changes = dict(patch)
            state = changes.pop('state', None)
            new = self.build_new(changes)
            if state is not None:
                if not valid(state) or 'state' not in self.STATE['old']:
                    raise Failure("Некорректный статус")
                record = self.RECORDS.get(('state', state))
                if record is None:
                    raise Failure("Список статусов устарел. Выберите заново.")
                new['state'] = record
            if a == 'diff':
                count = len(self.diff(self.STATE['old'], new))
                nonce = secrets.token_urlsafe(24)
                self.confirmation = (self.ticket_revision, fingerprint, nonce, time.monotonic() + 180)
                return {'count': count, 'confirmation': nonce}
            expected = self.confirmation
            self.confirmation = None
            if not expected or expected[:3] != (self.ticket_revision, fingerprint, d.get('confirmation')) or expected[3] < time.monotonic():
                raise Failure("Подтверждение устарело. Сверьте изменения ещё раз.")
            old, table = self.STATE['old'], self.STATE['table']
            # Invalidate the form before a write; even unexpected errors require a fresh read.
            self.ticket_revision = secrets.token_urlsafe(24)
            # Coordinate writes to the same ticket across local sessions.
            lock = TICKET_LOCKS[hash(old['id']) % len(TICKET_LOCKS)]
            with lock:
                self.commit(table, old, new)
            table, old = self.ticket(old['number_task'])
            self.set_ticket(table, old)
            return {'ticket': self.ticket_view(), 'message': 'Изменения подтверждены чтением'}
        raise Failure('Неизвестное действие')

    def draft_result(self, **extra):
        return {'draft': self.draft_view(), 'form_id': self.body['FormID'], **extra}

    def set_ticket(self, table, old):
        self.chat_targets.clear()
        self.STATE.update(table=table, old=old)
        self.ticket_revision = secrets.token_urlsafe(24)
        self.confirmation = None

    def require_ticket(self, d):
        old = self.STATE['old']
        if not old or d.get('ticket_id') != old['id'] or d.get('revision') != self.ticket_revision:
            raise Failure("Заявка или версия формы не совпадает. Откройте нужную заявку заново.")


PAGE = r"""
<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ДИВО ДС 10.4.1 · Служба поддержки</title>
<script>
// Apply the saved palette before the first paint. Only preferences are stored.
function preference(key, options){
 try{const value=localStorage.getItem('divo.'+key);if(options.includes(value))return value}catch{}
 return options[0]
}
const darkMode=matchMedia('(prefers-color-scheme: dark)');
let themePreference=preference('theme',['system','dark','light']);
function applyTheme(){
 document.documentElement.dataset.theme=themePreference==='system'?(darkMode.matches?'dark':'light'):themePreference
}
applyTheme();
</script>
<style>
:root{
 color-scheme:light;--bg:#f4f6fb;--card:#fff;--ink:#17223c;--muted:#59667f;
 --line:#e1e6f0;--edge:#cdd5e3;--acc:#4152d7;--primary:#4556de;--hover:#3345cc;
 --soft:#eef1ff;--tray:#f4f6fb;--on:#fff;--warn:#a55208;--err:#bc3048;
 --mint:#087560;--green:#def8ef;--grayblue:#a8b5dc;
 --shadow:0 3px 8px #16285804,0 1px 3px #16285807;--top:72px;
}
:root[data-theme=dark]{
 color-scheme:dark;--bg:#0e1421;--card:#192133;--ink:#edf1fe;--muted:#acb9d1;
 --line:#2c3951;--edge:#40506d;--acc:#a8b5ff;--primary:#5364df;--hover:#5c6eec;
 --soft:#28355c;--tray:#10192a;--warn:#ffc480;--err:#ff9daf;
 --mint:#74e9c7;--green:#123f3a;--grayblue:#7182c4;--shadow:0 4px 12px #050a151a;
}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.48 system-ui,"Segoe UI",sans-serif}
button,input,textarea,select{font:inherit;color:inherit;min-width:0;background:var(--card);border:1px solid var(--edge);border-radius:9px;padding:9px 12px}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:.83}
button{display:inline-flex;align-items:center;justify-content:center;gap:7px;cursor:pointer;font-weight:550;line-height:1.42;transition:background .14s,border-color .14s,color .14s}
button:hover:not(:disabled){background:var(--soft);border-color:var(--acc);color:var(--acc)}
button.go{background:var(--primary);border-color:transparent;color:var(--on);font-weight:600}
button.go:hover:not(:disabled){background:var(--hover);color:white;border-color:transparent}
button:disabled,input:disabled,textarea:disabled,select:disabled{opacity:.6;cursor:default}
:focus-visible{outline:3px solid var(--acc);outline-offset:2px}
:is(input:not([type=checkbox]),textarea,select):focus{outline:0;border-color:var(--acc);box-shadow:0 0 0 3px var(--soft)}
small,.muted{color:var(--muted)}small{font-size:12.5px}
h1,h2,h3,p{margin:0;overflow-wrap:anywhere}
h1,h2{line-height:1.25;letter-spacing:-.03em}
h1{font-size:28px}h2{font-size:21px}h3{font-size:15px}
.symbols{position:absolute;width:0;height:0;overflow:hidden}
.ic{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none;pointer-events:none}
.wrap{width:min(1360px,94%);margin:auto}
header{background:var(--card);border-bottom:1px solid var(--line)}
.topbar,.brand,.bar,.toggle,.tabs{display:flex;align-items:center}
.topbar{min-height:var(--top);gap:18px;padding:10px 0}
.brand{gap:10px;margin-right:auto;white-space:nowrap}
.brand strong{font-size:21px;letter-spacing:-.045em;font-weight:780}
.brand span{border-left:1px solid var(--edge);padding-left:16px;margin-left:6px;color:var(--muted);font-weight:500}
#account{text-align:right;min-width:0;overflow-wrap:anywhere;font-weight:600}
#domain{display:block;font-weight:400}
#logout{padding:7px 10px}
.toggle{background:var(--tray);padding:3px;border:1px solid var(--line);border-radius:11px;gap:2px}
.toggle button,.iconbtn{background:transparent;color:var(--muted);border:1px solid transparent;padding:7px;border-radius:8px}
.toggle button:hover:not(:disabled),.iconbtn:hover:not(:disabled){color:var(--acc);border-color:transparent}
.toggle button[aria-pressed=true]{color:var(--acc);background:var(--card);border-color:var(--line);box-shadow:0 1px 3px #15255410}
.bar{gap:10px;flex-wrap:wrap}
.panel{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;min-width:0;box-shadow:var(--shadow)}
/* Sign-in */
#welcome{min-height:calc(100vh - var(--top) - 1px);display:flex;flex-direction:column;justify-content:center;align-items:center;padding:32px 0}
.signin{width:min(898px,100%);display:grid;grid-template-columns:46% minmax(0,1fr);padding:0;overflow:hidden;border-radius:24px;box-shadow:0 22px 65px -24px #1a2c6e30,0 4px 14px #25337708}
.art{position:relative;background:radial-gradient(ellipse at 12% 0%,#6e89ff,transparent 58%),radial-gradient(ellipse at 92% 87%,#615afe,transparent 58%),linear-gradient(160deg,#425ced,#2939b3)}
:root[data-theme=dark] .art{filter:brightness(.81)}
.art svg{position:absolute;width:100%;height:100%;inset:0}
#auth{padding:48px clamp(32px,4vw,56px);display:grid;align-content:center;gap:20px;min-width:0}
#auth h1{margin-bottom:6px}
#auth label{display:block;font-weight:600;margin-bottom:7px}
.control{position:relative}
.control>.ic{position:absolute;left:15px;top:50%;transform:translateY(-50%);color:var(--muted)}
.control input,.control select{width:100%;height:46px;padding-left:44px;font-size:15px}
select{cursor:pointer}
#loginhint{display:block;margin-top:6px;line-height:1.35}
#pass{padding-right:46px}
#reveal{position:absolute;right:6px;top:6px}
#enter{min-height:46px;font-size:15px;margin-top:6px;gap:10px}
.version{margin-top:22px}
#feedback{position:sticky;top:8px;z-index:3;max-height:40vh;overflow:auto;overflow-wrap:anywhere;border-radius:10px}
#busy:not(:empty),#notice:not(:empty){border:1px solid var(--edge);background:var(--card);border-radius:10px;padding:10px 15px;white-space:pre-wrap}
#notice:not(:empty){border-left:4px solid var(--acc);padding-right:44px}
#dismiss{position:absolute;right:5px;bottom:4px;width:34px;height:34px;font-size:21px}
#notice.error:not(:empty){border-left-color:var(--err);color:var(--err)}
#busy.working::before{content:"";display:inline-block;width:12px;height:12px;margin-right:8px;vertical-align:-2px;border:2px solid var(--line);border-top-color:var(--acc);border-radius:50%;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
/* Forms */
#app{padding:15px 0 40px}
.tabs{gap:16px;border-bottom:1px solid var(--line)}
.tabs button:not(.iconbtn){position:relative;padding:13px 4px;background:none;border:0;color:var(--muted);border-radius:0;font-weight:600}
.tabs button.go,.tabs button:not(.iconbtn):hover:not(:disabled){color:var(--acc);background:none}
.tabs .go:after{content:"";position:absolute;bottom:-1px;left:0;right:0;height:3px;border-radius:3px 3px 0 0;background:var(--acc)}
.fields{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px 18px;margin:16px 0}
.row{display:grid;grid-column:span 3;gap:6px;align-content:start;min-width:0}
.row.third{grid-column:span 2}
.row.wide,.fields h3{grid-column:1/-1}
.fields h3{padding-top:14px;border-top:1px solid var(--line);margin-top:4px}
.row>:first-child{font-size:13px;font-weight:550;color:var(--muted)}
.row>:last-child{text-align:left;overflow-wrap:anywhere;white-space:pre-wrap}
.row>button{justify-content:space-between;font-weight:400}
.row>button::after{content:"";border-right:1.6px solid currentColor;border-bottom:1.6px solid currentColor;width:6px;height:6px;transform:rotate(45deg);margin:0 3px 3px 6px;flex:none;color:var(--muted)}
.row textarea{min-height:88px;resize:vertical}
.row>span:last-child{padding:10px 12px;border-radius:9px;background:var(--tray)}
.changed>:first-child,#dirty{color:var(--warn);font-weight:600}
.changed>:last-child{border-color:var(--warn);background:var(--soft)}
.actions{border-top:1px solid var(--line);padding-top:16px;margin-top:20px}
#reset{margin-left:auto;color:var(--err)}
#commit,#dirty{margin-left:auto}
#logpanel{margin-top:16px;padding:16px 20px}
summary{cursor:pointer;color:var(--muted)}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:12px 0;max-height:340px;overflow:auto;font-size:12px}
dialog{width:min(660px,92vw);max-height:90vh;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:16px;padding:22px}
dialog::backdrop{background:#10182b80}
#list{max-height:53vh;overflow:auto;display:grid;gap:5px;margin:14px 0}
#list button{text-align:left;justify-content:flex-start;overflow-wrap:anywhere;font-weight:400}
#q{width:100%;margin-top:16px}
#dlg .bar{justify-content:space-between}
/* Ticket and activity */
.searchbar{padding:15px 20px;justify-content:space-between;gap:14px}
.search label{font-weight:600}
#num{width:clamp(150px,18vw,285px)}
.arrangement{margin-left:auto;font-weight:500}
#layout button{padding:6px 10px;font-size:13px}
.cols{display:grid;gap:18px;margin-top:18px;align-items:start;grid-template-columns:minmax(0,1fr)}
#side{padding:0;overflow:hidden;scroll-margin-top:72px}
#side .tabs{padding:3px 18px 0;gap:14px}
#chatrefresh{margin-left:auto}
#feed{background:var(--tray);padding:16px;max-height:54vh;overflow:auto;scrollbar-width:thin}
#feed:focus-visible{outline-offset:-3px}
#hist{display:grid;gap:13px}
#more{margin-top:14px;width:100%}
.ev{background:var(--card);border:1px solid var(--edge);border-left:4px solid var(--grayblue);border-radius:11px;padding:14px;min-width:0;overflow-wrap:anywhere;box-shadow:var(--shadow)}
.ev.internal{border-left-color:var(--acc)}
.ev.external{border-left-color:var(--mint)}
.ev .by{display:flex;align-items:center;gap:10px}
.by strong{display:block;font-size:13.5px}
.by small{display:block;font-size:12px;font-variant-numeric:tabular-nums}
.avatar{display:grid;place-items:center;flex:none;width:34px;height:34px;background:var(--soft);color:var(--acc);font-weight:650;font-size:12px;border-radius:50%}
.ev p{white-space:pre-wrap;line-height:1.6;margin:11px 0 0}
.ev .bar{margin-top:12px;gap:6px}
.badge{font-size:12px;background:var(--tray);color:var(--muted);font-weight:600;border-radius:6px;padding:3px 8px}
.internal .badge{color:var(--acc);background:var(--soft)}
.external .badge,.external .avatar{color:var(--mint);background:var(--green)}
.ev button,#commentmeta{border:0;font-size:12.5px;padding:5px 6px;margin-left:auto;color:var(--muted);background:none}
.ev h3{margin-top:12px;font-size:14px}
.ev .change{margin:4px 0 0}
#commentbox{border-top:1px solid var(--line);padding:16px 18px}
#commentbox .bar:first-child{justify-content:space-between;font-weight:600}
#commentbox textarea{width:100%;min-height:80px;resize:vertical;display:block;margin:9px 0}
.visibility{font-size:13px;gap:5px 12px;justify-content:space-between}
.visibility label{display:flex;align-items:center;gap:7px;cursor:pointer}
#commentext{width:16px;height:16px;accent-color:var(--mint);margin:0}
#visibility{font-weight:550;color:var(--acc)}
#commentbox.public #visibility{color:var(--mint)}
#commentbox.public textarea{border-color:var(--mint)}
.commenttools{margin-top:12px;gap:5px}
#commentnote{display:block;margin-top:6px;white-space:pre-wrap}
#editinfo:not(:empty){font-size:13px;border-radius:8px;margin:9px 0;padding:9px 11px;background:var(--soft);overflow-wrap:anywhere}
#editinfo.foreign,#reviewauthor.foreign{color:var(--warn);font-weight:600}
#reviewauthor{margin:12px 0;overflow-wrap:anywhere}
#review .compare{max-height:48vh;overflow:auto}
#review .compare p{white-space:pre-wrap;overflow-wrap:anywhere;padding:12px;background:var(--tray);margin:5px 0 12px;border-radius:8px}
#review .compare #aftertext{background:var(--soft);border-left:3px solid var(--acc)}
#review .bar{justify-content:flex-end;margin-top:10px}
@media(min-width:961px){
 .cols[data-layout=side]{grid-template-columns:minmax(0,1fr) clamp(375px,32vw,455px)}
 .cols[data-layout=side] #side{position:sticky;top:14px;display:flex;flex-direction:column;max-height:calc(100vh - 28px);overflow:auto}
 .cols[data-layout=side] #feed{min-height:140px;max-height:none;flex:1 1 auto}
 .cols[data-layout=side] #commentbox,.cols[data-layout=side] .tabs{flex:none}
 .cols[data-layout=side] #record{padding:20px}
}
@media(min-width:1100px){
 #draft textarea{min-height:74px}
}
@media(max-width:960px){
 .arrangement{display:none}
 .brand span{display:none}
 .topbar{gap:12px}
}
@media(max-width:760px){
 :root{--top:62px}
 .art{display:none}
 .signin{width:min(445px,100%);grid-template-columns:minmax(0,1fr);border-radius:18px}
 #auth{padding:32px clamp(20px,5vw,36px);gap:18px}
 .topbar{flex-wrap:wrap;gap:8px}
 #account{order:4;flex:1 1 100%;text-align:left;display:flex;justify-content:space-between;flex-wrap:wrap;gap:5px;font-size:13px}
 .fields{grid-template-columns:minmax(0,1fr)}
 .fields .row{grid-column:1/-1}
 .panel:not(.signin,#side){padding:16px}
 .search{width:100%}
 #num{flex:1;min-width:125px}
 #commit,#reset{margin-left:0}
}
@media(max-width:520px){
 .brand{gap:6px}.brand strong{font-size:18px}.brand svg{width:32px}
 .wrap{width:94%}
 #welcome{padding:20px 0}
 .tabs,#side .tabs{gap:10px}
 .tabs button:not(.iconbtn){font-size:13px;gap:4px}
 #side .tabs{padding:2px 10px 0}
 #logout{padding:7px;font-size:13px}#logout svg{display:none}
 .search label{width:100%}
 #feed{padding:10px}
 .ev,#commentbox{padding:12px}
 .actions{gap:7px}
 .actions button{flex-grow:1;font-size:13px}
 h1{font-size:25px}h2{font-size:19px}
 input,textarea,.control input,.control select{font-size:16px}
}
@media(max-width:365px){
 .tabs button:not(.iconbtn) svg{display:none}
 #theme button{padding:5px}
 #layout button{padding:5px}
 .brand strong{font-size:16px}
}
/* Queue, file selection and write review */
#views{padding:14px;display:grid;gap:4px}
#views h3{margin:4px 8px 8px}
#views .savedTitle{font-size:13px;font-weight:600;color:var(--muted);margin:14px 0 0;padding:16px 8px 6px;border-top:1px solid var(--line)}
#views button{width:100%;border:0;justify-content:flex-start;background:none;line-height:1.45;text-align:left;color:var(--muted);overflow-wrap:anywhere;gap:9px}
#views button[aria-pressed=true],#views button:hover:not(:disabled){background:var(--soft);color:var(--acc)}
#views .viewRow{display:flex;align-items:center;min-width:0}
#views .viewRow .remove{width:30px;flex:none;justify-content:center;padding:5px;font-size:18px;color:var(--muted)}
#views .viewRow .remove:hover{color:var(--err)}
#views small{padding:4px 8px}
#queuePanel{padding:0;overflow:hidden}
.queueTop{padding:20px;display:grid;gap:15px}
.queueTop>.bar{justify-content:space-between}
#queueName{font-size:21px;letter-spacing:-.02em}
#queueSearch{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
#queueSearch .control{flex:1;min-width:min(100%,210px)}
#queueSearch input{height:40px;font-size:14px;padding-left:40px}
#queueOrder{max-width:100%}
.queueFilters{display:grid;grid-template-columns:1.5fr 1fr 1fr;gap:12px}
.queueFilters label{display:grid;gap:4px;min-width:0;font-size:12px;color:var(--muted);font-weight:550}
.queueFilters select{width:100%;font-size:14px;color:var(--ink);font-weight:400;text-overflow:ellipsis}
#queueList{min-width:0}
.qrow{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,.8fr) minmax(0,1.3fr) 92px;gap:12px;text-align:left;align-items:center;padding:15px 20px;width:100%;border:0;border-top:1px solid var(--line);border-radius:0;font-size:13px;font-weight:400;overflow-wrap:anywhere}
button.qrow:hover:not(:disabled){border-color:var(--line);color:var(--ink);background:var(--fill,var(--tray))}
button.qrow:focus-visible{outline-offset:-3px}
.qrow>*{min-width:0}
.qrow strong{display:block;color:var(--acc);font-weight:650;font-size:13px;margin-bottom:4px}
.qrow .subject{font-size:14px;font-weight:550;line-height:1.5}
.qrow small{display:block;margin-top:3px}
.qrow time{color:var(--muted);font-variant-numeric:tabular-nums}
.qrow .emptyAgent{color:var(--warn)}
.qhead{background:var(--tray);color:var(--muted);font-size:12px;font-weight:600;padding:11px 20px}
.queueBottom{padding:14px 20px;border-top:1px solid var(--line);justify-content:space-between}
#queueEmpty{text-align:center;padding:30px 16px;color:var(--muted)}
#queueWarnings{color:var(--warn)}
#queueCount{color:var(--muted);font-size:13px}
.fileBlock{margin-top:16px;border:1px dashed var(--edge);background:var(--tray);border-radius:12px;padding:14px}
.fileBlock .bar{gap:9px}
.fileBlock h3{margin-right:auto}
.picked{display:grid;gap:6px;min-width:0}
.picked:not(:empty){margin-top:10px}
.picked>div,#reviewfiles>div{display:flex;align-items:center;gap:8px;padding:7px 10px;background:var(--card);border-radius:8px;border:1px solid var(--line)}
.picked span,#reviewfiles span{flex:1;overflow-wrap:anywhere;min-width:0;font-size:13px}
.picked button{font-size:19px;border:none;padding:0 6px;color:var(--err)}
.fileBlock small{display:block;margin-top:6px}
#attached:not(:empty){margin-top:10px;font-size:13px;overflow-wrap:anywhere;white-space:pre-wrap}
#chatfiles .picked{max-height:120px;overflow:auto}
#chatPick{padding:5px 8px;font-size:12.5px}
#reviewfiles{display:grid;gap:6px}
#reviewfiles:not(:empty){margin-bottom:10px}
#review h3{margin-top:6px}
#review .compare p:empty{display:none}
#review #aftertext{max-height:none}
#reviewhint{display:block;white-space:pre-line}
#review .bar{justify-content:flex-end}
@media(max-width:1110px){
 #views{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:10px}
 #views button{width:auto}
 #views .savedTitle,#views h3,#views small{display:none}
 #views .viewRow{border-left:1px solid var(--line)}
}
@media(max-width:760px){
 #queuePanel.panel{padding:0}
 .queueFilters{grid-template-columns:1fr 1fr}
 .queueFilters label:first-child{grid-column:1/-1}
 .queueTop{padding:14px;gap:12px}
 .qhead{display:none}
 button.qrow{padding:14px}
 .qrow .subject{grid-column:1/-1}
 .qrow time{text-align:right}
 #queueSearch .control{flex-basis:100%}
 #queueOrder{flex:1}
 #views button{font-size:13px;padding:7px}
}
@media(max-width:520px){
 #views{display:grid;grid-template-columns:1fr 1fr}
 #views .viewRow{border:0;grid-column:1/-1}
 #views .viewRow button:first-child{flex:1}
 #views .ic{width:16px}
}
/* Workspace / navigation */
:root{--top:62px;--navw:230px;--bg:#f6f7f9;--tray:#f5f7fa;--ink:#172b4d;--muted:#52647d;--edge:#c9d2de;--line:#dfe5ec;--primary:#0c66e4;--hover:#0052bd;--acc:#0758c9;--soft:#e9f2ff;--nav:#fbfcfe;--shadow:0 1px 2px #091e4208}
:root[data-theme=dark]{--bg:#14171c;--tray:#1b2028;--card:#22272e;--ink:#e0e6ef;--muted:#adbaca;--line:#36404b;--edge:#475569;--acc:#8ebeff;--soft:#163456;--primary:#1167d7;--hover:#0759bc;--nav:#1c2128}
button,input,textarea,select{border-radius:6px;padding:8px 11px}
button{font-weight:550}
.panel:not(.signin){border-radius:10px}
#auth{gap:16px;padding-block:38px}
#otpform{padding:clamp(24px,4vw,48px);display:grid;align-content:center;gap:15px;min-width:0}
#otpform input{width:100%;margin-top:5px;letter-spacing:.18em;font-size:18px}
#checkvpn{border:0;background:none;color:var(--acc);width:100%;font-size:13px}
#vpnresults:not(:empty){margin-top:6px;overflow-wrap:anywhere}
.vpn-result{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:4px;padding:8px 0;border-top:1px solid var(--line);font-size:13px}
.vpn-result small{flex-basis:100%}
.authed header{position:sticky;top:0;z-index:6}
.authed .topbar{width:100%;padding:8px 20px;gap:12px}
.authed .brand{min-width:calc(var(--navw) - 25px);margin:0}
.authed .brand>svg{width:34px;height:34px}
.authed main.wrap{width:100%;margin:0}
#quick{flex:1;max-width:620px;min-width:120px}
#quickText{height:36px;font-size:14px;padding-left:38px;padding-right:34px;background:var(--tray)}
#quickText:focus{background:var(--card)}
#quick .ic{left:12px;width:16px}
#quick kbd{position:absolute;right:9px;top:7px;line-height:20px;padding:0 6px;border:1px solid var(--edge);border-radius:4px;background:var(--card);color:var(--muted);pointer-events:none}
#userpic{margin-left:auto;background:var(--soft);color:var(--acc);border:0;border-radius:50%;width:34px;height:34px;flex:none;font-size:13px}
#account{font-size:13px;max-width:230px;text-align:left;line-height:1.35}
#who,#domain{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#domain{font-size:11.5px}
#logout{border-color:transparent;color:var(--muted)}
.authed #feedback{position:fixed;top:calc(var(--top) + 10px);right:18px;max-width:min(550px,92vw);box-shadow:0 4px 20px #091e4221;z-index:9}
#app{display:grid;grid-template-columns:var(--navw) minmax(0,1fr);padding:0}
#desk{padding:18px clamp(16px,2vw,36px) 36px;min-width:0;max-width:1840px}
.crumb{display:flex;gap:10px;align-items:center;margin-bottom:15px;font-size:13px;color:var(--muted)}
.crumb strong{font-weight:550;overflow-wrap:anywhere}
#nav{background:var(--nav);border-right:1px solid var(--line);padding:16px 11px 22px;position:sticky;top:calc(var(--top) + 1px);height:calc(100vh - var(--top) - 1px);overflow-y:auto;scrollbar-width:thin}
#navclose{display:none}
#menu{display:inline-flex;flex:none}
#menu:hover:not(:disabled),#menu[aria-expanded=false]:hover:not(:disabled){background:var(--soft);color:var(--acc)}
#app.navFolded{grid-template-columns:minmax(0,1fr)}
#app.navFolded #nav{display:none}
#app.navFolded #desk{max-width:none}
@media(min-width:1051px){
 #menu{height:36px;width:36px}
 #menu .ic{width:20px;height:20px}
 #menu[aria-expanded=false]{background:var(--soft);color:var(--acc)}
 .authed .topbar{padding-left:12px}
}
.project{display:flex;align-items:center;gap:10px;padding:3px 4px 20px}
.project small{display:block;font-size:12px}
.projecticon{display:grid;place-items:center;width:34px;height:34px;flex:none;border-radius:8px;color:#fff;background:linear-gradient(140deg,#1d91ff,#0752c7)}
#nav #views{padding:0;display:grid;grid-template-columns:minmax(0,1fr);gap:2px}
#nav #views h3{display:none}
#nav button:not(.iconbtn,.remove){width:100%;border:0;text-align:left;justify-content:flex-start;background:none;padding:9px 10px;gap:10px;color:var(--ink);font-weight:500;overflow-wrap:anywhere}
#nav #views button:not(.remove),#nav #allTypes button{padding-left:22px;font-size:13.5px}
#nav .ic{width:17px}
#nav #views .ic{color:var(--muted);width:16px}
#nav #views .viewRow{border:0}
#nav button:not(.remove):is(:hover,[aria-pressed=true]),#nav #views button:not(.remove):is(:hover,[aria-pressed=true]){color:var(--acc);background:var(--soft)}
#nav #views button[aria-pressed=true] .ic{color:var(--acc)}
#nav button:not(.iconbtn,.remove)[aria-pressed=true]{font-weight:650;box-shadow:inset 3px 0 var(--primary)}
#queueNavHead{display:flex;align-items:center;margin:12px 0 3px;padding-top:5px;border-top:1px solid var(--line)}
#nav #foldQueues{flex:none;min-width:34px;height:32px;padding:0;border-radius:6px}
#nav #foldQueues:after{content:"";border:solid currentColor;border-width:0 1.5px 1.5px 0;width:6px;height:6px;transform:rotate(-45deg)}
#nav #foldQueues[aria-expanded=true]:after{transform:translateY(-2px) rotate(45deg)}
#nav #views .savedTitle,#nav summary{display:block;text-transform:uppercase;letter-spacing:.06em;font-size:11px;color:var(--muted);font-weight:700;padding:13px 10px 8px;border-top:1px solid var(--line);margin-top:12px}
#nav summary:after{content:"";float:right;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:rotate(-45deg);width:6px;height:6px;margin:3px 4px}
#nav details[open] summary:after{transform:rotate(45deg)}
#nav #views small{display:block;font-size:12px;padding:0 10px 5px}
.build{display:block;padding:22px 10px 0;font-size:11.5px}
.pagehead,#head{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.pagehead{justify-content:space-between}
#queueName,.pagehead h2{font-size:23px}
#templates button,#copyalert{font-size:13px}
#draft,#ticket{gap:11px 15px}
.fields h3{font-size:14.5px}
.row{gap:4px}
.row>span:last-child,.fileBlock,.ev{border-radius:7px}
.row>span:last-child{padding:9px 11px}
#backqueue svg{transform:rotate(180deg)}
.searchbar{gap:10px;padding:12px 16px}
#num{width:clamp(140px,14vw,225px)}
#dirty:empty{display:none}
#copyalert{margin-left:auto}
.external-wrap{display:flex;align-items:center;gap:8px}
.external-wrap>:first-child{min-width:0;flex:1}
.jira-link{color:var(--acc);font-weight:600;white-space:nowrap}
.jira-link[aria-disabled=true]{color:var(--muted);opacity:.7}
#ticketSla .sla-card{padding:10px 13px;background:var(--tray);margin:15px 0;display:flex;align-items:center;flex-wrap:wrap;gap:5px 12px;border-radius:7px;font-size:13px}
.sla-card progress{accent-color:var(--primary);height:8px;width:95px}
.tone-neutral{--fg:var(--muted);--tint:var(--tray)}
.tone-blue{--fg:#0747a6;--tint:#deebff}
.tone-cyan{--fg:#006579;--tint:#d0f6ff}
.tone-purple{--fg:#5e3dbe;--tint:#efe9ff}
.tone-green{--fg:#126443;--tint:#d9f9e9}
.tone-amber{--fg:#805000;--tint:#fff2c6}
.tone-orange{--fg:#9e3b00;--tint:#ffebd9}
.tone-red{--fg:#ae2022;--tint:#ffe2df}
[data-theme=dark] .tone-blue{--fg:#a4ccff;--tint:#143b65}
[data-theme=dark] .tone-cyan{--fg:#8edeee;--tint:#194452}
[data-theme=dark] .tone-purple{--fg:#cfbdff;--tint:#423366}
[data-theme=dark] .tone-green{--fg:#80ebbf;--tint:#133f34}
[data-theme=dark] .tone-amber{--fg:#ffda87;--tint:#503c14}
[data-theme=dark] .tone-orange{--fg:#ffbd93;--tint:#532c13}
[data-theme=dark] .tone-red{--fg:#ffa9a1;--tint:#5b2429}
.tag{display:inline-flex;align-items:center;gap:5px;max-width:100%;width:fit-content;font-weight:650;font-size:12px;line-height:1.4;letter-spacing:0;border-radius:4px;color:var(--fg);background:var(--tint);padding:3px 7px;overflow-wrap:anywhere}
.row>[class*="tone-"],#list button[class*="tone-"]{color:var(--fg);background:var(--tint)}
.sla-badge{font-variant-numeric:tabular-nums}
.sla-overdue{box-shadow:inset 0 0 0 1px var(--fg)}
.rank{background:transparent;padding-inline:0}
.rank::before{content:"";display:inline-block;width:7px;height:7px;background:currentColor;border-radius:50%;flex:none}
.queueFilters{grid-template-columns:1fr 1.3fr 1fr 1fr}
#qTime{display:block;margin-top:3px}
#queueSearch input{height:38px}
.qrow{grid-template-columns:minmax(0,2.25fr) minmax(0,1.15fr) minmax(0,.84fr) minmax(0,.98fr) minmax(0,1.3fr) 87px;gap:12px;padding:13px 20px}
.qhead{padding-block:10px}
.qrow .subject{font-weight:500;line-height:1.4}
.qrow strong{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.qrow strong small{font-weight:400;margin:0;font-size:11.5px}
.qrow strong .ic{width:16px;height:16px;padding:2px;background:var(--primary);color:white;border-radius:3px;stroke-width:2}
.qrow strong .ic:has(use[href="#i-incident"]){background:#6554c0}
button.qrow:hover:not(:disabled){background:var(--soft);box-shadow:inset 3px 0 var(--primary)}
.qrow time{font-size:12px}
#explorerpanel>*+*,#pdetails,#alertnote,#alertstatus:not(:empty){margin-top:14px}
#xtable{max-width:100%}
.fieldchecks{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(255px,100%),1fr));gap:7px;padding:12px;background:var(--tray);max-height:28vh;overflow:auto;border-radius:6px}
.fieldchecks label{display:flex;gap:6px;align-items:flex-start;overflow-wrap:anywhere;font-size:13px}
.fieldchecks input{flex:none;accent-color:var(--primary)}
.scrolltable{overflow:auto;max-height:56vh}
.data-table{border-collapse:collapse;font-size:13px;min-width:100%}
.data-table th,.data-table td{padding:8px 12px;min-width:150px;max-width:330px;overflow-wrap:anywhere;text-align:left;border-bottom:1px solid var(--line)}
.data-table th{position:sticky;top:0;background:var(--tray)}
#pdetails .row{grid-template-columns:minmax(115px,24%) 1fr;align-items:center;border-top:1px solid var(--line);padding:8px 0}
#pdetails .row span:last-child{background:none}
#alertdlg{width:min(770px,94vw)}
.alert-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 14px;margin:14px 0}
.alert-grid label{display:grid;font-size:13px;font-weight:600;color:var(--muted);gap:4px;min-width:0}
.alert-grid input,.alert-grid textarea{font-size:14px;font-weight:400;color:var(--ink);resize:vertical}
.alert-wide{grid-column:1/-1}
#alertpreview{background:var(--tray)}
#alertstatus{color:var(--mint);margin-bottom:10px}
#alertstatus.error{color:var(--err)}
@media(min-width:961px){
 .cols[data-layout=side] #side{top:calc(var(--top) + 15px);max-height:calc(100vh - var(--top) - 30px)}
 .cols[data-layout=side]{grid-template-columns:minmax(0,1fr) clamp(361px,28vw,445px)}
 .cols[data-layout=side] #record{padding:18px}
}
@media(min-width:961px) and (max-width:1290px){
 .cols[data-layout=side] #ticket .row:not(.wide){grid-column:span 3}
 .search label,.arrangement>span{display:none}
}
@media(min-width:761px) and (max-width:1210px){
 .qrow{grid-template-columns:2fr 1.15fr .95fr 1fr 1.3fr;gap:8px;padding-inline:14px}
 .qrow>:last-child{display:none}
 .queueFilters{gap:7px}
}
@media(max-width:1050px){
 #app{display:block}
 #nav{position:fixed;inset:0 auto 0 0;width:min(286px,88vw);height:100%;z-index:12;box-shadow:6px 0 40px #091e4226}
 #nav:not(.opened){display:none}
 #shade{position:fixed;inset:0;background:#091e4273;z-index:11}
 #navclose{display:inline-flex}
 #navclose{margin-left:auto;font-size:22px;padding:3px 8px}
 .authed .brand{min-width:auto}
 .authed .brand span{display:none}
 .authed .topbar{padding:8px 12px;gap:7px}
 #account{max-width:155px}
}
@media(max-width:900px){
 .authed .brand strong,#userpic{display:none}
 #account{margin-left:auto}
}
@media(max-width:760px){
 .authed header{position:static}
 .authed .brand{margin-right:auto}
 .authed .brand strong{display:inline}
 .authed .topbar{padding:8px 10px 10px;gap:6px}
 #quick{order:6;flex:1 1 100%;max-width:none}
 #account{max-width:none;margin:0;gap:0 10px;flex-basis:100%}
 #domain,#who{max-width:100%}
 #desk{padding:10px 10px 24px}
 .crumb{margin:0 4px 10px;font-size:12px}
 .authed #feedback{top:8px;right:4%}
 .queueFilters{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
 .queueFilters label:first-child{grid-column:auto}
 button.qrow{gap:9px 5px}
 button.qrow>:nth-child(5){grid-column:span 2}
 button.qrow time{font-size:11.5px}
 .qrow .tag{font-size:11.5px;padding:3px 4px}
 .queueBottom{padding:12px}
 #num{width:120px}
 #draft,#ticket{gap:11px}
 #templates,.search,.actions{gap:6px}
 .pagehead h2,#queueName{font-size:20px}
 #create .pagehead button{font-size:12px;padding:7px}
 .alert-grid{grid-template-columns:minmax(0,1fr)}
 #copyalert{margin-left:0}
 #pdetails .row{grid-template-columns:minmax(0,1fr)}
 #pdetails .row span:last-child{padding:0}
}
@media(max-width:520px){
 .authed .brand strong,#createQuick svg,.search label{display:none}
 .authed #theme button,.authed #menu{padding:5px}
 #createQuick{font-size:13px;padding:7px}
 #queueOrder{min-width:118px}
 #queueSearch button{padding-inline:7px}
 #alertdlg,.signin #auth{padding:18px}
 #nav .project{padding-inline:0}
}
@media(max-width:375px){
 .authed .brand{display:none}
 .authed #theme{margin-left:auto}
 .qrow .rank:before{display:none}
 #side .tabs button svg{display:none}
}
/* Only the current queue is highlighted inside its navigation group. */
#nav #tq:not(.remove),#nav #tq[aria-pressed=true]:not(.remove){flex:1;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:8px 10px;border-radius:6px;color:var(--muted);background:none;box-shadow:none}
#nav #queueNavHead #tq:hover:not(:disabled){color:var(--acc);background:var(--soft)}
#nav #queueNavHead.folded #tq[aria-pressed=true]{color:var(--acc);background:var(--soft);box-shadow:inset 3px 0 var(--primary)}
#nav #views button:not(.remove){padding-left:10px}
#side .visibility{row-gap:2px}
#chatfiles{margin-top:7px}
#desk :is(button,input,textarea,select,summary){scroll-margin-top:calc(var(--top) + 10px)}
@media(max-width:760px){
 button.qrow{grid-template-columns:1.26fr .93fr 1fr}
 .qrow .rank{padding-inline:0;gap:4px}
 .searchbar{justify-content:space-between}
 #jump{order:1}
 .search{order:2}
}
@media(max-width:365px){
 button.qrow{grid-template-columns:1.32fr .8fr .88fr;padding-inline:10px}
 .qrow .tag{font-size:11px}
}
/* Queue controls and adjustable columns */
.authed .brand{gap:8px}
.authed .brand span{padding-left:12px;margin-left:4px}
#queuePanel{--pad:18px}
.queueTop{padding:var(--pad);gap:13px}
.qTools{gap:10px 12px}
.qTools>div{min-width:0;max-width:100%}
#queueName,#colHint{overflow-wrap:anywhere}
.qButtons{gap:7px;flex-wrap:wrap}
.qButtons button,#qInterval{font-size:13px;height:36px}
#qClock{position:relative;display:flex;align-items:center;min-width:0}
#qClock .ic{position:absolute;left:10px;width:16px;color:var(--muted)}
#qInterval{padding-left:31px;max-width:100%;font-weight:500;line-height:1.3}
#qClock.enabled select{color:var(--acc);border-color:var(--acc);background:var(--soft)}
#qClock.enabled .ic{color:var(--acc)}
#qTime{margin:0}
.syncLine{display:flex;gap:3px 12px;flex-wrap:wrap;margin-top:3px}
#qAutoState{color:var(--mint);max-width:330px}
#qAutoState.syncError{color:var(--warn)}
.queueFilters>div{display:grid;gap:5px;min-width:0}
.queueFilters label{cursor:pointer}
.multiBtn{display:flex;gap:7px;justify-content:flex-start;font-weight:400;height:38px;text-align:left;width:100%}
.multiBtn span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.multiBtn:after{content:'';height:6px;width:6px;flex:none;border:solid var(--muted);border-width:0 1.6px 1.6px 0;transform:rotate(45deg);margin:0 3px 3px auto}
.multiBtn.hasChoice{background:var(--soft);border-color:var(--acc);color:var(--acc);font-weight:550}
.multiBtn b{font-size:11px;background:var(--primary);color:white;padding:2px 6px;border-radius:4px}
#qLook{width:156px}
#queueSearch{gap:8px}
.subject .matchField{display:block;font-size:12px;color:var(--accent,#4655d9);white-space:normal;overflow-wrap:anywhere}
#qStop{margin-block:6px}
#queueSearch .control{flex:1 1 190px}
#queueSearch button,#queueSearch select{height:38px}
#multi,#colDlg{padding:20px;max-height:min(90vh,780px);border-radius:12px;box-shadow:0 20px 70px #091e4240}
#multi{width:min(440px,93vw)}
#colDlg{width:min(585px,93vw)}
#multiTitle{font-size:19px}
#multiSearch{width:100%;margin:12px 0}
.pickTop{display:flex;gap:10px;justify-content:space-between;align-items:center}
.pickTop .iconbtn{font-size:21px;padding:1px 9px}
.textAction{background:none;color:var(--acc);border-color:transparent;font-size:13px;padding:6px 4px}
#multiItems,#colList{max-height:46vh;overflow-y:auto;scrollbar-width:thin;padding:3px;display:grid;gap:4px}
#multiItems{min-height:44px}
#multiItems label,#colList label{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:6px;cursor:pointer;overflow-wrap:anywhere}
#multiItems label:hover,#colList label:hover{background:var(--tray)}
#multiItems label:has(:checked),#colList label:has(:checked){background:var(--soft);color:var(--acc)}
#multiItems input,#colList input{height:16px;width:16px;flex:none;accent-color:var(--primary);margin:0;cursor:pointer}
#colHint{font-size:13px;margin:6px 0 15px}
#colList{grid-template-columns:repeat(2,minmax(0,1fr))}
#colList [data-col=external]{grid-column:1/-1}
#colList [data-col=number]{opacity:.75;cursor:default}
.pickFoot{border-top:1px solid var(--line);margin-top:16px;padding-top:14px;justify-content:flex-end}
#colReset{margin-right:auto}
#queueScroll{max-width:100%;overflow-x:auto;scrollbar-width:thin}
#queueTable{min-width:var(--min-table)}
#queueTable .qrow{display:grid;grid-template-columns:var(--tracks);gap:10px;padding:12px 16px}
#queueTable .qrow>:last-child{display:block}
#queueTable .qhead{padding-block:10px}
.qCell time{white-space:nowrap;font-variant-numeric:tabular-nums}
.qCell time small{display:block;font-size:11px;color:var(--muted);margin-top:2px}
#queueList .qrow{cursor:pointer;background:var(--card)}
#queueList .qrow:hover,#queueList .qrow:focus-within{box-shadow:inset 3px 0 var(--primary);background:var(--soft)}
#queueList .subject{display:block;text-align:left;border:0;border-radius:3px;max-width:100%;color:var(--ink);background:none;padding:0;overflow-wrap:anywhere}
#queueList .subject:hover strong{text-decoration:underline}
#queueList .subject strong:only-child{margin:0}
#queueList .subject strong{margin-bottom:3px}
#queueList .subject span{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:3;overflow:hidden}
.qCell{min-width:0}
.extValue{font-size:12px;color:var(--muted);overflow-wrap:anywhere}
.extValue.hasNumber{font-size:12.5px;font-weight:650;color:var(--ink)}
a.extValue.hasNumber{color:var(--acc);text-decoration:none}
a.extValue:hover{text-decoration:underline}
a.extValue .ic{width:12px;height:12px;margin-left:2px;vertical-align:-1px;stroke-width:2.2}
#queueList .justAdded{border-radius:4px;background:var(--green);box-shadow:0 0 0 4px var(--green);color:var(--mint)}
@media(max-width:1210px){
 .authed .brand span{display:none}
 .authed .brand{min-width:0}
 #queuePanel{--pad:14px}
 .qButtons button,#qInterval{font-size:12.5px}
}
@media(min-width:761px) and (max-width:905px){
 .qButtons button{padding-inline:7px}
 #qLook{width:143px}
 #queueSearch .control{flex-basis:160px}
}
@media(max-width:760px){
 #queuePanel{--pad:13px}
 .qButtons{gap:7px}
 #queueSearch .control{flex-basis:100%}
 #queueSearch select,#qLook{width:auto;min-width:0;flex:1 1 calc(50% - 8px)}
 #queueSearch button:not(#qLook){flex:1 1 calc(50% - 8px)}
 #queueSearch input,.multiBtn,.qButtons button,#queueOrder{font-size:13px}
 #queueTable{min-width:0}
 #queueTable #queueHead{display:none}
 #queueTable .qrow{display:flex;flex-wrap:wrap;gap:9px 15px;align-items:flex-start;padding:14px}
 .qCell{flex:1 1 110px}
 .qCell[data-col=number]{flex-basis:100%}
 .qCell:not([data-col=number]):before{content:attr(data-label);display:block;color:var(--muted);font-size:11px;margin-bottom:3px;font-weight:500}
 .qCell[data-col=work_group]{flex-grow:1.6}
 .qCell time{font-size:12px}
 .qrow .extValue{font-size:13px}
 .qCell .tag{font-size:12px}
}
@media(max-width:520px){
 #colList{grid-template-columns:1fr}
 #colDlg,#multi{padding:15px}
 .pickFoot{gap:5px}
 .pickFoot button{font-size:12px;padding:7px}
 .qButtons button{padding-inline:8px}
 .qButtons>*{flex-grow:1}
 #qInterval{width:100%}
 .qButtons #qRefresh{flex:0 0 40px}
 #qClock{flex:1 0 54%}
 #qColumns{flex:1 1 32%}
 #queueName{font-size:21px}
}
#sortDialog{width:min(720px,95vw)}
#sortDialog h2{margin:0}
.sortLine{display:grid;align-items:center;grid-template-columns:20px minmax(0,1fr) 146px repeat(3,34px);gap:6px;margin:8px 0}
.sortLine select,.sortLine button{width:100%;min-width:0;padding-inline:5px;font-size:13px}
.sortLine b{color:var(--acc)}
#sortAdd{width:100%;margin:6px 0 14px;color:var(--acc)}
#sortRange input{width:17px;height:17px;vertical-align:middle;accent-color:var(--primary)}
#sortInfo{display:flex;align-items:center;flex-wrap:wrap;gap:7px;margin-top:10px}
#sortInfo button{background:var(--soft);color:var(--acc);font-size:12px;min-height:26px;height:auto;padding:4px 9px;border:0}
#sortInfo small{color:var(--muted)}
#queueHead .sortHead{border:0;min-width:0;min-height:24px;line-height:1.3;padding:0;height:auto;white-space:normal;justify-content:flex-start;text-align:left;font:inherit;color:inherit;background:transparent}
#queueHead .sortHead:hover,#queueHead .sortHead.active{color:var(--acc);text-decoration:underline}
@media(max-width:590px){
 .sortLine{grid-template-columns:18px minmax(0,1fr) repeat(3,32px);margin-block:14px}
 .sortLine select{grid-column:2/-1}
 .sortLine button:first-of-type{grid-column:2}
}
</style><style>
#tplDialog{width:min(620px,93vw);max-height:90vh;overflow:auto}
#tplFields{max-height:43vh;overflow:auto;margin:12px 0}
#tplFields label{white-space:pre-wrap;display:flex;gap:10px;padding:9px 4px;align-items:center;border-bottom:1px solid #8999ac44;overflow-wrap:anywhere}
#tplFields input{width:18px;height:18px;flex:none}
#tplName{display:block;width:100%;margin-top:6px}
#connection{display:block;color:inherit;font-size:12px}
#connection.lost{color:#bd5400;background:#fff1d9;padding:2px 5px;border-radius:4px}
</style></head>
<body>
<svg class="symbols" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs>
 <symbol id="i-fields" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16M15 4v16"/></symbol>
 <symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l4 2"/></symbol>
 <symbol id="i-external" viewBox="0 0 24 24"><path d="M6 18 18 6M6 6h12v12"/></symbol>
 <symbol id="i-incident" viewBox="0 0 24 24"><path d="M13.5 2 4 14h6L9 22l11-13h-7z"/></symbol>
 <symbol id="i-check" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="m7 12 3 3 7-7"/></symbol>
 <symbol id="i-db" viewBox="0 0 24 24"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14a8 3 0 0 0 16 0V5M4 12a8 3 0 0 0 16 0"/></symbol>
 <symbol id="i-case" viewBox="0 0 24 24"><path d="M7 6V3h10v3M3 11c4 3 14 3 18 0M12 12v4"/><rect x="2" y="6" width="20" height="15" rx="3"/></symbol>
 <symbol id="i-sidebar" viewBox="0 0 24 24"><rect x="2.5" y="3.5" width="19" height="17" rx="3"/><path d="M9 4v16m7-11-3 3 3 3"/></symbol>
 <symbol id="i-sidebar-open" viewBox="0 0 24 24"><rect x="2.5" y="3.5" width="19" height="17" rx="3"/><path d="M9 4v16m4-11 3 3-3 3"/></symbol>
 <symbol id="i-menu" viewBox="0 0 24 24"><path d="M3 6h18M3 12h18M3 18h18"/></symbol>
 <symbol id="i-note" viewBox="0 0 24 24"><path d="M9 10h6M9 14h6M8 5H5v16h14V5h-3"/><rect x="8" y="2" width="8" height="5" rx="1"/></symbol>
 <symbol id="i-queue" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M3 9h18M3 14h18M9 4v16"/></symbol>
 <symbol id="i-pin" viewBox="0 0 24 24"><path d="M6 4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v17l-6-4-6 4Z"/></symbol>
 <symbol id="i-me" viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 7 0 0 1 16 0"/></symbol>
 <symbol id="i-people" viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2 20a7 6 0 0 1 14 0m-1-15a3.5 3.5 0 0 1 0 7m2 3a6 6 0 0 1 5 5"/></symbol>
 <symbol id="i-clip" viewBox="0 0 24 24"><path d="m20 11-8.5 8.5a5.6 5.6 0 0 1-8-8l9-9A4 4 0 0 1 18 8l-9 9a2 2 0 0 1-3-3l8-8"/></symbol>
 <symbol id="i-sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></symbol>
 <symbol id="i-moon" viewBox="0 0 24 24"><path d="M20.8 13.8A9 9 0 0 1 10.2 3.2a9 9 0 1 0 10.6 10.6Z"/></symbol>
 <symbol id="i-auto" viewBox="0 0 24 24"><rect x="2.5" y="3.5" width="19" height="13" rx="2"/><path d="M12 16.5v4m-4 0h8"/></symbol>
 <symbol id="i-arrow" viewBox="0 0 24 24"><path d="M4 12h16m-7-7 7 7-7 7"/></symbol>
 <symbol id="i-grid" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M15 3v18"/></symbol>
 <symbol id="i-down" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M3 15h18"/></symbol>
 <symbol id="i-mail" viewBox="0 0 24 24"><rect x="2" y="4.5" width="20" height="15" rx="3"/><path d="m3 6 9 7 9-7"/></symbol>
 <symbol id="i-lock" viewBox="0 0 24 24"><rect x="4.5" y="10" width="15" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 5v2"/></symbol>
 <symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/></symbol>
 <symbol id="i-eye" viewBox="0 0 24 24"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></symbol>
 <symbol id="i-hide" viewBox="0 0 24 24"><path d="m3 3 18 18M6 6.8A20 20 0 0 0 2 12s4 7 10 7a10 10 0 0 0 5.2-1.6M10 5.3 12 5c6 0 10 7 10 7l-2 2.8"/></symbol>
 <symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
 <symbol id="i-search" viewBox="0 0 24 24"><circle cx="10.5" cy="10.5" r="7"/><path d="m16 16 5 5"/></symbol>
 <symbol id="i-chat" viewBox="0 0 24 24"><path d="M6 4h12a3 3 0 0 1 3 3v8a3 3 0 0 1-3 3H9l-6 4V7a3 3 0 0 1 3-3Z"/><path d="M8 9h8m-8 4h5"/></symbol>
 <symbol id="i-history" viewBox="0 0 24 24"><path d="M3 4v5h5M3 9a9 9 0 1 1 1 8m8-10v5l3 2"/></symbol>
 <symbol id="i-refresh" viewBox="0 0 24 24"><path d="M21 4v6h-6m6 0A9 9 0 1 0 20 16"/></symbol>
 <symbol id="i-out" viewBox="0 0 24 24"><path d="M10 4H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h5m5-13 5 5-5 5m5-5H9"/></symbol>
</defs>
</svg>
<header><div class="wrap topbar">
 <button id="menu" class="iconbtn" hidden aria-controls="nav" aria-expanded="false" aria-label="Меню"><svg class="ic"><use href="#i-menu"/></svg></button>
 <div class="brand">
  <svg width="37" height="37" viewBox="0 0 40 40" aria-hidden="true">
   <rect width="40" height="40" rx="12" fill="#4557e6"/>
   <path d="M11 28V12h8a8 8 0 0 1 0 16h-4" fill="none" stroke="#fff" stroke-width="4" stroke-linejoin="round"/>
   <path d="m17 18 4 4 10-11" stroke="#6ff4ce" stroke-width="4" stroke-linejoin="round" fill="none"/>
  </svg>
  <strong>ДИВО ДС</strong><span>Заявки</span>
 </div>
 <form id="quick" class="control" hidden><svg class="ic"><use href="#i-search"/></svg><input id="quickText" type="search" autocomplete="off" maxlength="200" placeholder="Поиск по всем полям" aria-label="Быстрый поиск по всем полям"><kbd>/</kbd></form>
 <button class="go" id="createQuick" hidden><svg class="ic"><use href="#i-plus"/></svg>Создать</button>
 <button id="userpic" hidden title="Мой профиль" aria-label="Мой профиль"></button>
 <div id="account" hidden><span id="who"></span><small id="domain"></small><small id="connection" role="status"></small></div>
 <div class="toggle" id="theme" role="group" aria-label="Тема оформления">
  <button data-theme="light" title="Светлая тема" aria-label="Светлая тема"><svg class="ic"><use href="#i-sun"/></svg></button>
  <button data-theme="system" title="Как в системе" aria-label="Как в системе"><svg class="ic"><use href="#i-auto"/></svg></button>
  <button data-theme="dark" title="Ночная тема" aria-label="Ночная тема"><svg class="ic"><use href="#i-moon"/></svg></button>
 </div>
 <button id="logout" hidden><svg class="ic"><use href="#i-out"/></svg>Выйти</button>
</div></header>
<main class="wrap">
<div id="feedback"><div id="busy" role="status"></div><div id="notice" role="status"></div><button id="dismiss" class="iconbtn" aria-label="Закрыть уведомление" hidden>×</button></div>
<div id="welcome">
 <div class="signin panel">
  <div class="art" aria-hidden="true">
   <svg viewBox="0 0 440 510" fill="none" xmlns="http://www.w3.org/2000/svg">
    <defs>
     <pattern id="grid" width="82" height="47" patternUnits="userSpaceOnUse"><path d="M0 0 82 47M0 47 82 0" stroke="#dbeaff" stroke-opacity=".16"/></pattern>
     <linearGradient id="glass" x2=".95" y2=".6"><stop stop-color="#f8ffff" stop-opacity=".6"/><stop offset="1" stop-color="#809aff" stop-opacity=".18"/></linearGradient>
     <linearGradient id="sheet" x2=".8" y2=".88"><stop stop-color="#fff"/><stop offset="1" stop-color="#d5e0ff"/></linearGradient>
     <linearGradient id="seal" x2=".7" y2=".97"><stop stop-color="#99fbe0"/><stop offset="1" stop-color="#34d8bd"/></linearGradient>
     <path id="card" d="M18 0H213a14 14 0 0 0 28 0H282Q300 0 300 18V164Q300 182 282 182H241a14 14 0 0 0-28 0H18Q0 182 0 164V18Q0 0 18 0Z"/>
     <path id="star" d="M0-12Q0 0 12 0Q0 0 0 12Q0 0-12 0Q0 0 0-12" fill="#e1fffc"/>
    </defs>
    <rect width="440" height="510" fill="url(#grid)"/>
    <g stroke="#c1d9ff" stroke-width="1.4" stroke-dasharray="4 5" opacity=".8"><path d="M-25 225 307 35v95m150 187L109 516v-92m-128-99 380 218M40-24l305 175v-43l112-64"/><path d="M104 139v169m246-159v159"/></g>
    <g fill="#a2ffe8"><circle cx="307" cy="35" r="4"/><circle cx="345" cy="108" r="4"/><circle cx="109" cy="424" r="4"/></g>
    <g transform="matrix(.75 -.43 .75 .43 39 315)">
     <use href="#card" fill="#1e34b6" opacity=".7" y="10" x="-10"/>
     <use href="#card" fill="url(#glass)" stroke="#bce2ff" stroke-width="1.8"/>
    </g>
    <g transform="matrix(.75 -.43 .75 .43 39 271)">
     <use href="#card" fill="#374bdc" opacity=".6" y="9" x="-9"/>
     <use href="#card" fill="url(#glass)" stroke="#dbe7ff" stroke-width="2"/>
    </g>
    <g transform="matrix(.75 -.43 .75 .43 39 221)">
     <use href="#card" fill="#9eaef9" y="9" x="-9"/>
     <use href="#card" fill="url(#sheet)" stroke="#fff" stroke-width="2"/>
     <path d="M227 21v140" stroke="#97ace9" stroke-width="2" stroke-dasharray="6 6"/>
     <rect x="27" y="28" width="68" height="18" rx="9" fill="#5267ec"/>
     <path d="M33 76h151m-151 25h125m-125 25h86" stroke="#a3b6ef" stroke-width="11" stroke-linecap="round"/>
     <path d="M250 34h28m-28 7h28m-28 11h28m-28 6h28m-28 7h28m-28 12h28m-28 6h28m-28 10h28m-28 13h28m-28 6h28m-28 7h28m-28 9h28m-28 9h28m-28 6h28" stroke="#5b70dd" stroke-width="4"/>
    </g>
    <g transform="translate(287 266)">
     <circle cx="0" cy="8" r="55" fill="#3249b8" opacity=".35"/><circle cy="4" r="52" fill="#17b9ad"/>
     <circle r="51" fill="url(#seal)" stroke="#b5fff7" stroke-width="2"/>
     <path d="m-23 0 15 15 31-32" stroke="#154d69" stroke-width="10" stroke-linecap="round" stroke-linejoin="round"/>
    </g>
    <use href="#star" x="85" y="129"/><use href="#star" x="373" y="344"/><use href="#star" transform="translate(162 65) scale(.5)"/><use href="#star" transform="translate(191 452) scale(.7)"/>
   </svg>
  </div>
  <form id="auth">
   <h1>Вход в Аколу</h1>
   <div><label for="contour">Контур</label>
    <div class="control"><svg class="ic"><use href="#i-globe"/></svg><select id="contour">__CONTOURS__</select></div>
   </div>
   <div><label for="login">Логин</label>
    <div class="control"><svg class="ic"><use href="#i-mail"/></svg><input id="login" autocomplete="username" inputmode="email" placeholder="name@example.ru" autocapitalize="none" spellcheck="false" aria-describedby="loginhint" required></div>
    <small id="loginhint">Введите рабочий email целиком, включая домен.</small>
   </div>
   <div><label for="pass">Пароль</label>
    <div class="control"><svg class="ic"><use href="#i-lock"/></svg><input id="pass" type="password" autocomplete="current-password" placeholder="Введите пароль" required>
    <button id="reveal" type="button" class="iconbtn" aria-label="Показать пароль" title="Показать пароль"><svg class="ic"><use href="#i-eye"/></svg></button></div>
   </div>
   <button class="go" id="enter" type="submit">Войти <svg class="ic"><use href="#i-arrow"/></svg></button>
   <div class="connection"><button id="checkvpn" type="button"><svg class="ic"><use href="#i-globe"/></svg>Проверить доступ к контурам</button>
   <div id="vpnresults" role="status" aria-live="polite"></div></div>
  </form>
  <form id="otpform" hidden>
   <h1>Подтверждение входа</h1><p id="otpinfo"></p>
   <label>Одноразовый код<input id="otpcode" autocomplete="one-time-code" maxlength="32" required></label>
   <small>Введите код для своей учётной записи в Аколе. Срок ввода — 5 минут.</small>
   <button class="go" type="submit">Подтвердить</button><button type="button" id="otpcancel">Отмена</button>
  </form>
 </div>
 <small class="version">Локальная панель Аколы · v10.4.1</small>
</div>
<div id="app" hidden>
 <div id="shade" hidden></div>
 <nav id="nav" aria-label="Навигация по панели">
  <div class="project"><span class="projecticon"><svg class="ic"><use href="#i-case"/></svg></span>
   <div><strong>Служба поддержки</strong><small>Рабочее пространство</small></div>
   <button id="navclose" class="iconbtn" aria-label="Закрыть меню">×</button></div>
  <button id="tc"><svg class="ic"><use href="#i-plus"/></svg>Новый инцидент</button>
  <button id="te"><svg class="ic"><use href="#i-search"/></svg>Открыть заявку</button>
  <div id="queueNavHead">
   <button id="tq" title="Вернуться к последней очереди">Очереди</button>
   <button id="foldQueues" class="iconbtn" type="button" aria-controls="views" aria-expanded="true" aria-label="Свернуть список очередей"></button>
  </div>
  <div id="views" role="group" aria-label="Выбор очереди"></div>
  <details id="typesNav"><summary>Типы заявок</summary><div id="allTypes"></div></details>
  <details id="systemNav"><summary>Система</summary>
   <button id="tx"><svg class="ic"><use href="#i-db"/></svg>Таблицы API</button>
   <button id="tp"><svg class="ic"><use href="#i-me"/></svg>Профиль</button>
  </details>
  <small class="build">ДИВО ДС · версия 10.4.1</small>
 </nav>
 <div id="desk">
 <div class="crumb"><span>Служба поддержки</span><span aria-hidden="true">/</span><strong id="trail">Новый инцидент</strong></div>
<section id="explorerpanel" class="panel" hidden><h2>Таблицы API</h2><p class="muted">Только чтение разрешённых таблиц и полей. Изменения записей недоступны.</p><div class="bar"><select id="xtable" aria-label="Таблица"></select><button id="xschema">Показать схему</button></div><div class="fieldchecks" id="xfields"></div><div class="bar"><button id="xread" class="go">Показать записи</button><button id="xjson">JSON страницы</button></div><div id="xresults" class="scrolltable"></div><div class="bar"><button id="xprev" disabled>Назад</button><span id="xstatus" class="muted"></span><button id="xnext" disabled>Далее</button></div></section>
<section id="profilepanel" class="panel" hidden><div class="pagehead"><h2>Профиль пользователя</h2><button id="prefresh">Обновить</button></div><div id="pdetails"></div></section>
 <section id="queueTab" hidden>
  <div class="panel" id="queuePanel">
   <div class="queueTop">
    <div class="bar qTools">
     <div><h2 id="queueName">Все заявки</h2><div class="syncLine"><small id="qTime"></small><small id="qAutoState" role="status"></small></div></div>
     <div class="bar qButtons">
      <label id="qClock" title="Автообновление открытой очереди"><svg class="ic"><use href="#i-clock"/></svg>
       <select id="qInterval" aria-label="Автообновление">
        <option value="0">Автообновление выкл.</option><option value="10">Каждые 10 с</option><option value="30">Каждые 30 с</option><option value="60">Каждые 60 с</option>
       </select>
      </label>
      <button id="qColumns" aria-haspopup="dialog"><svg class="ic"><use href="#i-fields"/></svg>Столбцы</button>
      <button id="qUpdate" class="go" hidden>Сохранить</button>
      <button id="qSave"><svg class="ic"><use href="#i-pin"/></svg>Сохранить как…</button>
      <button id="qRefresh" title="Обновить список" aria-label="Обновить список"><svg class="ic"><use href="#i-refresh"/></svg></button>
     </div>
    </div>
    <div class="queueFilters">
     <div><label for="qType">Тип заявки</label><button id="qType" class="multiBtn" aria-haspopup="dialog"></button></div>
     <div><label for="qGroup">Группа поддержки</label><button id="qGroup" class="multiBtn" aria-haspopup="dialog"></button></div>
     <div><label for="qState">Статус</label><button id="qState" class="multiBtn" aria-haspopup="dialog"></button></div>
     <div><label for="qPriority">Приоритет</label><button id="qPriority" class="multiBtn" aria-haspopup="dialog"></button></div>
    </div>
    <form id="queueSearch">
     <div class="control"><svg class="ic"><use href="#i-search"/></svg><input id="qText" type="search" maxlength="200" aria-label="Поиск по полям заявки" placeholder="Поиск по всем полям"></div>
     <button id="qLook" class="multiBtn" type="button" aria-label="Поля поиска" aria-haspopup="dialog"></button>
     <button type="button" id="queueOrder" aria-haspopup="dialog" aria-label="Сортировка по столбцам">Сортировка</button>
     <button type="submit" class="go">Найти</button><button type="button" id="qClear">Сбросить</button>
    </form>
    <div id="sortInfo" aria-label="Порядок сортировки"></div>
    <button type="button" id="qStop" hidden>Остановить поиск</button> <small id="qProgress" role="status"></small><small id="queueWarnings" hidden></small>
   </div>
   <div id="queueScroll"><div id="queueTable"><div id="queueHead" class="qrow qhead"></div>
    <div id="queueList"></div></div></div><p id="queueEmpty" role="status" hidden></p>
   <div class="bar queueBottom"><span id="queueCount" role="status"></span><div class="bar"><button id="qPrev" hidden>Назад</button><button id="qMore" hidden>Показать ещё</button><button id="qNext" hidden>Далее</button></div></div>
  </div>
 </section>
 <section id="create" class="panel">
  <div class="pagehead"><h2>Новый инцидент</h2><div id="templates" class="bar"></div></div><div id="draft" class="fields"></div>
  <div class="fileBlock">
   <div class="bar"><h3>Вложения</h3><button id="draftPick"><svg class="ic"><use href="#i-clip"/></svg>Выбрать файлы</button></div>
   <input type="file" id="draftInput" multiple hidden><div class="picked" id="draftPicked"></div>
   <small>До 10 файлов, всего до 25 МиБ. Отправка после подтверждения.</small>
  </div>
  <div class="bar actions"><button class="go" id="send">Создать инцидент</button><button id="auto">Автоназначение</button><button id="json">Показать JSON</button><button id="save">Сохранить шаблон</button><button id="load">Загрузить шаблон</button><button id="reset">Сбросить</button></div>
 </section>
 <section id="edit" hidden>
  <div class="bar panel searchbar">
   <button id="backqueue" title="Вернуться к очереди"><svg class="ic"><use href="#i-arrow"/></svg>Очередь</button>
   <div class="bar search"><label for="num">Номер заявки</label><input id="num" placeholder="INC0000001"><button class="go" id="read"><svg class="ic"><use href="#i-search"/></svg>Открыть</button></div>
   <div class="bar arrangement"><span>Комментарии</span>
    <div class="toggle" role="group" aria-label="Расположение комментариев" id="layout">
     <button data-layout="side"><svg class="ic"><use href="#i-grid"/></svg>Сбоку</button>
     <button data-layout="bottom"><svg class="ic"><use href="#i-down"/></svg>Внизу</button>
    </div>
   </div>
   <button id="jump" hidden><svg class="ic"><use href="#i-chat"/></svg>К комментариям ↓</button>
  </div>
  <div class="cols" id="workspace" hidden>
   <div class="panel" id="record">
    <div class="bar ticketTop"><h2 id="head"></h2><button id="copyalert" type="button"><svg class="ic"><use href="#i-note"/></svg>Скопировать оповещение</button><div id="dirty"></div></div>
    <div id="ticketSla" aria-label="Время решения"></div>
    <div id="ticket" class="fields"></div>
  <div class="fileBlock">
   <div class="bar"><h3>Вложения</h3><button id="ticketPick"><svg class="ic"><use href="#i-clip"/></svg>Выбрать файлы</button><button id="listFiles">Список вложений</button><button id="pushFiles" class="go" hidden>Прикрепить</button></div>
   <input type="file" id="ticketInput" multiple hidden><div class="picked" id="ticketPicked"></div>
   <small>До 10 файлов, всего до 25 МиБ. Отправка после подтверждения.</small><div id="attached" role="status"></div>
  </div>
    <div class="bar actions" id="eb" hidden><button id="st">Сменить статус</button><button id="ticketTemplate">Создать шаблон</button><button id="eauto">Автоназначение</button><button class="go" id="commit">Сохранить изменения</button></div>
   </div>
   <aside id="side" class="panel" aria-label="Активность по заявке" tabindex="-1" hidden>
    <div class="tabs">
     <button id="tchat"><svg class="ic"><use href="#i-chat"/></svg>Комментарии</button>
     <button id="thist"><svg class="ic"><use href="#i-history"/></svg>История</button>
     <button id="chatrefresh" class="iconbtn" title="Обновить" aria-label="Обновить"><svg class="ic"><use href="#i-refresh"/></svg></button>
    </div>
    <div id="feed" tabindex="0" role="region" aria-label="Записи по заявке"><div id="hist"></div><button id="more" hidden>Показать ещё</button></div>
    <div id="commentbox" hidden>
     <div class="bar"><label for="commenttext" id="commentheading">Новый комментарий</label><small id="commentcount">0 / 5000</small></div>
     <p id="editinfo" role="status"></p>
     <textarea id="commenttext" maxlength="5000" placeholder="Напишите комментарий…"></textarea>
     <div class="bar visibility"><label><input id="commentext" type="checkbox" aria-describedby="visibility"> Показать потребителю</label><small id="visibility" role="status"></small></div>
     <div id="chatfiles"><button id="chatPick"><svg class="ic"><use href="#i-clip"/></svg>Добавить файлы</button><input id="chatInput" type="file" multiple hidden><div class="picked" id="chatPicked"></div></div>
     <div class="bar commenttools"><button id="commentsend" class="go" disabled>Отправить</button><button id="commentcancel" hidden>Отмена</button><button id="commentmeta">Схема API</button></div>
     <small id="commentnote" role="status"></small>
    </div>
   </aside>
  </div>
 </section>
 <details id="logpanel" class="panel" hidden><summary>Журнал операции / JSON</summary><pre id="log"></pre></details>
</div></div></main>
<dialog id="multi" aria-labelledby="multiTitle">
 <div class="pickTop"><h3 id="multiTitle"></h3><button class="iconbtn" id="multiClose" aria-label="Отменить выбор">×</button></div>
 <input id="multiSearch" type="search" autocomplete="off" placeholder="Поиск по списку" aria-label="Поиск по списку">
 <div class="pickTop"><small id="multiCount"></small><button class="textAction" id="multiClear">Снять все</button></div>
 <div id="multiItems"></div><small id="multiEmpty" hidden>Совпадений нет</small>
 <div class="bar pickFoot"><button id="multiCancel">Отмена</button><button class="go" id="multiApply">Применить</button></div>
</dialog>
<dialog id="sortDialog" aria-labelledby="sortTitle">
 <div class="pickTop"><h2 id="sortTitle">Сортировка заявок</h2><button id="sortClose" class="iconbtn" aria-label="Закрыть">×</button></div>
 <p class="muted">Сначала по первому столбцу, при совпадении — по следующему. Стрелки справа меняют порядок.</p>
 <div id="sortRows"></div>
 <select id="sortAdd" aria-label="Добавить столбец"></select>
 <p id="sortFast" class="muted">Этот порядок применяется ко всей очереди на сервере.</p>
 <div id="sortRange"><label><input id="sortWhole" type="checkbox"> Загрузить и отсортировать всю очередь с учётом фильтров</label>
 <p class="muted">Без отметки сортируются показанные строки. Для всей очереди загрузка может занять время. Обновление вручную.</p></div>
 <div class="bar pickFoot"><button id="sortReset" class="textAction">По умолчанию</button><button id="sortCancel">Отмена</button><button class="go" id="sortApply">Применить</button></div>
</dialog>
<dialog id="colDlg" aria-labelledby="colTitle">
 <div class="pickTop"><h2 id="colTitle">Столбцы очереди</h2><button class="iconbtn" id="colClose" aria-label="Закрыть">×</button></div>
 <p class="muted" id="colHint"></p>
 <div id="colList"></div>
 <div class="bar pickFoot"><button id="colReset" class="textAction">По умолчанию</button><button id="colCancel">Отмена</button><button id="colApply" class="go">Применить</button></div>
</dialog>
<dialog id="alertdlg"><div class="pagehead"><h2>Оповещение по заявке</h2><button id="alertclose" type="button" aria-label="Закрыть оповещение">Закрыть</button></div>
<p class="muted" id="alertnote">Данные взяты из сохранённой заявки. Проверьте причину, хосты и GTOPS перед копированием.</p>
<div class="alert-grid">
<label>Тема<input id="alerttitle" maxlength="4000"></label>
<label>Регион<input id="alertregion" maxlength="1000"></label>
<label>Услуга<input id="alertservice" maxlength="1000"></label>
<label>Ведомство<input id="alertdept" maxlength="1000"></label>
<label class="alert-wide">Предварительная причина<textarea id="alertcause" rows="2" maxlength="5000"></textarea></label>
<label class="alert-wide">Хост(ы)<textarea id="alerthosts" rows="2" maxlength="5000"></textarea></label>
<label class="alert-wide">GTOPS (номер или ссылка)<input id="alertgtops" placeholder="GTOPS-XXXX" maxlength="300"></label>
<label class="alert-wide">Готовый текст<textarea id="alertpreview" rows="10" readonly spellcheck="false"></textarea></label></div>
<p id="alertstatus" role="status" aria-live="polite"></p>
<div class="bar"><button id="alertcopy" class="go" type="button">Скопировать оповещение</button><button id="alertselect" type="button">Выделить текст</button></div></dialog>
<dialog id="review" aria-labelledby="reviewtitle">
 <h2 id="reviewtitle">Сохранить правку комментария?</h2>
 <p id="reviewauthor"></p>
 <div class="compare"><h3 id="beforetitle">Было</h3><p id="beforetext"></p><h3 id="aftertitle">Станет</h3><p id="aftertext"></p><div id="reviewfiles"></div></div>
 <small id="reviewhint"></small>
 <form method="dialog" class="bar"><button value="cancel" autofocus>Вернуться</button><button id="reviewok" value="save" class="go">Сохранить</button></form>
</dialog>
<dialog id="tplDialog" aria-labelledby="tplTitle">
 <form id="tplForm">
 <h2 id="tplTitle">Шаблон нового инцидента</h2>
 <label>Название шаблона<input required maxlength="64" id="tplName" autocomplete="off"></label>
 <p>Выберите поля из карточки с учётом ваших правок. Остальные получат значения новой формы. Потребитель и инициатор определятся при загрузке.</p>
 <div id="tplFields"></div>
 <div class="bar"><button type="button" id="tplCancel">Отмена</button><button class="go" type="submit">Продолжить</button></div>
 </form>
</dialog>
<dialog id="dlg"><h2 id="dlgtitle">Выбор значения</h2><input id="q" aria-label="Поиск по списку" placeholder="Введите название или почту"><div id="list"></div><div class="bar"><span id="count" class="muted"></span><form method="dialog"><button>Закрыть</button></form></div></dialog>
<script>
'use strict';
const $=id=>document.getElementById(id);
let session='', formId='', ticket=null, changes={}, D={}, T={}, busy=false, view='chat', offset=0, draftDirty=false;
let draftText={}, fieldCounter=0;
let chatCaps={create:false,edit:false,reason:''}, commentDrafts=new Map(), commentAccount='';
const builtins=[
 {id:'all',name:'Все заявки',icon:'queue'},{id:'mine',name:'Назначено мне',icon:'me'},
 {id:'related',name:'Мои заявки',icon:'case'},
 {id:'teams',name:'Мои группы',icon:'people'},{id:'free',name:'Без исполнителя',icon:'history'}
];
let queueKey='',savedViews=[],activeView='all',catalog=null,queueFilter=null;
function colorTone(kind,value){
 const n=String(value??'').toLowerCase().replaceAll('ё','е').trim();
 if(!n||n==='—'||/^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(n))return 'neutral';
 if(kind==='priority'){
  if(/критич|аварийн|блокир|наивысш|critical|blocker|highest|urgent|срочн/.test(n))return 'red';
  if(/высок|high/.test(n))return 'orange';
  if(/средн|нормальн|обычн|medium|normal/.test(n))return 'amber';
  if(/низк|low|minor/.test(n))return 'green';
  if(/(^|[\s(])p?\s*0?1(?=$|[\s.):–-])/.test(n))return 'red';
  if(/(^|[\s(])p?\s*0?2(?=$|[\s.):–-])/.test(n))return 'orange';
  if(/(^|[\s(])p?\s*0?3(?=$|[\s.):–-])/.test(n))return 'amber';
  if(/(^|[\s(])p?\s*0?[45](?=$|[\s.):–-])/.test(n))return 'green';
 }else if(kind==='state'){
  if(/отмен|отклон|cancel|reject|дубликат/.test(n))return 'neutral';
  if(/ожида|приостанов|отлож|pending|waiting|on hold|hold/.test(n))return 'amber';
  if(/не\s*(реш|закры|выполн|заверш)|unresolved|переоткры|reopen/.test(n))return 'purple';
  if(/в\s*работ|обработ|выполня|выполнение|анализ|диагност|progress|working|investigat/.test(n))return 'blue';
  if(/закрыт|решен(?:а|о|ы|ный)?(?=$|[\s.,;:])|выполнен(?:а|о|ы|ный)?(?=$|[\s.,;:])|завершен|resolved|closed|done|complete/.test(n))return 'green';
  if(/назнач|принят|assigned|accepted/.test(n))return 'cyan';
  if(/нов|зарегистр|открыт|new|open|registered/.test(n))return 'purple';
 }
 return 'neutral';
}
function jiraTicketUrl(value){
 const v=String(value??'').trim();
 if(!v)return null;
 if(/^\d+$/.test(v))return 'https://sd.v-serv.ru/gistech/browse/GTOPS-'+v;
 const direct=v.match(/^(GTOPS-\d+)$/i);
 if(direct)return 'https://sd.v-serv.ru/gistech/browse/'+direct[1].toUpperCase();
 const url=v.match(/^https:\/\/sd\.v-serv\.ru\/gistech\/browse\/(GTOPS-\d+)\/?$/i);
 return url?'https://sd.v-serv.ru/gistech/browse/'+url[1].toUpperCase():null;
}
function updateJiraLink(anchor,value){
 const href=jiraTicketUrl(value);
 if(href){anchor.href=href;anchor.removeAttribute('aria-disabled');anchor.removeAttribute('tabindex');anchor.title='Открыть GTOPS в новой вкладке'}
 else{anchor.removeAttribute('href');anchor.setAttribute('aria-disabled','true');anchor.tabIndex=-1;anchor.title='Укажите номер GTOPS или ссылку'}
}
function slaDuration(sec){const n=Math.floor(Math.abs(sec)/60),h=Math.floor(n/60);return h?h+' ч '+(n%60)+' мин':n?n+' мин':sec===0?'0 мин':Math.floor(Math.abs(sec))+' с'}
function slaDisplay(sla,now=Date.now()){
 if(!sla||sla.mode==='unknown')return {text:sla?.planned_at?'Срок указан':'—',tone:'neutral',title:sla?.planned_at?'Плановая дата: '+sla.planned_at:'API не вернул подтверждённое время SLA'};
 if(sla.mode==='breached')return {text:'Просрочено',tone:'red',overdue:true,title:'Нарушение SLA подтверждено API'};
 if(sla.mode==='done')return {text:(sla.late?'Завершено с просрочкой':'Выполнено')+(Number.isFinite(sla.elapsed_seconds)?' за '+slaDuration(sla.elapsed_seconds):''),tone:sla.late?'red':sla.late===false?'green':'neutral',title:sla.completed_at?'Дата завершения: '+when(sla.completed_at):'Завершение подтверждено API'};
 if(sla.mode==='paused'&&typeof sla.seconds!=='number')return {text:'Пауза',tone:'neutral',title:'API сообщает о паузе SLA'};
 let sec;
 if(sla.mode==='deadline'&&Number.isFinite(sla.deadline_ms))sec=(sla.deadline_ms-now)/1000;
 else if((sla.mode==='remaining'||sla.mode==='paused')&&Number.isFinite(sla.seconds))sec=sla.seconds;
 else return {text:'—',tone:'neutral',title:'Нет подтверждённого времени SLA'};
 const overdue=sec<0||sla.late===true;
 const duration=slaDuration(sec);
 const tone=sla.mode==='paused'?'neutral':overdue||sec<=900?'red':sec<=3600?'orange':sec<=14400?'amber':'green';
 return {text:(sla.mode==='paused'?'Пауза · ':overdue?(sec<0?'−':'Просрочено · '):'')+duration,tone,overdue,
         title:(sla.mode==='deadline'?'До срока SLA по данным API':sla.mode==='paused'?'Остаток на паузе':'Остаток SLA на момент загрузки')+(sla.field?' · '+sla.field:'')+(overdue?' · Срок истёк':'')};
}
function refreshSlaBadge(node,sla,now=Date.now()){
 const v=slaDisplay(sla,now);node.textContent=v.text;node.title=v.title+(sla?.source==='timemanagerinstance'&&sla.planned_at?' · Плановая дата: '+when(sla.planned_at):'');
 colorControl(node,'sla','');node.classList.remove('tone-neutral');node.classList.add('tone-'+v.tone);node.classList.toggle('sla-overdue',!!v.overdue&&sla?.mode!=='paused');
}
const liveSla=new Map();
function makeSlaBadge(sla){
 const node=el('span');node.className='tag sla-badge';refreshSlaBadge(node,sla);
 if(sla?.mode==='deadline')liveSla.set(node,sla);return node;
}
setInterval(()=>{const now=Date.now();for(const [node,sla] of liveSla)if(node.isConnected)refreshSlaBadge(node,sla,now);else liveSla.delete(node)},1000);
function drawSlaCards(metrics){
 const target=$('ticketSla');target.replaceChildren();
 for(const [key,name] of [['resolution','Время решения · SLA']]){
  const m=metrics?.[key]||{};const card=el('div');card.className='sla-card';card.append(el('strong',name));
  if(Number.isFinite(m.target_seconds))card.append(el('small','Норматив: '+slaDuration(m.target_seconds)));
  if(Number.isFinite(m.target_seconds)&&m.target_seconds>0){
   const used=m.mode==='done'?m.elapsed_seconds:Number.isFinite(m.used_seconds)?m.used_seconds:Number.isFinite(m.seconds)?m.target_seconds-m.seconds:NaN;
   if(Number.isFinite(used)){const bar=el('progress');bar.max=m.target_seconds;bar.value=Math.min(bar.max,Math.max(0,used));bar.title='Использовано от норматива';card.append(bar)}
  }
  if(m.source==='timemanagerinstance'&&m.mode==='remaining')card.append(el('small','Остаток при загрузке'));
  card.append(makeSlaBadge(m));
  card.append(el('small','Плановая дата: '+(m.planned_at?when(m.planned_at):'—')));
  if(m.completed_at)card.append(el('small','Дата завершения: '+when(m.completed_at)));
  if(m.schedule)card.append(el('small','Рабочий график: '+m.schedule));
  target.append(card)
 }
}
function colorControl(control,kind,value){
 for(const tone of ['neutral','blue','cyan','amber','green','red','orange','purple'])control.classList.remove('tone-'+tone);
 control.classList.add('tone-'+colorTone(kind,value));return control;
}
function colorTag(kind,value){const node=el('span',value||'—');node.className='tag';return colorControl(node,kind,value)}
function drawTicketHead(number,state,previous=null){
 const fragment=document.createDocumentFragment();fragment.append(el('span',number));
 if(previous!==null){fragment.append(colorTag('state',previous),el('span','→'))}
 fragment.append(colorTag('state',state));$('head').replaceChildren(fragment);
}
const ALERT_GTOPS_BASE='https://sd.v-serv.ru/gistech/browse/';
const alertInputs=['alerttitle','alertregion','alertservice','alertdept','alertcause','alerthosts','alertgtops'];
let alertSnapshot=null;
function normalizeGTOPS(value){
 const v=String(value||'').trim();
 if(jiraTicketUrl(v))return jiraTicketUrl(v);
 if(!v)return ALERT_GTOPS_BASE+'GTOPS-XXXX';
 const m=v.match(/^(?:https:\/\/sd\.v-serv\.ru\/gistech\/browse\/)?(GTOPS-(?:[0-9]+|XXXX))\/?$/i);
 if(!m)return null;
 return ALERT_GTOPS_BASE+m[1].toUpperCase();
}
function formatAlert(data){
 const link=normalizeGTOPS(data.gtops);
 if(link===null)return null;
 return ['Подразделение: Дежурная смена','Тема: '+(data.title||''),
 'Предварительная причина: '+(data.cause||''),'Регион: '+(data.region||''),
 'Услуга: '+(data.service||''),'Ведомство: '+(data.department||''),
 'Хост(ы): '+(data.hosts||''),'Ссылка на GTOPS: '+link,
 'Ссылка на INC: '+data.inc_url,'Номер INC: '+data.number].join('\n');
}
function updateAlert(){
 if(!alertSnapshot)return null;
 const data={...alertSnapshot,title:$('alerttitle').value,region:$('alertregion').value,
 service:$('alertservice').value,department:$('alertdept').value,cause:$('alertcause').value,
 hosts:$('alerthosts').value,gtops:$('alertgtops').value};
 const text=formatAlert(data);
 $('alertpreview').value=text??'';
 $('alertcopy').disabled=text===null;
 $('alertselect').disabled=text===null;
 $('alertstatus').className=text===null?'error':'';
 $('alertstatus').textContent=text===null?'Введите GTOPS-1234 или корректную ссылку GTOPS.':'';
 return text;
}
function openAlert(){
 if(busy||!ticket?.notification)return;
 // Saved snapshot, never a previous ticket or pending edits.
 alertSnapshot={...ticket.notification};
 $('alerttitle').value=alertSnapshot.title||'';$('alertregion').value=alertSnapshot.region||'';
 $('alertservice').value=alertSnapshot.service||'';$('alertdept').value=alertSnapshot.department||'';
 $('alertcause').value='';$('alerthosts').value=alertSnapshot.hosts||'';$('alertgtops').value=alertSnapshot.gtops||'';
 $('alertnote').textContent='Данные из сохранённой заявки '+alertSnapshot.number+'. Проверьте причину, хосты и номер GTOPS.'+
 (Object.keys(changes).length?' Несохранённые изменения заявки не учтены.':'');
 updateAlert();$('alertdlg').showModal();$('alertcause').focus();
}
function clearAlert(){
 if($('alertdlg').open)$('alertdlg').close();
 alertSnapshot=null;
 for(const id of alertInputs)$(id).value='';
 $('alertpreview').value='';$('alertstatus').textContent='';
}
async function copyAlert(){
 const text=updateAlert();if(text===null)return;
 let copied=false;
 try{if(navigator.clipboard&&navigator.clipboard.writeText){await navigator.clipboard.writeText(text);copied=true}}catch(e){}
 if(!copied){
  $('alertpreview').focus();$('alertpreview').select();
  try{copied=document.execCommand('copy')}catch(e){}
 }
 $('alertstatus').className=copied?'':'error';
 $('alertstatus').textContent=copied?'Оповещение скопировано.':'Текст выделен. Нажмите Ctrl+C для копирования.';
}
$('copyalert').onclick=openAlert;$('alertclose').onclick=()=>$('alertdlg').close();
$('alertcopy').onclick=copyAlert;$('alertselect').onclick=()=>{$('alertpreview').focus();$('alertpreview').select()};
for(const id of alertInputs)$(id).addEventListener('input',updateAlert);
let activeSection='tc',xdata=null,xapplied=null,xhasnext=false,xoffset=0;
function resetExtra(){
 stopAuto();for(const id of ['multi','colDlg'])if($(id).open)$(id).close();
 $('multiItems').replaceChildren();$('multiSearch').value='';$('colList').replaceChildren();
 $('multiTitle').textContent=$('colHint').textContent='';
 clearAlert();pages=[];returnY=0;liveSla.clear();setDrawer(false);
 xdata=xapplied=null;xhasnext=false;xoffset=0;
 for(const id of ['ticketSla','pdetails','allTypes','xfields','xresults','xtable','xstatus','vpnresults','qTime'])$(id).replaceChildren();
 $('systemNav').open=$('typesNav').open=false;
 $('quickText').value='';$('otpcode').value='';$('otpform').hidden=true;$('auth').hidden=false;
 $('userpic').textContent='';
}
function syncPaging(){
 $('xprev').disabled=busy||!xapplied||!xoffset;
 $('xnext').disabled=busy||!xapplied||!xhasnext;
 $('xjson').disabled=busy||!xdata
}
// The narrow overlay is temporary. Only explicit desktop and queue choices persist.
const smallNav=matchMedia('(max-width: 1050px)');
let sidebarOpen=preference('sidebar',['open','closed'])==='open';
function rememberNav(key,open){
 try{localStorage.setItem('divo.'+key,open?'open':'closed')}catch{}
}
function describeToggle(button,open,label){
 button.setAttribute('aria-expanded',String(open));
 button.setAttribute('aria-label',label);
 button.title=label
}
function setDrawer(show){
 const mobile=smallNav.matches,drawer=mobile&&show,open=mobile?drawer:sidebarOpen;
 $('app').classList.toggle('navFolded',!mobile&&!sidebarOpen);
 $('nav').classList.toggle('opened',drawer);$('shade').hidden=!drawer;
 describeToggle($('menu'),open,open?'Свернуть боковое меню':'Развернуть боковое меню');
 $('menu').querySelector('use').setAttribute('href',mobile?'#i-menu':open?'#i-sidebar':'#i-sidebar-open')
}
function closeDrawer(){
 if(!$('nav').classList.contains('opened'))return;
 setDrawer(false);$('menu').focus({preventScroll:true})
}
$('navclose').onclick=$('shade').onclick=closeDrawer;
$('menu').onclick=()=>{
 if(smallNav.matches){
  if($('nav').classList.contains('opened'))closeDrawer();
  else{setDrawer(true);$('navclose').focus({preventScroll:true})}
  return
 }
 sidebarOpen=!sidebarOpen;rememberNav('sidebar',sidebarOpen);setDrawer(false)
};
smallNav.addEventListener('change',()=>setDrawer(false));
function showQueueMenu(open){
 $('views').hidden=!open;
 $('queueNavHead').classList.toggle('folded',!open);
 describeToggle($('foldQueues'),open,open?'Свернуть список очередей':'Развернуть список очередей')
}
$('foldQueues').onclick=()=>{
 const open=$('views').hidden;
 showQueueMenu(open);rememberNav('queueMenu',open)
};
setDrawer(false);
showQueueMenu(preference('queueMenu',['open','closed'])==='open');
function showSection(id){
 stopAuto();
 if(activeSection==='tq'&&id!=='tq')returnY=window.scrollY;
 if(id!==activeSection)window.scrollTo(0,0);
 activeSection=id;setDrawer(false);
 const sections={tc:'create',te:'edit',tq:'queueTab',tx:'explorerpanel',tp:'profilepanel'};
 for(const [key,section] of Object.entries(sections)){
  $(key).setAttribute('aria-pressed',String(key===id));$(section).hidden=key!==id;
 }
 $('trail').textContent=id==='te'&&ticket?ticket.number:$(id).textContent.trim();
 if(id==='tx'||id==='tp')$('systemNav').open=true;
 $('logpanel').open=false;drawViews();markTypes();scheduleAuto()
}
function tab(edit){showSection(edit==='queue'?'tq':edit?'te':'tc')}
$('tc').onclick=()=>tab(false);
$('te').onclick=()=>{tab(true);if(!ticket)$('num').focus()};
$('quick').onsubmit=e=>{
 e.preventDefault();const q=$('quickText').value.trim();if(!q||busy)return;
 run(async()=>{
  showSection('tq');if(!catalog)await loadCatalog();
   activeView='all';storeViews();drawViews();applySettings(currentView());setFilters({text:q});await loadQueue()
  $('quickText').value=''
 },'Поиск заявки…')
};
window.addEventListener('keydown',e=>{
 if(e.key==='Escape'&&!document.querySelector('dialog[open]'))closeDrawer();
 if(e.key==='/'&&!busy&&!$('app').hidden&&!document.querySelector('dialog[open]')&&
    !e.ctrlKey&&!e.metaKey&&!e.altKey&&!e.target.matches('input,textarea,select')&&$('quickText').offsetWidth){
  e.preventDefault();$('quickText').focus();$('quickText').select()
 }
});
function renderTable(target, heads, rows){
 const table=el('table');table.className='data-table';
 const head=el('thead'),hr=el('tr');for(const h of heads){const th=el('th',h);th.scope='col';hr.append(th)}head.append(hr);table.append(head);
 const body=el('tbody');for(const row of rows){const tr=el('tr');for(const value of row){const td=el('td');if(value instanceof Node)td.append(value);else td.textContent=value??'—';tr.append(td)}body.append(tr)}
 table.append(body);$(target).replaceChildren(rows.length?table:el('p','Записей нет'));
}
function pagingStatus(r){
 const n=r.returned??r.rows.length;
 return 'Страница '+(Math.floor(r.offset/30)+1)+(n?' · Показано '+(r.offset+1)+'–'+(r.offset+n):' · Нет записей')+
        (r.count===null?'': ' · Всего '+r.count)+(r.next?' · Есть ещё':'')+
        (r.paging_note?' · '+r.paging_note:'');
}
function repeatedPage(oldIds,rows){
 return oldIds.length>0&&rows.length>0&&rows.every(r=>oldIds.includes(r.id));
}
async function loadSchema(){xdata=xapplied=null;xhasnext=false;xoffset=0;$('xfields').replaceChildren();$('xresults').replaceChildren();$('xstatus').textContent='';
 const r=await call('explorer',{table:$('xtable').value,schema_only:true});
 for(const f of r.schema){const input=document.createElement('input');input.type='checkbox';input.value=f.name;input.checked=['id','name','number_task','title','state'].includes(f.name);const label=el('label');label.append(input,document.createTextNode(f.name+(f.type?' · '+f.type:'')));$('xfields').append(label)}
 syncPaging();
}
async function loadExplorer(nextOffset=0,fresh=true){
 const params=fresh?{table:$('xtable').value,fields:[...$('xfields').querySelectorAll('input:checked')].map(e=>e.value)}:xapplied;
 if(!params)return;if(fresh){xdata=xapplied=null;xhasnext=false;xoffset=0;$('xresults').replaceChildren();$('xstatus').textContent=''}
 if(!params.fields.length)throw Error('Выберите поля');
 const r=await call('explorer',{...params,offset:nextOffset});
 if(!fresh&&nextOffset>xoffset&&(r.returned===0||repeatedPage(xdata?.rows.map(x=>x.id)||[],r.rows))){
  xhasnext=false;syncPaging();notice(r.returned===0?'Следующих записей нет.':'API повторил предыдущую страницу. Обновите список.',true);return;
 }
 xdata=r;xapplied=params;xoffset=r.offset;xhasnext=r.next;
 renderTable('xresults',r.fields,r.rows.map(row=>r.fields.map(k=>{const v=row[k];return v==null?'—':typeof v==='object'?v.label||v.id||'—':String(v)})));
 $('xstatus').textContent=pagingStatus(r);syncPaging();
}
$('tx').onclick=()=>run(async()=>{showSection('tx');if(!$('xtable').options.length){const r=await call('explorertables');for(const t of r.tables)$('xtable').add(new Option(t,t));$('xtable').value='task';await loadSchema()}});
$('xtable').onchange=()=>run(loadSchema);$('xschema').onclick=()=>run(loadSchema);$('xread').onclick=()=>run(()=>loadExplorer());
$('xprev').onclick=()=>run(()=>loadExplorer(Math.max(0,xoffset-30),false));$('xnext').onclick=()=>run(()=>loadExplorer(xoffset+30,false));
$('xjson').onclick=()=>{if(xdata){journal(JSON.stringify(xdata.rows,null,2));$('logpanel').open=true}};
async function loadProfile(){const r=await call('profile');const labels={login:'Логин',contour:'Контур',id:'UUID',username:'Имя пользователя',fio:'ФИО',first_name:'Имя',last_name:'Фамилия',email:'Электронная почта',sys_label:'Профиль'};$('pdetails').replaceChildren();for(const [k,v] of Object.entries(r.profile)){const row=el('div');row.className='row';row.append(el('span',labels[k]||k),el('span',v));$('pdetails').append(row)}}
$('tp').onclick=()=>run(async()=>{showSection('tp');await loadProfile()});$('prefresh').onclick=()=>run(loadProfile);
$('checkvpn').onclick=()=>run(async()=>{
 const box=$('vpnresults');box.replaceChildren(el('small','Проверяем HTTPS без авторизации…'));
 try{
  const result=await call('checkvpn');box.replaceChildren();
  for(const x of result.contours||[]){
   const row=el('div');row.className='vpn-result';row.append(el('strong',x.host));
   const tag=el('span',x.ok?'Доступен':x.status==='certificate'?'Сертификат':x.status==='restricted'?'Доступ ограничен':'Недоступен');tag.className='tag tone-'+(x.ok?'green':['restricted','certificate'].includes(x.status)?'amber':'red');
   row.append(tag,el('small',x.message));box.append(row)
  }
  box.append(el('small',result.demo?'ДЕМО · без сетевых запросов':(result.mode==='direct'?'Прямое HTTPS через маршруты ОС':'Системные настройки прокси и маршруты ОС')+' · проверка доступности, не состояния VPN'));
 }catch(e){box.replaceChildren();throw e}
},'Проверка трёх контуров…');

$('userpic').onclick=()=>$('tp').click();
$('createQuick').onclick=()=>{tab(false);window.scrollTo(0,0);document.querySelector('#draft [data-k=title]')?.focus()};
$('templates').append($('load'),$('save'));
$('alertdlg').addEventListener('close',clearAlert);
function icon(name){
 const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),u=document.createElementNS(ns,'use');
 svg.setAttribute('class','ic');svg.setAttribute('aria-hidden','true');
 u.setAttribute('href','#i-'+name);svg.append(u);return svg
}
function currentView(){return [...builtins,...savedViews].find(v=>v.id===activeView)||builtins[0]}
function initQueues(key){
 queueKey=key?'divo.queues.'+key:'';savedViews=[];catalog=null;activeView='all';
 queueFilter=null;pages=[];stopAuto();sortKeys=['-updated'];sortWhole=false;$('sortInfo').replaceChildren();picked={};queueColumns=[...defaultCols];queueSeconds=0;
 $('qInterval').value='0';$('qAutoState').textContent='';$('queueHead').replaceChildren();
 for(const id of ['queueList','views','qType','qGroup','qPriority','qState','qLook','queueCount','queueWarnings','queueEmpty'])$(id).replaceChildren();
 $('qText').value='';$('queueName').textContent='Все заявки';$('qMore').hidden=true;
 if(!key)return;
 try{
  const prefs=JSON.parse(localStorage.getItem(queueKey)||'{}');
  if(Array.isArray(prefs.views))savedViews=prefs.views.filter(v=>v&&typeof v.name==='string'&&typeof v.id==='string'&&v.filters&&builtins.some(b=>b.id===v.filters.scope));
  activeView=prefs.active;activeView=currentView().id
 }catch{}
}
function storeViews(){
 try{localStorage.setItem(queueKey,JSON.stringify({active:activeView,views:savedViews}))}
 catch{notice('Браузер запретил сохранение. Фильтры доступны только в этой вкладке.',true)}
}
function drawViews(){
 const root=$('views');root.replaceChildren(el('h3','Очереди'));
 function item(v){
  const button=el('button',v.name,()=>run(()=>selectView(v.id),'Загрузка очереди…'));
  button.prepend(icon(v.filters?'pin':v.icon));button.dataset.view=v.id;
  button.setAttribute('aria-pressed',String(activeSection==='tq'&&activeView===v.id));
  if(v.id==='related')button.title='Я исполнитель, инициатор или потребитель';
  if(v.id==='mine')button.title='Только заявки, назначенные мне';
  if(!v.filters)return button;
  const line=el('div');line.className='viewRow';
  const remove=el('button','×',()=>run(async()=>{
   if(!confirm('Удалить сохранённую очередь «'+v.name+'» из этого браузера?'))return;
   savedViews=savedViews.filter(x=>x.id!==v.id);
   if(activeView===v.id)await selectView('all');else{storeViews();drawViews()}
  }));
  remove.className='remove';remove.title='Удалить очередь «'+v.name+'»';remove.setAttribute('aria-label',remove.title);
  line.append(button,remove);return line
 }
 root.append(...builtins.map(item));
 const title=el('div','Сохранённые');title.className='savedTitle';root.append(title,...savedViews.map(item));
 if(!savedViews.length)root.append(el('small','Настройте фильтры и нажмите «Сохранить как…».'));
 $('queueName').textContent=currentView().name;syncUpdate()
}
const dimensions=[
 ['qType','task_type','Тип заявки','Все типы'],['qGroup','work_group','Группа поддержки','Все группы'],
 ['qState','state','Статус','Все статусы'],['qPriority','priority','Приоритет','Любой приоритет'],
 ['qLook','search_fields','Искать в полях','Все поля']
];
const searchIn=[
 ['all','Все поля'],['number_task','Номер заявки'],['title','Тема'],['description','Описание'],
 ['external','Внешний номер'],['task_type','Тип заявки'],['state','Статус'],['priority','Приоритет'],
 ['work_group','Группа поддержки'],['agent','Исполнитель'],['initiator','Инициатор'],['customer','Потребитель'],
 ['service','Услуга'],['request','Сервисная операция'],['category','Категория'],['address','Адрес'],
 ['critically','Критичность'],['impact','Влияние'],['source','Источник'],['state_model','Модель статусов'],
 ['task_policy','Политика SLA'],['sla','Время решения SLA'],['sys_created_on','Дата создания'],
 ['sys_updated_on','Дата обновления'],['custom_addit_inst','Бизнес-область (стенд)'],
 ['custom_addit_org','Организация'],['extra','Дополнительные поля'],['id','ID заявки']
].map(([id,name])=>({id,name}));
const allCols=[
 ['number','Номер заявки'],['title','Тема'],['task_type','Тип заявки'],['external','Номер заявки во внешней системе (GTOPS)'],
 ['state','Статус'],['priority','Приоритет'],['sla','Время решения · SLA'],['work_group','Группа поддержки'],
 ['agent','Исполнитель'],['initiator','Инициатор'],['customer','Потребитель'],['created','Дата создания'],['updated','Дата обновления']
];
const defaultCols=allCols.slice(0,9).map(x=>x[0]).concat('created','updated');
let picked={},queueColumns=[...defaultCols],queueSeconds=0,pages=[],returnY=0;
const sortNames=Object.fromEntries(allCols);
sortNames.external='Внешний номер';
const nativeOrders={'-updated':'-sys_updated_on','-created':'-sys_created_on',created:'sys_created_on',number:'number_task'};
const collator=new Intl.Collator('ru',{numeric:true,sensitivity:'base'});
let sortKeys=['-updated'],sortWhole=false,sortDraft=[],sortPage=0,sortLength=30,sorting=false;
const bare=k=>k.replace(/^-/,'');
const flip=k=>k.startsWith('-')?k.slice(1):'-'+k;
const direction=k=>k.startsWith('-')?'↓':'↑';
function readKeys(v){
 const keys=[];
 for(const k of Array.isArray(v.sortKeys)?v.sortKeys:[]){
  if(typeof k==='string'&&Object.hasOwn(sortNames,bare(k))&&!keys.some(x=>bare(x)===bare(k)))keys.push(k)
 }
 return keys.length?keys:[Object.keys(nativeOrders).find(k=>nativeOrders[k]===v.order)||'-updated']
}
function isNative(keys){return keys.length===1&&!!nativeOrders[keys[0]]}
function sortVal(r,k){
 if(k==='created'||k==='updated'){
  const n=Date.parse(k==='created'?r.sys_created_on:r.updated);
  return Number.isFinite(n)?n:null
 }
 if(k==='sla'){
  const s=r.sla;
  if(!s)return null;
  if(s.mode==='breached')return -Number.MAX_VALUE;
  if(Number.isFinite(s.seconds))return s.seconds;
  if(s.mode==='done'&&Number.isFinite(s.elapsed_seconds))return s.elapsed_seconds;
  return null
 }
 const text=String(r[k]??'').trim();
 if(!text||text==='—')return null;
 if(k==='priority'){
  const rank=['низший','низкий','средний','высокий','очень высокий','критический','наивысший'].indexOf(text.toLowerCase());
  if(rank>=0)return '0'+rank
 }
 return text
}
function sortRows(rows,keys){
 const mapped=rows.map(r=>({r,values:keys.map(k=>sortVal(r,bare(k)))}));
 mapped.sort((a,b)=>{
  for(let i=0;i<keys.length;i++){
   const x=a.values[i],y=b.values[i];
   if(x==null||y==null){if(x===y)continue;return x==null?1:-1}
   const cmp=typeof x==='number'&&typeof y==='number'?x-y:collator.compare(x,y);
   if(cmp)return keys[i].startsWith('-')?-cmp:cmp
  }
  return collator.compare(a.r.number,b.r.number)||collator.compare(a.r.id,b.r.id)
 });
 return mapped.map(x=>x.r)
}
function sortSummary(){
 const button=$('queueOrder');
 button.textContent='Сортировка · '+sortKeys.length;
 button.title=sortKeys.map((k,i)=>(i+1)+'. '+sortNames[bare(k)]+' '+direction(k)).join('\n');
 const info=$('sortInfo');
 info.replaceChildren(...sortKeys.map((k,i)=>{
  const b=el('button',(i+1)+' · '+sortNames[bare(k)]+' '+direction(k),()=>changeKey(bare(k),true));
  b.title='Поменять направление';return b
 }));
 const hint=el('small',isNative(sortKeys)?'Вся очередь':sortWhole?'Вся очередь · ручное обновление':'Загруженные строки');
 info.append(hint)
}
function sortColumns(){
 return [...new Set([...queueColumns,...sortKeys.map(bare)])]
}
function changeKey(key,add){
 if(busy)return;
 const index=sortKeys.findIndex(x=>bare(x)===key);
 const choice=index<0?key:flip(sortKeys[index]);
 const keys=add?[...sortKeys]:[choice];
 if(add){if(index<0)keys.push(choice);else keys[index]=choice}
 applySort(keys,sortWhole)
}
function applySort(keys,whole){
 sortKeys=[...keys];sortWhole=whole&&!isNative(keys);
 sortSummary();syncUpdate();sortPage=0;sortLength=30;
 const query=filters();
 if(!queueFilter||!pages.length||query.text!==queueFilter.text||
    filterSignature({...query,sortKeys:queueFilter.sortKeys,order:queueFilter.order,sortWhole:queueFilter.sortWhole})!==filterSignature(queueFilter)||
    (isNative(keys)&&query.order!==queueFilter.order)||query.columns.some(k=>!queueFilter.columns.includes(k))||
    (sortWhole&&!pages.at(-1).snapshot)||(!sortWhole&&pages.at(-1).snapshot)){
  run(()=>loadQueue());return
 }
 stopAuto();
 queueFilter={...query,order:queueFilter.order};
 for(const page of pages)page.applied=queueFilter;
 if(pages.at(-1).snapshot)pages.at(-1).items=sortRows(pages.at(-1).items,keys);
 paintQueue();scheduleAuto()
}
function renderSort(){
 const rows=$('sortRows');rows.replaceChildren();
 function control(text,tip,fn,disabled=false){
  const b=el('button',text,fn);b.type='button';b.title=tip;b.setAttribute('aria-label',tip);b.disabled=disabled;return b
 }
 for(const [i,key] of sortDraft.entries()){
  const k=bare(key),name=sortNames[k],row=el('div');row.className='sortLine';
  const field=el('select');field.setAttribute('aria-label','Столбец '+(i+1));
  for(const [id,text] of Object.entries(sortNames)){
   if(id===k||!sortDraft.some(x=>bare(x)===id))field.add(new Option(text,id,false,id===k))
  }
  field.onchange=()=>{sortDraft[i]=(key.startsWith('-')?'-':'')+field.value;renderSort()};
  const move=j=>{[sortDraft[i],sortDraft[j]]=[sortDraft[j],sortDraft[i]];renderSort()};
  row.append(el('b',String(i+1)),field,
   control(direction(key)+(key.startsWith('-')?' Убывание':' Возрастание'),'Сменить направление · '+name,()=>{sortDraft[i]=flip(key);renderSort()}),
   control('↑','Поднять · '+name,()=>move(i-1),!i),control('↓','Опустить · '+name,()=>move(i+1),i===sortDraft.length-1),
   control('×','Убрать · '+name,()=>{sortDraft.splice(i,1);renderSort()},sortDraft.length===1));
  rows.append(row)
 }
 const add=$('sortAdd');add.replaceChildren(new Option('＋ Добавить столбец',''));
 for(const [k,name] of Object.entries(sortNames))if(!sortDraft.some(x=>bare(x)===k))add.add(new Option(name,k));
 add.disabled=add.options.length===1;
 $('sortRange').hidden=isNative(sortDraft);
 $('sortFast').hidden=!isNative(sortDraft)
}
$('queueOrder').onclick=()=>{stopAuto();sortDraft=[...sortKeys];$('sortWhole').checked=sortWhole;renderSort();$('sortDialog').showModal()};
$('sortAdd').onchange=e=>{if(e.target.value){sortDraft.push(e.target.value);renderSort()}};
$('sortReset').onclick=()=>{sortDraft=['-updated'];$('sortWhole').checked=false;renderSort()};
$('sortApply').onclick=()=>{$('sortDialog').close();applySort(sortDraft,$('sortWhole').checked)};
$('sortCancel').onclick=$('sortClose').onclick=()=>$('sortDialog').close();
$('sortDialog').onclose=scheduleAuto;
async function collectSorted(query){
 const btn=$('qStop'),status=$('qProgress'),seen=new Set(),items=[];
 let prev=null,partial=false;
 sorting=true;stopScan=false;btn.disabled=false;btn.hidden=false;btn.textContent='Остановить загрузку';
 try{
  do{
   status.textContent='Проверено заявок: '+(prev?.cursor||0)+' · Найдено: '+items.length;
   const next=await fetchQueuePage(query,prev);
   if(next.more&&next.cursor<=(prev?.cursor||0))throw Error('Акола не перешла к следующей странице.');
   if(next.items.length&&next.items.every(x=>seen.has(x.id)))throw Error('Акола вернула повторную страницу.');
   for(const x of next.items)if(!seen.has(x.id)){seen.add(x.id);items.push(x)}
   partial=partial||next.partial;prev=next;
  }while(prev.more&&!stopScan);
  const note=[prev.more?'Загрузка остановлена. Отсортирована только загруженная часть.':null,
   partial?'Часть полей недоступна.':null,prev.paging_note].filter(Boolean).join(' ');
  return {...prev,snapshot:true,more:false,items:sortRows(items,query.sortKeys),count:items.length,
    scanned:prev.cursor,paging_note:note,applied:query}
 }finally{
  sorting=false;btn.hidden=true;btn.textContent='Остановить поиск';status.textContent=''
 }
}
function snapshotStep(mode,n){
 if(mode==='prev'){sortPage=Math.max(0,sortPage-30);sortLength=30}
 else if(mode==='append')sortLength+=30;
 else if(sortPage+sortLength<n){sortPage+=sortLength;sortLength=30}
}

function listValues(raw){
 return [...new Set((Array.isArray(raw)?raw:[raw]).filter(v=>typeof v==='string'&&v))]
}
function selectedFields(k,value){
 const list=listValues(value);
 if(k!=='search_fields')return list;
 const chosen=searchIn.map(o=>o.id).filter(v=>list.includes(v));
 return chosen.length&&!chosen.includes('all')?chosen:['all']
}
function optionsFor(k){
 if(k==='search_fields')return searchIn;
 const opts=catalog?.options[k]||[];
 const missing=(picked[k]||[]).filter(v=>!opts.some(o=>o.id===v));
 return opts.concat(missing.map(id=>({id,name:'Сохранённое значение · '+id.slice(0,8)})))
}
function drawFilter([id,k,label,all]){
 const button=$(id),values=picked[k]||[];
 const opts=optionsFor(k),names=opts.filter(o=>values.includes(o.id)).map(o=>o.name);
 const active=k==='search_fields'?!values.includes('all'):values.length>0;
 button.classList.toggle('hasChoice',active);
 button.title=label+' · '+(active?names.join(', '):all);
 button.replaceChildren(el('span',active?names[0]||all:all));
 if(active&&names.length>1)button.append(el('b','+'+(names.length-1)));
 if(k==='search_fields'){
  $('qText').placeholder=active?(names.length===1?names[0]:'Поиск по выбранным полям'):'Поиск по всем полям'
 }
}
function filterSignature(f){
 return JSON.stringify([f.scope,...dimensions.map(d=>selectedFields(d[1],f[d[1]]).sort()),f.text||'',readKeys(f),!!f.sortWhole])
}
function syncUpdate(){
 const saved=currentView().filters;
 $('qUpdate').hidden=!saved||filterSignature(saved)===filterSignature(filters())
}
function filters(){
 return {scope:currentView().filters?.scope||currentView().id,...picked,text:$('qText').value.trim(),order:nativeOrders[sortKeys[0]]||'-sys_updated_on',sortKeys:[...sortKeys],sortWhole,columns:sortColumns()}
}
function setFilters(values){
 picked={};
 for(const dim of dimensions){const k=dim[1];picked[k]=selectedFields(k,values[k]);drawFilter(dim)}
 $('qText').value=values.text||'';sortKeys=readKeys(values);sortWhole=!!values.sortWhole&&!isNative(sortKeys);sortSummary();syncUpdate();markTypes()
}
function applySettings(v){
 queueColumns=Array.isArray(v.columns)?allCols.map(x=>x[0]).filter(k=>k==='number'||v.columns.includes(k)):[...defaultCols];
 queueSeconds=[10,30,60].includes(v.interval)?v.interval:0;
 $('qInterval').value=String(queueSeconds);$('qClock').classList.toggle('enabled',!!queueSeconds)
}
async function loadCatalog(refresh=false){
 const r=await call('queuecatalog',{refresh});
 r.options.work_group.sort((a,b)=>Number(r.groups.includes(b.id))-Number(r.groups.includes(a.id)));
 $('queueWarnings').textContent=r.warnings.join(' ');$('queueWarnings').hidden=!r.warnings.length;
 catalog=r;renderTypes()
}
async function selectView(id){
 activeView=id;returnY=0;showSection('tq');storeViews();window.scrollTo(0,0);
 if(!catalog)await loadCatalog();
 applySettings(currentView());setFilters(currentView().filters||{});await loadQueue()
}
function checkboxLabel(value,name,checked){
 const label=el('label'),input=el('input');input.type='checkbox';input.value=value;input.checked=checked;
 label.append(input,el('span',name));return label
}
function multiPicker(dim){
 if(busy||!catalog)return;
 const [id,k,label]=dim,dialog=$('multi'),box=$('multiItems'),search=$('multiSearch');
 const selected=new Set(picked[k]);
 const look=k==='search_fields';
 $('multiTitle').textContent=label;search.value='';search.hidden=false;
 const opts=optionsFor(k);
 const labels=opts.map(opt=>{
  const star=k==='work_group'&&catalog.groups.includes(opt.id)?'★ ':'';
  return checkboxLabel(opt.id,star+opt.name,selected.has(opt.id))
 });
 box.replaceChildren(...labels);
 function count(){
  const n=selected.size;
  $('multiCount').textContent=n?'Выбрано: '+n:look?'Выберите поле':'Без ограничений';
  $('multiApply').disabled=(look&&!n)||n>200;
  if(n>200)$('multiCount').textContent='Не более 200 значений';
  $('multiClear').disabled=!n
 }
 box.onchange=e=>{
  const x=e.target;
  if(look&&x.checked){
   if(x.value==='all')selected.clear();else selected.delete('all')
  }
  if(x.checked)selected.add(x.value);else selected.delete(x.value);
  for(const l of labels)l.firstChild.checked=selected.has(l.firstChild.value);
  count()
 };
 $('multiClear').onclick=()=>{selected.clear();for(const l of labels)l.firstChild.checked=false;count()};
 const normalize=s=>s.toLocaleLowerCase().replaceAll('ё','е').trim();
 search.oninput=()=>{
  const text=normalize(search.value);
  for(const l of labels)l.hidden=!normalize(l.textContent).includes(text);
  $('multiEmpty').hidden=labels.some(l=>!l.hidden)
 };
 search.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('multiApply').click()}};
 $('multiApply').onclick=()=>{
  picked[k]=[...selected];drawFilter(dim);dialog.close();syncUpdate();
  run(()=>loadQueue(),'Применение фильтров…')
 };
 count();search.oninput();stopAuto();dialog.showModal();box.scrollTop=0;
 search.focus()
}
for(const dim of dimensions)$(dim[0]).onclick=()=>multiPicker(dim);
$('multiClose').onclick=$('multiCancel').onclick=()=>$('multi').close();
$('colClose').onclick=$('colCancel').onclick=()=>$('colDlg').close();
for(const id of ['multi','colDlg']){
 $(id).onclose=()=>scheduleAuto();
 $(id).onclick=e=>{
  if(e.target!==$(id))return;
  const r=e.target.getBoundingClientRect();
  if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)e.target.close()
 }
}
function drawColumnChoices(columns){
 $('colList').replaceChildren(...allCols.map(([key,name])=>{
  const l=checkboxLabel(key,name,columns.includes(key));l.firstChild.disabled=key==='number';l.dataset.col=key;
  return l
 }))
}
$('qColumns').onclick=()=>{
 const v=currentView();
 $('colHint').textContent=v.filters?'Настройки сохранятся для очереди «'+v.name+'».':'Выберите поля, затем нажмите «Сохранить как…» в очереди, чтобы запомнить этот вид.';
 $('colApply').textContent=v.filters?'Сохранить':'Применить';
 drawColumnChoices(queueColumns);stopAuto();$('colDlg').showModal()
};
$('colReset').onclick=()=>drawColumnChoices(defaultCols);
$('colApply').onclick=()=>{
 queueColumns=[...$('colList').querySelectorAll('input:checked')].map(e=>e.value);
 const v=currentView();
 if(v.filters){v.columns=[...queueColumns];storeViews()}
 $('colDlg').close();
 run(async()=>{
  if(!queueFilter||!pages.length){await loadQueue();return}
  queueFilter={...queueFilter,columns:sortColumns()};
  paintQueue();await refreshWindow()
 },'Обновление столбцов…')
};
$('qInterval').onchange=()=>{
 const seconds=Number($('qInterval').value),v=currentView();
 if(v.filters&&!confirm((seconds?'Обновлять каждые '+seconds+' с':'Выключить автообновление')+' для очереди «'+v.name+'»?')){
  $('qInterval').value=String(queueSeconds);return
 }
 stopAuto();queueSeconds=seconds;
 $('qClock').classList.toggle('enabled',!!seconds);
 if(v.filters){v.interval=seconds;storeViews()}
 autoState('');scheduleAuto()
};
function queueTime(raw){
 if(!raw)return el('time','—');
 const date=new Date(String(raw).replace(' ','T'));
 if(!Number.isFinite(date.getTime()))return el('time',String(raw));
 const fmt={timeZone:'Europe/Moscow'};
 const day=date.toLocaleDateString('ru-RU',fmt);
 const clock=date.toLocaleTimeString('ru-RU',{...fmt,hour:'2-digit',minute:'2-digit'});
 const node=el('time',day);node.dateTime=date.toISOString();
 node.title=day+' '+date.toLocaleTimeString('ru-RU',fmt)+' МСК';
 node.append(el('small',clock+' МСК'));return node
}
function tableColumns(){
 const use=k=>queueColumns.includes(k);
 const groups=use('work_group')&&use('agent');
 const cols=[['number',use('title')?'Заявка':'Номер',use('title')?210:137,use('title')?2.45:1.2]];
 if(use('external'))cols.push(['external','Внешний №',109,1.05]);
 if(use('state'))cols.push(['state','Статус',126,1.15]);
 if(use('priority'))cols.push(['priority','Приоритет',91,.85]);
 if(use('sla'))cols.push(['sla','Решение · SLA',102,1]);
 if(use('work_group'))cols.push(['work_group',groups?'Группа и исполнитель':'Группа',138,1.36]);
 if(!groups&&use('agent'))cols.push(['agent','Исполнитель',119,1.2]);
 for(const [k,name] of [['initiator','Инициатор'],['customer','Потребитель']])if(use(k))cols.push([k,name,125,1.2]);
 if(use('created'))cols.push(['created','Дата создания',111,.92]);
 if(use('updated'))cols.push(['updated','Обновлена',99,.86]);
 return cols
}
function drawHead(cols){
 const head=$('queueHead');
 head.replaceChildren(...cols.map(([key,title])=>{
  const index=sortKeys.findIndex(k=>bare(k)===key);
  const name=key==='work_group'?'Группа':key==='number'?'Номер':title;
  const span=el('button',name+(index<0?' ↕':' '+direction(sortKeys[index])+(index+1)),e=>changeKey(key,e.shiftKey));
  span.className='sortHead'+(index<0?'':' active');span.type='button';
  span.title=sortNames[key]+' · Щелчок — сортировать, Shift + щелчок — добавить столбец';
  span.setAttribute('aria-label',sortNames[key]+(index<0?'':', уровень '+(index+1)+(sortKeys[index].startsWith('-')?', по убыванию':', по возрастанию')));
  if(key==='work_group'&&queueColumns.includes('agent'))span.textContent=span.textContent.replace('Группа','Группа и исполнитель');
  if(key==='number'&&queueColumns.includes('title'))span.textContent=span.textContent.replace('Номер','Заявка');
  return span
 }));
 const table=$('queueTable');
 table.style.setProperty('--tracks',cols.map(x=>'minmax('+x[2]+'px,'+x[3]+'fr)').join(' '));
 table.style.setProperty('--min-table',cols.reduce((sum,c)=>sum+c[2]+10,22)+'px')
}
function externalCell(x,change){
 const text=typeof x.external==='string'?x.external.trim():null;
 const href=jiraTicketUrl(text),name=href?href.split('/').at(-1):text;
 const value=el(href?'a':'span',name||(text===null?'Нет данных':'Не указан'));
 value.className='extValue'+(change?' justAdded':'')+(text?' hasNumber':'');
 if(href){
  value.href=href;value.target='_blank';value.rel='noopener noreferrer';
  value.title='Открыть '+name+' в Jira';value.append(icon('external'))
 }else value.title=text===null?'Акола не вернула внешний номер или нет доступа к полю':text||'Поле внешнего номера пустое';
 return value
}
function queueRow(x,cols,change){
 const line=el('div');line.className='qrow';line.dataset.number=x.number;line.dataset.id=x.id;
 const open=()=>run(async()=>{returnY=window.scrollY;await openTicket(x.number,x.id)},'Открытие заявки…');
 line.onclick=e=>{if(!busy&&!e.target.closest('a,button')&&!window.getSelection()?.toString())open()};
 const subject=el('button','',open);subject.className='subject';
 const key=el('strong',x.number),type=x.task_type&&!looksLikeId(x.task_type)?x.task_type:'';
 const incident=type?/инцидент/i.test(type):x.number.startsWith('INC');
 key.prepend(icon(incident?'incident':'check'));
 if(queueColumns.includes('task_type')&&type)key.append(el('small',type));
 subject.append(key);
 if(x.matched_field){
  const hit=el('small','Найдено · '+x.matched_field);hit.className='matchField';subject.append(hit)
 }
 if(queueColumns.includes('title'))subject.append(el('span',x.title||'Без темы'));
 const joined=queueColumns.includes('agent')&&queueColumns.includes('work_group');
 for(const [k,name] of cols){
  const cell=el('div');cell.className='qCell';cell.dataset.col=k;cell.dataset.label=name;
  if(k==='number')cell.append(subject);
  else if(k==='external')cell.append(externalCell(x,change));
  else if(k==='state'||k==='priority'){
   const tag=colorTag(k,x[k]);if(k==='priority')tag.classList.add('rank');cell.append(tag)
  }else if(k==='sla')cell.append(makeSlaBadge(x.sla));
  else if(k==='work_group'||k==='agent'){
   if(k==='work_group')cell.append(el('span',x.group||'Без группы'));
   if(joined||k==='agent'){
    const agent=el(joined?'small':'span',x.agent||'Без исполнителя');
    if(!x.agent)agent.className='emptyAgent';
    cell.append(agent)
   }
  }else if(k==='created'||k==='updated')cell.append(queueTime(k==='updated'?x.updated:x.sys_created_on));
  else cell.append(el('span',x[k]||'—'));
  line.append(cell)
 }
 return line
}
function looksLikeId(s){return /^[a-f0-9-]{36}$/i.test(s)}
function markTypes(){
 for(const button of $('allTypes').children)
  button.setAttribute('aria-pressed',String(activeSection==='tq'&&!!button.dataset.type&&(picked.task_type||[]).includes(button.dataset.type)))
}
function renderTypes(){
 const root=$('allTypes');root.replaceChildren();
 for(const opt of [{id:'',name:'Все типы'},...catalog.options.task_type]){
  const button=el('button',opt.name,()=>run(async()=>{
   showSection('tq');activeView='all';storeViews();drawViews();
   applySettings(currentView());setFilters({task_type:opt.id});await loadQueue()
  }));
  button.dataset.type=opt.id;
  button.prepend(icon(/инцидент/i.test(opt.name)?'incident':'check'));root.append(button)
 }
 markTypes()
}
$('typesNav').ontoggle=()=>{
 if($('typesNav').open&&!busy&&session&&!catalog)run(()=>loadCatalog(),'Получение типов…')
};
function queueButtons(){
 const snap=pages.at(-1);
 if(snap?.snapshot){
  $('qPrev').hidden=sortPage===0;
  $('qNext').hidden=$('qMore').hidden=sortPage+sortLength>=snap.items.length;return
 }
 $('qPrev').hidden=pages.length<2;
 const done=!pages.length||!pages.at(-1).more;
 $('qNext').hidden=$('qMore').hidden=done
}
let autoTimer=null,autoRequest=null;
function autoState(message,failed=false){
 $('qAutoState').textContent=message;
 $('qAutoState').classList.toggle('syncError',failed)
}
function stopAuto(){
 clearTimeout(autoTimer);autoTimer=null;
 if(autoRequest){autoRequest.abort();autoRequest=null;autoState('')}
}
function canRefresh(){
 return !queueFilter?.sortWhole&&!(queueFilter?.text&&queueFilter.search_fields?.some(k=>!['number_task','title'].includes(k)))&&queueSeconds>0&&session&&activeSection==='tq'&&!$('app').hidden&&!document.hidden&&
    !busy&&!document.querySelector('dialog[open]')&&queueFilter&&pages.length
}
function scheduleAuto(){
 clearTimeout(autoTimer);autoTimer=null;
 if(!autoRequest&&canRefresh())autoTimer=setTimeout(tickQueue,1000*queueSeconds)
}
async function tickQueue(){
 if(autoRequest||!canRefresh()){scheduleAuto();return}
 const request=new AbortController();autoRequest=request;autoState('Обновляем…');
 try{
  await refreshWindow(request.signal)
 }catch(e){
  if(!session&&e.name!=='AbortError')notice(e.message,true);
  else if(!request.signal.aborted)autoState('Список не обновился. Повторим через '+queueSeconds+' с.',true)
 }finally{
  if(autoRequest===request){autoRequest=null;scheduleAuto()}
 }
}
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){stopAuto();return}
 if(canRefresh()&&Date.now()-pages.at(-1).fetched>=queueSeconds*1000)tickQueue();else scheduleAuto()
});
window.addEventListener('pagehide',stopAuto);
window.addEventListener('pageshow',scheduleAuto);
function pageStart(){
 let start=pages.length-1;
 while(start>0&&pages[start].append)start--;
 return start
}
function paintQueue(changed=new Set()){
 const last=pages.at(-1);if(!last)return;
 const start=pageStart(),cols=tableColumns();
 const batch=pages.slice(start).flatMap(r=>r.items);
 const rows=last.snapshot?last.items.slice(sortPage,sortPage+sortLength):isNative(sortKeys)?batch:sortRows(batch,sortKeys);
 const box=$('queueScroll'),left=box.scrollLeft,host=$('queueList');
 const top=Math.max(0,document.querySelector('header').getBoundingClientRect().bottom);
 const anchor=[...host.children].find(r=>r.getBoundingClientRect().bottom>top);
 const anchorY=anchor?.getBoundingClientRect().top;
 const focused=document.activeElement,focusId=focused?.closest('#queueList .qrow')?.dataset.id;
 drawHead(cols);
 const nodes=rows.map(x=>queueRow(x,cols,changed.has(x.id)));
 host.replaceChildren(...nodes);box.scrollLeft=left;
 const numbers=last.snapshot?String(1+Math.floor(sortPage/30))+(sortLength>30?'–'+Math.ceil((sortPage+rows.length)/30):''):start===pages.length-1?String(start+1):(start+1)+'–'+pages.length;
 $('queueCount').textContent='Стр. '+numbers+'  ·  Показано заявок: '+rows.length+(last.scanned?' · Проверено: '+last.scanned:'')+
   (last.count!=null?' из '+last.count:'')+(last.paging_note?' · '+last.paging_note:'');
 $('queueEmpty').textContent=last.more?'Совпадений пока нет. Продолжите поиск кнопкой «Далее».':'По доступным полям совпадений нет.';
 $('queueEmpty').hidden=rows.length>0;
 $('qTime').textContent='Обновлено в '+new Date(last.fetched).toLocaleTimeString('ru',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
 if(focusId){
  const target=nodes.find(el=>el.dataset.id===focusId);
  target?.querySelector(focused.tagName==='A'?'a':'button')?.focus({preventScroll:true})
 }
 if(anchor&&anchorY<=top){
  const next=nodes.find(el=>el.dataset.id===anchor.dataset.id);
  if(next)window.scrollBy(0,next.getBoundingClientRect().top-anchorY)
 }
 queueButtons();markTypes();syncUpdate()
}
let stopScan=false;
$('qStop').onclick=()=>{stopScan=true;$('qProgress').textContent='Завершаю текущую страницу…'};
async function searchPages(query,prev){
 const wide=query.text&&query.search_fields?.some(k=>!['number_task','title'].includes(k));
 if(!wide)return fetchQueuePage(query,prev);
 const button=$('qStop'),status=$('qProgress');
 stopScan=false;button.hidden=false;button.disabled=false;
 let last=prev,partial=false,scanned=0;
 try{
  do{
   status.textContent='Ищу в заявках… Проверено: '+scanned;
   const r=await fetchQueuePage(query,last);
   if(r.more&&r.cursor<=(last?.cursor||0))throw Error('Акола повторила страницу');
   scanned+=r.scanned||0;partial=partial||r.partial;
   last=r;
   if(r.items.length||!r.more||stopScan||r.paging_note&&!r.partial)break
  }while(true);
  if(partial&&!last.partial)last.paging_note=(last.paging_note||'')+' Часть полей недоступна.';
  last.scanned=scanned;
  if(last.more)last.paging_note=(last.paging_note||'')+(stopScan?' Поиск остановлен.':' Есть ещё заявки для проверки.');
  return last
 }finally{button.hidden=true;status.textContent=''}
}
async function fetchQueuePage(query,prev,signal){
 const result=await call('queue',{...query,offset:prev?.cursor||0,source:prev?.source||'auto'},[],signal);
 delete result.rows;result.fetched=Date.now();result.applied=query;return result
}
async function refreshWindow(signal){
 if(!pages.length||!queueFilter)return;
 if(queueFilter.sortWhole){
  if(signal)return;
  const result=await collectSorted(queueFilter);
  sortPage=Math.min(sortPage,Math.max(0,Math.floor((result.items.length-1)/30)*30));
  pages=[result];paintQueue();return
 }
 const start=pageStart(),query=queueFilter;
 const before=new Map(pages.slice(start).flatMap(p=>p.items.map(x=>[x.id,x.external])));
 const updates=[],seen=new Set(),changed=new Set();
 let prev=pages[start-1];
 for(let i=start;i<pages.length;i++){
  const result=query.text&&!signal?await searchPages(query,prev):await fetchQueuePage(query,prev,signal);
  if(signal?.aborted||query!==queueFilter)return;
  if(prev&&result.more&&result.cursor<=prev.cursor)throw Error('Акола повторила страницу.');
  if(result.items.length&&result.items.every(x=>seen.has(x.id)))throw Error('Акола повторила страницу.');
  result.items=result.items.filter(x=>!seen.has(x.id));
  for(const x of result.items){
   seen.add(x.id);
   if(x.external&&before.get(x.id)!==undefined&&before.get(x.id)!==x.external)changed.add(x.id)
  }
  result.append=i>start;updates.push(result);prev=result;
  if(!result.more)break
 }
 if(signal?.aborted||query!==queueFilter)return;
 pages.splice(start,pages.length-start,...updates);
 paintQueue(changed);autoState(changed.size?'Обновлены внешние номера: '+changed.size:'')
}
async function loadQueue(mode='fresh'){
 if(mode!=='fresh'&&pages.at(-1)?.snapshot){
  snapshotStep(mode,pages.at(-1).items.length);paintQueue();if(mode!=='append')window.scrollTo(0,0);return
 }
 autoState('');
 if(mode==='prev'&&pages.length>1){
  pages.pop();
  if((queueSeconds&&!queueFilter?.text)||JSON.stringify(pages.at(-1).applied.columns)!==JSON.stringify(sortColumns())){
   try{await refreshWindow()}catch(e){paintQueue();throw e}
  }else paintQueue();
  window.scrollTo(0,0);return
 }
 const fresh=mode==='fresh'||!pages.length;
 if(fresh){
  sortPage=0;sortLength=30;pages=[];queueFilter=filters();$('queueList').replaceChildren();drawHead(tableColumns());queueButtons();
  $('queueEmpty').hidden=true;$('qTime').textContent='';$('queueCount').textContent='Загрузка…';markTypes();syncUpdate()
 }
 const prev=pages.at(-1);
 try{
  if(!queueFilter&&prev)queueFilter={...prev.applied,columns:sortColumns()};
  const result=queueFilter.sortWhole?await collectSorted(queueFilter):await searchPages(queueFilter,prev);
  if(!fresh){
   const ids=new Set(pages.flatMap(p=>p.items.map(x=>x.id)));
   const repeated=result.items.length&&result.items.every(x=>ids.has(x.id));
   if(repeated||result.cursor<=prev.cursor){
    prev.more=false;paintQueue();notice('API не вернул новых заявок. Обновите список.',true);return
   }
   result.items=result.items.filter(x=>!ids.has(x.id))
  }
  result.append=mode==='append'&&!fresh;pages.push(result);
  paintQueue();if(mode==='next')window.scrollTo(0,0)
 }catch(e){if(fresh){queueFilter=null;$('queueCount').textContent='Не удалось обновить очередь'}throw e}
}
async function returnQueue(){
 if(activeSection==='tq')returnY=window.scrollY;
 showSection('tq');
 if(!catalog)await selectView(activeView);
 else if(!pages.length){
  applySettings(currentView());setFilters(currentView().filters||{});await loadQueue()
 }else if(!queueFilter||(queueSeconds&&!queueFilter.text&&!queueFilter.sortWhole)){
  if(!queueFilter)queueFilter={...pages.at(-1).applied,columns:sortColumns()};
  await refreshWindow()
 }
 window.scrollTo(0,returnY)
}
$('tq').onclick=$('backqueue').onclick=()=>run(returnQueue,'Загрузка очереди…');
$('qRefresh').onclick=()=>run(async()=>{
 const values=filters();await loadCatalog(true);setFilters(values);
 if(queueFilter&&pages.length&&filterSignature(values)===filterSignature(queueFilter))await refreshWindow();
 else await loadQueue()
},'Обновление очереди…');
$('qMore').onclick=()=>run(()=>loadQueue('append'));
$('qNext').onclick=()=>run(()=>loadQueue('next'));
$('qPrev').onclick=()=>run(()=>loadQueue('prev'));
$('queueSearch').onsubmit=e=>{e.preventDefault();run(()=>loadQueue())};

$('qText').oninput=syncUpdate;
$('qText').onsearch=()=>{if(!$('qText').value)run(()=>loadQueue())};
$('qClear').onclick=()=>run(async()=>{
 setFilters({});await loadQueue()
});
async function saveView(update){
 const name=update?currentView().name:prompt('Имя очереди. Фильтры, столбцы и интервал сохранятся в этом браузере для текущего аккаунта и контура.')?.trim();
 if(!name)return;
 if(name.length>60||builtins.some(v=>v.name.toLowerCase()===name.toLowerCase()))throw Error('Выберите другое имя длиной до 60 символов.');
 const old=savedViews.find(v=>v.name.toLowerCase()===name.toLowerCase());
 if(!confirm((old?'Заменить параметры очереди':'Сохранить очередь')+' «'+name+'»?'))return;
 const query=filters();delete query.columns;
 const v={name,id:old?.id||newRequestId(),filters:query,columns:[...queueColumns],interval:queueSeconds};
 if(old)savedViews[savedViews.indexOf(old)]=v;else savedViews.push(v);
 await selectView(v.id)
}
$('qSave').onclick=()=>run(()=>saveView(false));
$('qUpdate').onclick=()=>run(()=>saveView(true));
const selections=new Map();
function basket(which){
 if(which==='draft')return 'draft';
 return ticket?which+'.'+ticket.id:''
}
function selected(which){return selections.get(basket(which))||[]}
function sizeText(n){return n<1024?n+' Б':n<1048576?(n/1024).toFixed(1)+' КиБ':(n/1048576).toFixed(1)+' МиБ'}
function fileLine(file){
 const line=el('div');line.append(icon('clip'),el('span',file.name),el('small',sizeText(file.size)));return line
}
function renderFiles(which){
 const list=$(which+'Picked'),key=basket(which),files=selected(which);
 list.replaceChildren(...files.map((file,i)=>{
  const line=fileLine(file),b=el('button','×',()=>{
   if(busy||!confirm('Убрать «'+file.name+'» из списка отправки?'))return;
   files.splice(i,1);if(!files.length)selections.delete(key);
   if(which==='chat')commentDraft().request=null;
   renderFiles(which)
  });
  b.setAttribute('aria-label','Убрать '+file.name);line.append(b);return line
 }));
 if(which==='ticket')$('pushFiles').hidden=!files.length
}
for(const which of ['draft','ticket','chat']){
 const input=$(which+'Input');
 $(which+'Pick').onclick=()=>input.click();
 input.onchange=()=>{
  const key=basket(which),files=[...selected(which),...input.files];input.value='';
  if(!key||busy||!files.length)return;
  if(files.length>10||files.some(f=>!f.size)||files.reduce((s,f)=>s+f.size,0)>25*1024*1024){
   notice('Выберите до 10 непустых файлов общим размером до 25 МиБ.',true);return
  }
  if(new Set(files.map(f=>f.name.toLowerCase())).size!==files.length){notice('В списке уже есть файл с таким именем.',true);return}
  selections.set(key,files);if(which==='chat')commentDraft().request=null;
  renderFiles(which);notice()
 }
}
function requireScope(a,d){
 if(['commentcreate','commentedit','upload'].includes(a)||(a==='save'&&d.source==='ticket'))return {...d,ticket_id:ticket.id,revision:ticket.revision};
 return {...d,form_id:formId}
}
async function approved(a,d,which,preview){
 const files=which?[...selected(which)]:[];
 const manifest=[];
 for(const file of files){
  const digest=await crypto.subtle.digest('SHA-256',await file.arrayBuffer());
  manifest.push({name:file.name,size:file.size,sha256:[...new Uint8Array(digest)].map(n=>n.toString(16).padStart(2,'0')).join('')})
 }
 const payload=requireScope(a,{...d,files:manifest});
 const prepared=await call('preparewrite',{action:a,payload});
 if(!await reviewWrite({...preview,files}))return null;
 $('busy').textContent=files.length?'Отправка файлов…':'Сохранение…';
 const r=await call(a,{...payload,approval:prepared.approval},files);
 if(which){
  const key=basket(which),remaining=files.slice(r.uploaded?.length??files.length);
  if(a==='create'){
   selections.delete(key);
   if(r.pending_ticket&&remaining.length)selections.set('ticket.'+r.pending_ticket,remaining)
  }else if(remaining.length)selections.set(key,remaining);
  else selections.delete(key);
  renderFiles(which)
 }
 if(r.warning)notice([r.message,r.warning].filter(Boolean).join('\n'),true);
 return r
}
async function attached(){
 const r=await call('attachments');
 $('attached').textContent=r.items.length?r.items.map(n=>'• '+n).join('\n')+(r.more?'\nПоказаны первые 100 записей.':''):'Акола не вернула вложений для этой заявки.'
}
$('listFiles').onclick=()=>run(attached,'Чтение вложений…');
$('pushFiles').onclick=()=>run(async()=>{
 const r=await approved('upload',{},'ticket',{title:'Прикрепить файлы к заявке?',context:ticket.number,
  text:T.title?.v||ticket.number,hint:'Вложения станут доступны по правилам доступа к заявке. Несохранённые изменения полей не отправляются.',submit:'Прикрепить'});
 if(r?.uploaded?.length){
  queueFilter=null;
  $('attached').textContent='Загрузка подтверждена: '+r.uploaded.map(f=>f.name).join(', ')
 }
},'Подготовка вложений…');
const narrow=matchMedia('(max-width: 960px)');
function choice(group, key, initial, apply){
 const buttons=[...$(group).querySelectorAll('button')];
 function select(value){
  for(const button of buttons)button.setAttribute('aria-pressed',String(button.dataset[key]===value));
  apply(value);
 }
 for(const button of buttons)button.onclick=()=>{
  const value=button.dataset[key];
  try{localStorage.setItem('divo.'+key,value)}catch{}
  select(value)
 };
 select(initial)
}
choice('theme','theme',themePreference,value=>{themePreference=value;applyTheme()});
darkMode.addEventListener('change',applyTheme);
function updateJump(){
 $('jump').hidden=!ticket||(!narrow.matches&&$('workspace').dataset.layout==='side')
}
choice('layout','layout',preference('layout',['side','bottom']),value=>{
 $('workspace').dataset.layout=value;
 updateJump()
});
narrow.addEventListener('change',updateJump);
$('jump').onclick=()=>{
 $('side').focus({preventScroll:true});
 $('side').scrollIntoView({block:'start'})
};
function showPassword(show){
 $('pass').type=show?'text':'password';
 $('reveal').title=show?'Скрыть пароль':'Показать пароль';
 $('reveal').setAttribute('aria-label',$('reveal').title);
 $('reveal').querySelector('use').setAttribute('href',show?'#i-hide':'#i-eye')
}
$('reveal').onclick=()=>showPassword($('pass').type==='password');
function signedIn(login=''){
 startHeartbeat(!!login);
 const active=!!login;
 document.body.classList.toggle('authed',active);
 for(const id of ['menu','quick','userpic','createQuick'])$(id).hidden=!active;
 $('welcome').hidden=active;
 $('app').hidden=$('account').hidden=$('logout').hidden=!active;
 $('who').textContent=login;
 $('domain').textContent=active?new URL($('contour').value).hostname:'';
 $('pass').value='';showPassword(false)
}
function updateVisibility(){
 const external=$('commentext').checked;
 $('commentbox').classList.toggle('public',external);
 $('visibility').textContent=external?'Для потребителя':'Только для сотрудников'
}
function commentDraft(){if(!ticket)return null;if(!commentDrafts.has(ticket.id))commentDrafts.set(ticket.id,{text:'',id:null,revision:null,request:null,extint:false});return commentDrafts.get(ticket.id)}
function commentDirty(){return [...commentDrafts.values()].some(d=>d.text.trim())}
function syncComment(){
 const d=commentDraft();$('commentbox').hidden=!ticket||view!=='chat';
 $('commenttext').value=d?.text||'';
 $('commentext').checked=d?.extint===true;updateVisibility();$('commentext').disabled=busy||!!d?.id;
 $('commentcount').textContent=(d?.text.length||0)+' / 5000';
 $('commentheading').textContent=d?.id?'Редактирование комментария':'Новый комментарий';
 $('editinfo').textContent=d?.id?editInfo(d):'';
 $('editinfo').classList.toggle('foreign',!!d?.foreign);
 $('commentsend').textContent=d?.id?'Сохранить':'Отправить';
 $('commentcancel').hidden=!d?.id;
 $('chatfiles').hidden=!!d?.id;renderFiles('chat');
 const allowed=d?.id?chatCaps.edit:chatCaps.create;
 $('commentsend').disabled=busy||!allowed||!d?.text.trim()||d.text.length>5000;
 $('commentnote').textContent=allowed?(d?.id?'Ctrl + Enter — сохранить':'Ctrl + Enter — отправить'):(chatCaps.reason||'Права на запись не подтверждены. Черновик можно сохранить в поле.');
}
function editInfo(d){
 return [d.foreign?'Комментарий другого автора':'Ваш комментарий',d.by||'Автор не указан',when(d.at),
         d.extint?'Для потребителя':'Внутренний'].join(' · ')
}
async function editComment(x){
 if(!x.can_edit||!chatCaps.edit||busy)return;
 const d=commentDraft();
 if(selected('chat').length){notice('Перед редактированием отправьте или уберите файлы нового комментария.',true);return}
 if(d.text.trim()&&!confirm('Заменить текущий черновик текстом комментария?'))return;
 let ready=false;
 await run(async()=>{
  const {editing}=await call('commentprepare',{message_id:x.id});
  Object.assign(d,editing,{original:editing.text,request:null});
  ready=true
 },'Проверка комментария и доступных методов…');
 if(ready)$('commenttext').focus()
}
function reviewWrite({title,context,text,original,hint,submit,files=[],foreign=false}){
 const dlg=$('review');
 $('reviewtitle').textContent=title;
 $('reviewauthor').textContent=[ $('domain').textContent,context ].filter(Boolean).join(' · ');
 $('reviewauthor').classList.toggle('foreign',foreign);
 $('beforetitle').hidden=original===undefined;
 $('beforetext').textContent=original||'';
 $('aftertitle').textContent=original===undefined?'':'Станет';
 $('aftertext').textContent=text||'';
 $('reviewfiles').replaceChildren(...files.map(fileLine));
 const summary=files.length?'Вложений: '+files.length+' · '+sizeText(files.reduce((sum,f)=>sum+f.size,0))+'. ':'';
 $('reviewhint').textContent=summary+(hint||'');
 $('reviewok').textContent=submit||'Подтвердить';
 dlg.querySelector('.compare').scrollTop=0;
 dlg.returnValue='';
 return new Promise(resolve=>{
  dlg.onclose=()=>{
   const accepted=dlg.returnValue==='save';
   $('beforetext').textContent=$('aftertext').textContent=$('reviewauthor').textContent='';
   $('reviewfiles').replaceChildren();resolve(accepted)
  };
  dlg.showModal()
 })
}
function newRequestId(){
 if(crypto.randomUUID)return crypto.randomUUID();
 const b=crypto.getRandomValues(new Uint8Array(16));b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;
 const h=[...b].map(x=>x.toString(16).padStart(2,'0')).join('');return h.slice(0,8)+'-'+h.slice(8,12)+'-'+h.slice(12,16)+'-'+h.slice(16,20)+'-'+h.slice(20)
}
function el(tag, text='', fn){const e=document.createElement(tag);e.textContent=text;if(fn)e.onclick=fn;return e}
function notice(text='',error=false){
 $('notice').textContent=text;$('notice').className=error?'error':'';$('dismiss').hidden=!text
}
$('dismiss').onclick=()=>notice();
function journal(text){if(!text)return;$('log').textContent=text;$('logpanel').hidden=false}
function setBusy(value,text=''){if(value)stopAuto();busy=value;$('busy').textContent=value?text:'';$('busy').classList.toggle('working',value);
 document.querySelectorAll('main button,main input,main textarea,main select').forEach(e=>e.disabled=value);
 for(const e of document.querySelectorAll('header button,header input'))e.disabled=value;
 syncComment();syncPaging();if(!value)scheduleAuto()}
async function run(fn,text='Загрузка…'){if(busy)return;setBusy(true,text);notice();try{await fn()}catch(e){notice(e.message||String(e),true)}finally{setBusy(false)}}
function loggedOut(clear=true){resetExtra();initQueues('');if(clear){selections.clear();commentDrafts.clear();commentAccount=''}chatCaps={create:false,edit:false,reason:''};session='';formId='';ticket=null;changes={};D={};T={};draftDirty=false;draftText={};
 signedIn();$('attached').textContent='';renderFiles('draft');view='chat';$('workspace').hidden=true;updateJump();
 $('draft').replaceChildren();$('ticket').replaceChildren();$('head').textContent='';$('dirty').textContent='';$('eb').hidden=true;
 $('side').hidden=true;$('hist').replaceChildren();syncComment();$('num').value='';$('log').textContent='';$('logpanel').hidden=true}
let beatTimer, beatActive=false, beatDelay=5000, beatLost=false, beatOwner='',beatLast=0;
function planBeat(ms){
 clearTimeout(beatTimer);
 if(beatOwner&&beatOwner===session)beatTimer=setTimeout(probeConnection,ms)
}
function connectionLabel(text,lost=false){
 $('connection').textContent=text;$('connection').classList.toggle('lost',lost)
}
function startHeartbeat(active){
 beatOwner=active?session:'';
 beatLost=false;beatDelay=5000;beatLast=Date.now();
 connectionLabel(active?'На связи':'');planBeat(60000)
}
function connectionLost(){
 if(!beatOwner||beatOwner!==session||beatLost)return;
 beatLost=true;connectionLabel('Восстанавливаем связь…',true);planBeat(beatDelay)
}
async function probeConnection(){
 const owner=beatOwner;
 if(!owner||owner!==session)return;
 if(beatActive){planBeat(3000);return}
 beatActive=true;
 const ctrl=new AbortController(),limit=setTimeout(()=>ctrl.abort(),75000);
 try{
  await call('heartbeat',{},[],ctrl.signal);
  if(owner!==beatOwner)return;
  const recovered=beatLost;
  beatLost=false;beatDelay=5000;beatLast=Date.now();
  connectionLabel(recovered?'Связь восстановлена':'На связи');planBeat(60000);
  if(recovered&&canRefresh())scheduleAuto()
 }catch(e){
  if(owner!==beatOwner){if(!session&&e.name!=='AbortError')notice(e.message,true);return}
  if(beatLost)beatDelay=Math.min(60000,beatDelay*2);
  beatLost=true;
  connectionLabel('Повтор через '+beatDelay/1000+' с',true);planBeat(beatDelay)
 }finally{clearTimeout(limit);beatActive=false}
}
window.addEventListener('online',()=>planBeat(0));
window.addEventListener('offline',connectionLost);
document.addEventListener('visibilitychange',()=>{
 if(!document.hidden&&(beatLost||Date.now()-beatLast>45000))planBeat(0)
});

async function call(a,d={},files=[],signal){
 const edit=['upload','attachments','chat','history','states','diff','commit','commentcreate','commentedit','commentprepare','commentmeta'].includes(a)||(['auto','options'].includes(a)&&d.mode==='edit');
 if(edit){if(!ticket)throw Error('Сначала откройте заявку');d={...d,ticket_id:ticket.id,revision:ticket.revision}}
 const packed=files.length>0;
 const body=packed?new Blob([JSON.stringify(d),'\n',...files]):JSON.stringify(d);
 const owner=session;
 let response,r;
 try{
  response=await fetch('/api/'+a,{signal,method:'POST',headers:{'X-App':'1','X-Session':session,'Content-Type':packed?'application/octet-stream':'application/json'},cache:'no-store',body});
  r=await response.json()
 }catch(e){
  if(signal?.aborted)throw e;
  if(owner&&owner===session)connectionLost();
  throw Error('Нет ответа от приложения. Перед повторной отправкой проверьте результат.')
 }
 if(owner&&owner!==session)throw new DOMException('Aborted','AbortError');
 if(r.offline&&owner){connectionLost();throw Error(r.error+' Восстанавливаем связь. Перед повторной отправкой проверьте результат.')}
 if(signal?.aborted)throw new DOMException('Aborted','AbortError');
 if(response.status===401){loggedOut(false);throw Error(r.error||'Сессия истекла. Войдите заново.')}
 if(r.log&&!signal)journal(r.log);
 if(!response.ok||r.error)throw Error(r.error||'Ошибка сервера');
 if(r.session)session=r.session;
 if(r.form_id)formId=r.form_id;
 if(r.draft)drawDraft(r.draft);
 if(r.ticket)drawTicket(r.ticket);
 if(r.last)$('num').value=r.last;
 if(r.message)notice(r.message);
 return r;
}
function picker(items,done,title='Выбор значения',limited=false,kind=null){
 const dlg=$('dlg'),q=$('q');$('dlgtitle').textContent=title;q.value='';
 function draw(){
  const s=q.value.toLocaleLowerCase().replaceAll('ё','е');
  const found=items.filter(i=>i.text.toLocaleLowerCase().replaceAll('ё','е').includes(s));
  $('list').replaceChildren(...found.map(i=>{const b=el('button',i.text,()=>{dlg.close();done(i)});return kind?colorControl(b,kind,i.text):b}));
  $('count').textContent='Найдено: '+found.length+(limited?' · API: первые 2000 записей':'');
 }
 q.oninput=draw;draw();dlg.showModal();q.focus();
}
async function choose(k,mode,done,by){
 const r=await call('options',{k,mode,by});
 const allowClear=k==='agent'||(mode==='edit'&&k!=='work_group');
 const items=(allowClear?[{id:'',text:'— очистить —'}]:[]).concat(r.items);
 picker(items,done,'Выбор: '+(document.querySelector('[data-k="'+k+'"]')?.previousElementSibling?.textContent||k),r.limited,k==='priority'?'priority':null)
}
function row(name,control,k){
 const line=el('div');line.className='row';
 if(k==='title'||k==='description')line.classList.add('wide');
 const l=el(control.matches('input,textarea')?'label':'span',name);
 if(k){control.dataset.k=k;control.id='field-'+(++fieldCounter);if(l.tagName==='LABEL')l.htmlFor=control.id}
 if(busy&&control.matches('input,textarea,button'))control.disabled=true;
 if(control.matches('button')){l.id=control.id+'-name';control.setAttribute('aria-labelledby',l.id+' '+control.id)}
 if(k==='priority'||k==='state')colorControl(control,k,control.textContent);
 line.append(l,control);return line
}
function input(f,onInput){const i=document.createElement(f.k==='description'?'textarea':'input');i.value=f.v??'';i.oninput=()=>onInput(i.value);return i}
function renderFields(target,lines){
 const sections={work_group:'Назначение и приоритет',source:'Источник и участники',
                 category:'Услуга и категория',custom_addit_inst:'Дополнительные сведения'};
 const nodes=[];
 for(const line of lines){
  const key=line.lastElementChild.dataset.k;
  if(['category','service','request','priority','critically','impact'].includes(key) ||
     (target==='draft'&&['task_policy','state_model','state'].includes(key)))line.classList.add('third');
  if(Object.hasOwnProperty.call(sections,key))nodes.push(el('h3',sections[key]));
  nodes.push(line)
 }
 $(target).replaceChildren(...nodes)
}
function drawDraft(list){
 D=Object.fromEntries(list.map(f=>[f.k,f.v]));draftText={};
 renderFields('draft',list.map(f=>{
 if(!f.ref)return row(f.name,input(f,v=>{D[f.k]=v;draftText[f.k]=v;draftDirty=true}),f.k);
 if(f.k==='state'||f.k==='state_model')return row(f.name+' (авто)',el('span',f.text),f.k);
 return row(f.name,el('button',f.text,()=>run(async()=>{
  await flushDraft();
  await choose(f.k,'create',i=>run(async()=>{
   await call('set',{k:f.k,v:i.id});draftDirty=true;
   if(f.k==='category'||f.k==='service')await choose('request','create',o=>run(async()=>{await call('set',{k:'request',v:o.id})}),f.k);
  }),f.k==='agent'?D.work_group:undefined);
 })),f.k)
 }))
}
async function flushDraft(){
 for(const [k,v] of Object.entries(draftText)){await call('set',{k,v});delete draftText[k]}
}
function updateDirty(){$('dirty').textContent=Object.keys(changes).length?'Изменено полей: '+Object.keys(changes).length:''}
function mark(line,k,v){
 if(T[k]?.jira)updateJiraLink(T[k].jira,v);
 if(T[k]&&v===(T[k].original??'')){delete changes[k];line.classList.remove('changed')}
 else{changes[k]=v;line.classList.add('changed')}updateDirty()
}
function drawTicket(t){
 clearAlert();ticket=t;drawSlaCards(t.sla_metrics);chatCaps={create:false,edit:false,reason:''};syncComment();T={};changes={};drawTicketHead(t.number,t.state);$('eb').hidden=false;updateDirty();
 renderFields('ticket',t.fields.map(f=>{let line,c;
  if(f.ro)c=el('span',f.text);
  else if(!f.ref)c=input(f,v=>mark(line,f.k,v));
  else c=el('button',f.text,()=>run(()=>choose(f.k,'edit',i=>{const previous=T[f.k].v;set(f.k,i);if(f.k==='work_group'&&previous!==i.id)set('agent',{id:'',text:'—'})},T.work_group?.v)));
  line=row(f.name,c,f.k);
  let jira=null;
  if(['custom_addit_ext_num','external_number'].includes(f.k)||String(f.name).toLowerCase().includes('номер во внешней системе')){
   const wrap=el('div');wrap.className='external-wrap';jira=el('a','Jira ↗');jira.className='jira-link';jira.target='_blank';jira.rel='noopener noreferrer';
   wrap.dataset.k=f.k;wrap.append(c,jira);line.append(wrap);updateJiraLink(jira,f.v||f.text);
  }
  T[f.k]={line,c,v:f.v,original:f.v??'',jira};return line
 }));
 $('attached').textContent='';renderFiles('ticket');
 $('workspace').hidden=$('side').hidden=false;updateJump();$('hist').replaceChildren();$('more').hidden=true;offset=0;
}
function set(k,i){const x=T[k];if(!x)return;x.v=i.id;x.c.textContent=i.id?i.text:'—';if(k==='priority')colorControl(x.c,k,i.text);mark(x.line,k,i.id)}
function when(v){if(v==null)return '—';const s=String(v);return /^\d{4}-\d\d-\d\d[T ]\d/.test(s)?new Date(s.replace(' ','T')).toLocaleString('ru'):s}
function eventCard(x){
 const card=el('article');
 card.className='ev';
 const by=el('div'), info=el('div'), author=(x.by||'').trim();
 by.className='by';
 const avatar=el('span',author.split(/\s+/).slice(0,2).map(s=>s[0]).join('').toUpperCase()||'?');
 avatar.className='avatar';avatar.setAttribute('aria-hidden','true');
 info.append(el('strong',author||'Автор не указан'),el('small',when(x.at)+(x.edited?' · изменено':'')));
 by.append(avatar,info);card.append(by);
 if(view==='chat'){
  const audience=x.extint===true?'external':x.extint===false?'internal':'unknown';
  const labels={external:'Для потребителя',internal:'Внутренний комментарий',unknown:'Видимость неизвестна'};
  card.classList.add(audience);
  const footer=el('div'),badge=el('span',labels[audience]);
  footer.className='bar';badge.className='badge';footer.append(badge);
  if(x.can_edit&&chatCaps.edit){
   const b=el('button','Редактировать',()=>editComment(x));
   b.disabled=busy;footer.append(b)
  }
  card.append(el('p',x.text),footer)
 }else{
  const change=el('p',when(x.old)+' → '+when(x.new));
  change.className='change';card.append(el('h3',x.field),change);
  if(x.reason)card.append(el('small',x.reason))
 }
 return card
}
function activeTab(first,second,showFirst){
 for(const [id,active] of [[first,showFirst],[second,!showFirst]]){
  $(id).classList.toggle('go',active);
  $(id).setAttribute('aria-pressed',String(active))
 }
}
async function loadSide(reset){
 if(reset){
  offset=0;$('hist').replaceChildren();$('more').hidden=true;$('feed').scrollTop=0;
  chatCaps={create:false,edit:false,reason:''}
 }
 syncComment();activeTab('tchat','thist',view==='chat');
 const r=await call(view,{offset});offset+=r.rows.length;
 if(view==='chat'){chatCaps=r.comment||{create:false,edit:false,reason:r.note||''};syncComment()}
 $('hist').append(...r.rows.map(eventCard));
 if(r.note||!offset)$('hist').append(el('p',r.note||(view==='chat'?'Комментариев пока нет':'История изменений пуста')));
 $('more').hidden=r.rows.length<20;syncComment()
}
async function openTicket(number,expected_id){
 if(Object.keys(changes).length&&!confirm('Открыть заявку без сохранения текущих изменений?'))return;
 await call('read',{number,expected_id});
 $('num').value=ticket.number;tab(true);window.scrollTo(0,0);
 await loadSide(true)
}
$('auth').onsubmit=e=>{
 e.preventDefault();
 run(async()=>{
  const login=$('login').value.trim(),base=$('contour').value;
  if(!login)throw Error('Введите рабочий email');
  showPassword(false);
  const credentials={login,password:$('pass').value,base};
  let loginResult=await call('login',credentials);
  if(loginResult.pd33){
   const cert=loginResult.pd33;
   $('busy').textContent='Ожидается подтверждение для PD33';
   const agreed=await reviewWrite({
    title:'Доверять этому сертификату до выхода?',
    context:cert.host+' · Имя в сертификате не совпадает с адресом',foreign:true,
    text:['Выдан для  ·  '+cert.names,'Издатель  ·  '+cert.issuer,'Действует до  ·  '+cert.expiry,
          '', 'SHA-256',cert.fingerprint].join('\n'),
    hint:'Пароль ещё не отправлен в Аколу. Убедитесь, что это сертификат вашего сервиса. При подмене адреса пароль может попасть на другой сервер. Подтверждение действует только для PD33 в этой сессии.',
    submit:'Доверять и войти'
   });
   if(!agreed){notice('Вход отменён. Пароль не отправлен в Аколу.');return}
   $('busy').textContent='Вход в PD33…';
   loginResult=await call('login',{...credentials,confirm_pd33:cert.confirmation})
  }
  if(!loginResult.session)throw Error('Вход не подтверждён. Повторите попытку.');
  if(loginResult.two_factor){
   $('auth').hidden=true;$('otpform').hidden=false;$('pass').value='';
   $('otpinfo').textContent=login+' · '+new URL(base).hostname;
   $('otpform').dataset.pinned=String(!!loginResult.pd33_confirmed);
   setTimeout(()=>$('otpcode').focus(),0);return
  }
  finishLogin(loginResult)
 },'Вход и загрузка полей…')
};
function finishLogin(result){
 const login=$('login').value.trim(),key=$('contour').value+'|'+login;
 if(commentAccount&&commentAccount!==key){commentDrafts.clear();selections.clear()}
 resetExtra();initQueues(result.queue_key);renderFiles('draft');
 commentAccount=key;signedIn(login);tab(false);
 $('userpic').textContent=login.slice(0,2).toUpperCase();
 if(result.pd33_confirmed)$('domain').textContent+=' · сертификат на сеанс'
}
$('otpform').onsubmit=e=>{
 e.preventDefault();run(async()=>{
  const code=$('otpcode').value.trim();$('otpcode').value='';
  const r=await call('loginconfirm',{code});r.pd33_confirmed=$('otpform').dataset.pinned==='true';
  finishLogin(r)
 },'Подтверждение входа…')
};
$('otpcancel').onclick=()=>run(async()=>{try{await call('logout')}finally{loggedOut(false);notice('Вход отменён.')}});
$('logout').onclick=()=>run(async()=>{if((draftDirty||Object.keys(changes).length||commentDirty()||selections.size)&&!confirm('Выйти и потерять несохранённые изменения?'))return;await call('logout');loggedOut();notice('Вы вышли из аккаунта')});
$('read').onclick=()=>run(()=>openTicket($('num').value),'Открытие заявки…');
$('num').onkeydown=e=>{if(e.key==='Enter')$('read').click()};
$('auto').onclick=()=>run(async()=>{await flushDraft();await call('auto',{mode:'create'});draftDirty=true});
$('ticketTemplate').onclick=()=>{
 if(!ticket||busy)return;
 const box=$('tplFields'), keys=ticket.template_keys;
 box.replaceChildren();
 $('tplName').value=('По заявке '+ticket.number).slice(0,64);
 for(const f of ticket.fields){
  const v=Object.hasOwn(changes,f.k)?changes[f.k]:f.v;
  if(!keys.includes(f.k)||!v)continue;
  const row=el('label'),check=el('input');
  check.type='checkbox';check.value=f.k;check.checked=f.k!=='agent';
  const text=f.ref?T[f.k].c.textContent:String(v);
  const caption=f.k==='request'?'Операция с услугой и категорией':f.name;
  row.append(check,el('span',caption+' · '+text));box.append(row)
 }
 $('tplDialog').showModal();$('tplName').select()
};
$('tplCancel').onclick=()=>$('tplDialog').close();
$('tplForm').onsubmit=e=>{
 e.preventDefault();
 const name=$('tplName').value.trim(), rows=[...$('tplFields').querySelectorAll('input:checked')];
 const fields=rows.map(x=>x.value);
 if(!name||!fields.length){alert('Введите название и отметьте поля');return}
 if(fields.includes('agent')&&!fields.includes('work_group')){alert('Выберите группу для исполнителя');return}
 if(fields.includes('task_policy')&&!fields.includes('request')){alert('Для SLA выберите операцию');return}
 const edits=Object.fromEntries(Object.entries(changes).filter(([k])=>fields.includes(k)));
 $('tplDialog').close();
 run(()=>approved('save',{source:'ticket',name,fields,edits},null,{
  title:'Создать шаблон инцидента?',context:name+' · '+ticket.number,
  text:rows.map(x=>x.parentElement.textContent).join('\n'),
  hint:'Одноимённый шаблон будет заменён. Исходная заявка и черновик останутся без изменений.',
  submit:'Сохранить шаблон'}))
};

$('eauto').onclick=()=>run(async()=>{const r=await call('auto',{mode:'edit'});for(const k in r.pair)set(k,r.pair[k])});
$('st').onclick=()=>run(async()=>{const r=await call('states');picker(r.items,i=>{changes.state=i.id;drawTicketHead(ticket.number,i.text,ticket.state);updateDirty()},'Допустимые статусы',false,'state')});
$('commit').onclick=()=>run(async()=>{
 const exact={...changes};const r=await call('diff',{changes:exact});if(!r.count){notice('Нет изменений');return}
 if(await reviewWrite({title:'Сохранить изменения заявки?',context:ticket.number,text:r.log||'Изменено полей: '+r.count,
  hint:selected('ticket').length?'Выбранные вложения отправляются отдельно кнопкой «Прикрепить».':'Проверьте изменения перед отправкой.',submit:'Сохранить'})){
  await call('commit',{changes:exact,confirmation:r.confirmation});queueFilter=null;await loadSide(true);
 }
},'Проверка и сохранение…');
$('send').onclick=()=>run(async()=>{
 await flushDraft();
 const details=[...$('draft').querySelectorAll('.row')].map(line=>{
  const field=line.lastElementChild;return line.firstElementChild.textContent+' · '+(field.value||field.textContent||'—')
 }).join('\n');
 const r=await approved('create',{},'draft',{title:'Создать инцидент?',context:'Новый инцидент',text:details,
   hint:selected('draft').length?'Файлы будут отправлены после проверки ID новой заявки. К существующей заявке с той же темой они не прикрепятся.':'Проверьте параметры инцидента.',submit:'Создать'});
 if(r){draftDirty=false;queueFilter=null}
},'Подготовка инцидента…');
$('json').onclick=()=>run(async()=>{await flushDraft();const r=await call('preview');journal(JSON.stringify(r.json,null,2));$('logpanel').open=true});
$('reset').onclick=()=>run(async()=>{if(confirm('Сбросить форму и убрать выбранные файлы?')){await call('reset');selections.delete('draft');renderFiles('draft');draftDirty=false}});
$('save').onclick=()=>run(async()=>{await flushDraft();const name=prompt('Имя шаблона');if(name)await approved('save',{name},null,{title:'Сохранить шаблон?',context:name,text:'Если шаблон с таким именем уже есть, он будет заменён. Вложения в шаблон не входят.',submit:'Сохранить'})});
$('load').onclick=()=>run(async()=>{const r=await call('templates');if(!r.names.length){notice('Нет шаблонов');return}picker(r.names.map(n=>({id:n,text:n})),i=>run(async()=>{if(!confirm('Загрузить шаблон «'+i.id+'» и заменить черновик вместе с выбранными файлами?'))return;await call('load',{name:i.id});selections.delete('draft');renderFiles('draft');draftDirty=true}),'Шаблоны')});
$('more').onclick=()=>run(()=>loadSide(false));$('tchat').onclick=()=>run(()=>{view='chat';return loadSide(true)});$('thist').onclick=()=>run(()=>{view='history';return loadSide(true)});
$('commenttext').oninput=()=>{const d=commentDraft();if(!d)return;d.text=$('commenttext').value;d.request=null;$('commentcount').textContent=d.text.length+' / 5000';const allowed=d.id?chatCaps.edit:chatCaps.create;$('commentsend').disabled=busy||!allowed||!d.text.trim()||d.text.length>5000};
$('commentext').onchange=()=>{const d=commentDraft();if(d){d.extint=$('commentext').checked;d.request=null;updateVisibility()}};
$('commentcancel').onclick=()=>{if(busy)return;const d=commentDraft();if(d&&confirm('Отменить редактирование и очистить черновик?')){commentDrafts.delete(ticket.id);syncComment()}};
$('chatrefresh').onclick=()=>run(()=>loadSide(true));
$('commentmeta').onclick=()=>run(async()=>{const r=await call('commentmeta');journal(JSON.stringify(r.schema,null,2));$('logpanel').open=true;notice('Схемы полей получены. Права записи проверяются сервером Аколы.')});
$('commentsend').onclick=()=>run(async()=>{
 const d=commentDraft();if(!d||!d.text.trim()||!(d.id?chatCaps.edit:chatCaps.create))return;
 if(d.id&&d.original===d.text.trim()){notice('Текст не изменился');return}
 d.request=d.request||newRequestId();
 const preview=d.id?{title:d.foreign?'Изменить комментарий другого автора?':'Сохранить правку комментария?',
   context:ticket.number+' · '+editInfo(d),text:d.text.trim(),original:d.original,foreign:d.foreign,
   hint:'Изменится только текст. Автор, видимость и вложения останутся прежними.',submit:'Сохранить'}:
  {title:'Отправить комментарий?',context:ticket.number+' · '+(d.extint?'Для потребителя':'Внутренний комментарий'),
   text:d.text.trim(),hint:(d.extint?'Комментарий увидит потребитель.':'Внутренний комментарий для сотрудников.')+
   (selected('chat').length?' Файлы будут загружены в форму комментария. Доступ к ним определяет Акола.':''),submit:'Отправить'};
 const r=await approved(d.id?'commentedit':'commentcreate',{text:d.text,extint:d.extint,request_id:d.request,
  message_id:d.id,message_revision:d.revision,confirm_foreign:!!d.id&&d.foreign===true},d.id?null:'chat',preview);
 if(!r)return;
 queueFilter=null;
 // Clear only once the server has confirmed the write by reading it back.
 commentDrafts.delete(ticket.id);syncComment();
 await loadSide(true);
},'Проверка комментария…');
$('commenttext').onkeydown=e=>{if(e.ctrlKey&&e.key==='Enter'){e.preventDefault();$('commentsend').click()}};
window.addEventListener('beforeunload',e=>{if(draftDirty||Object.keys(changes).length||commentDirty()||selections.size||busy){e.preventDefault();e.returnValue=''}});
</script></body></html>
""".replace("__CONTOURS__", "".join(
    f'<option value="{escape(url)}">{escape(urlsplit(url).hostname)}</option>' for url in CONTOURS
))

# Local HTTP transport: independent page tokens rather than shared browser cookies.
SESSION_TTL = 1800
MAX_SESSIONS = 32
MAX_BODY = 1024 * 1024


class SessionManager:
    def __init__(self, factory=Session):
        self.factory = factory
        self.lock = threading.Lock()
        self.sessions = {}
        self.pending_pd33 = TTLCache(32,180)

    def _prune(self):
        now = time.monotonic()
        for token, session in list(self.sessions.items()):
            if session.active == 0 and (now - session.last_seen > SESSION_TTL or
                    (session.pending_otp and now >= session.otp_until)):
                self.sessions.pop(token)
                session.close()

    def prune(self):
        with self.lock:
            self._prune()

    def login(self, data):
        approval = data.get("confirm_pd33")
        with self.lock:
            self._prune()
            if len(self.sessions) >= MAX_SESSIONS:
                raise Failure("Слишком много открытых сессий. Закройте неиспользуемые вкладки.")
            if approval is not None:
                pending = self.pending_pd33.pop(approval,None) if isinstance(approval,str) else None
                if (not pending or data.get("base") not in (PD33,PD33 + "/")
                        or pending[0] != data.get("login")):
                    raise Failure("Подтверждение PD33 устарело или не подходит. Нажмите «Войти» заново.")
            session = self.factory()
            token = secrets.token_urlsafe(32)
            session.active = 1
            self.sessions[token] = session
        try:
            with session.lock:
                if approval is not None:
                    handler = PD33Handler(pending[1])
                    session.client = network_opener(session.direct,session.jar,handler)
                    session.pd33_confirmed = True
                result = session.act("login", data)
                result["session"] = token
                result["pd33_confirmed"] = session.pd33_confirmed
                result["log"] = session.redact(session.log_buffer.getvalue())
                return result
        except BaseException as e:
            message = session.redact(str(e)) if isinstance(e, Failure) else None
            preview = (isinstance(e,PD33NameMismatch) and session.base == PD33
                       and approval is None and not session.token)
            with self.lock:
                self.sessions.pop(token, None)
            session.close()
            if preview:
                digest, info = pd33_preview(session.direct)
                confirmation = secrets.token_urlsafe(32)
                with self.lock:
                    self.pending_pd33[confirmation] = (data["login"],digest)
                return {"pd33":{**info,"confirmation":confirmation}}
            if message is not None:
                raise Failure(message) from None
            raise
        finally:
            with self.lock:
                session.active -= 1
                session.last_seen = time.monotonic()

    def acquire(self, token):
        with self.lock:
            self._prune()
            session = self.sessions.get(token)
            if session is not None:
                session.active += 1
            return session

    def release(self, session):
        with self.lock:
            session.active -= 1
            session.last_seen = time.monotonic()
            if session.active == 0 and not session.token and not session.pending_otp:
                session.close()

    def logout(self, token, session):
        with self.lock:
            self.sessions.pop(token, None)
        session.close()


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, factory=Session, network_check=None):
        self.manager = SessionManager(factory)
        self.network_check=network_check
        self.network_lock=threading.Lock()
        super().__init__(address, handler)

    def verify_network(self):
        if self.network_check is None:
            raise Failure("Проверка сети отключена в этом режиме.")
        if not self.network_lock.acquire(blocking=False):
            raise Failure("Проверка уже выполняется. Дождитесь результата.")
        try:
            return self.network_check()
        finally:
            self.network_lock.release()

    def service_actions(self):
        self.manager.prune()


class Handler(BaseHTTPRequestHandler):
    server_version = "DIVO-DS/10.4.1"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(45)

    def log_message(self, *args):
        pass

    def reply(self, data, kind="application/json", code=200):
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def json_reply(self, data, code=200):
        self.reply(json.dumps(data, ensure_ascii=False).encode("utf-8"), code=code)

    def local(self):
        port = self.server.server_address[1]
        host = self.headers.get("Host")
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self):
        if not self.local() or urlsplit(self.path).path != "/":
            return self.reply(b"", "text/plain", 404)
        self.reply(PAGE.encode("utf-8"), "text/html")

    def do_POST(self):
        origin = self.headers.get("Origin")
        if (not self.local() or self.headers.get("X-App") != "1" or
                (origin and origin != "http://" + self.headers.get("Host", ""))):
            return self.json_reply({"error": "Запрос отклонён"}, 403)
        if not re.fullmatch(r"/api/[a-z]+", self.path):
            return self.json_reply({"error": "Неизвестный адрес"}, 404)
        action = self.path[5:]
        manager = self.server.manager
        packed = self.headers.get_content_type() == "application/octet-stream"
        if packed:
            if action not in ("upload","create","commentcreate"):
                return self.json_reply({"error":"Файлы не принимаются для этой операции"},415)
            with manager.lock:
                if self.headers.get("X-Session","") not in manager.sessions:
                    return self.json_reply({"error":"Сессия истекла. Войдите заново."},401)
        elif self.headers.get_content_type() != "application/json":
            return self.json_reply({"error": "Требуется JSON"}, 415)
        if self.headers.get("Transfer-Encoding"):
            return self.json_reply({"error": "Недопустимый формат запроса"}, 400)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.json_reply({"error": "Некорректная длина запроса"}, 400)
        if not 0 < length <= MAX_BODY + (MAX_UPLOAD if packed else 0):
            return self.json_reply({"error": "Недопустимый размер запроса"}, 413)
        try:
            # One UTF-8 JSON line, then the selected files in manifest order.
            # Ordinary JSON calls retain the small original body limit.
            head = self.rfile.readline(min(length, MAX_BODY+1)) if packed else self.rfile.read(length)
            if len(head)>MAX_BODY or (packed and not head.endswith(b"\n")):
                raise ValueError()
            data = json.loads(head)
            if not isinstance(data, dict):
                raise ValueError()
            binary = b""
            if packed:
                size = check_manifest(data.get("files"))
                if not size or length != len(head)+size:
                    raise ValueError()
                binary = self.rfile.read(size)
        except (ValueError, UnicodeError, OSError, Failure):
            return self.json_reply({"error": "Проверьте данные и размер вложений"}, 400)
        if action == "checkvpn":
            if data:
                return self.json_reply({"error":"Проверка использует только заданные контура."},400)
            try:
                return self.json_reply(self.server.verify_network())
            except Failure as e:
                return self.json_reply({"error":str(e)},400)
            except Exception:
                return self.json_reply({"error":"Не удалось выполнить проверку HTTPS."},500)
        if action == "login":
            try:
                return self.json_reply(manager.login(data))
            except Failure as e:
                return self.json_reply({"error": str(e)}, 400)
            except Exception:
                return self.json_reply({"error": "Не удалось выполнить вход. Проверьте подключения и настройки."}, 500)
        token = self.headers.get("X-Session", "")
        session = manager.acquire(token)
        if session is None:
            return self.json_reply({"error": "Сессия истекла. Войдите заново."}, 401)
        try:
            with session.lock:
                if action == "logout":
                    manager.logout(token, session)
                    result, code = {"ok": True}, 200
                elif not session.token and action != "loginconfirm":
                    result, code = {"error":"Подтвердите вход или войдите заново"},401
                else:
                    session.log_buffer = io.StringIO()
                    code = 200
                    try:
                        result = session.web_action(action, data, binary)
                    except (Failure, KeyError, ValueError, TypeError, OSError) as e:
                        result = {"error": session.redact(str(e))[:2000], "offline": isinstance(e, Disconnected)}
                        code = 400
                    except Exception:
                        result, code = {"error": "Внутренняя ошибка. Проверьте данные и заново откройте форму."}, 500
                    result["log"] = session.redact(session.log_buffer.getvalue())
                    if not session.token and not session.pending_otp:
                        manager.logout(token, session)
                        code = 401
        finally:
            manager.release(session)
        self.json_reply(result, code)


def console(message):
    """pythonw.exe may not have a console. Older terminals may use a legacy code page."""
    if sys.stdout is None:
        return
    try:
        print(message, flush=True)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "utf-8"
        print(message.encode(encoding, "replace").decode(encoding), flush=True)
    except (OSError, ValueError):
        pass


def open_panel(url):
    """Browser launch is optional and must never block the local server."""
    if sys.platform == "win32":
        try:
            os.startfile(url)
            return
        except (AttributeError, OSError):
            pass
    try:
        if webbrowser.open_new_tab(url):
            return
    except Exception:
        # A desktop/browser might be unavailable, e.g. over SSH.
        pass
    console(f"Браузер не открылся. Перейдите по ссылке вручную: {url}")


def serve_panel(server, *, auto_open, demo=False):
    # LocalServer has already bound the port and started listening.
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    console("\nДобро пожаловать в ДИВО ДС!  |  Панель заявок Аколы  v10.4.1")
    if demo:
        console("Деморежим без Аколы. Вход: demo / demo. Заявка: INC0000001")
    else:
        console("Для внутренних контуров подключите рабочий VPN. Доступ можно проверить на странице входа.")
    console(f"Локальный адрес: {url}\nДля остановки нажмите Ctrl+C.\n")
    if auto_open:
        threading.Thread(target=open_panel, args=(url,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console("\nПанель остановлена. До встречи!")
    return 0


def main():
    parser = argparse.ArgumentParser(description="ДИВО ДС — заявки, локальная веб-панель")
    parser.add_argument("port", type=int, nargs="?", default=8088, help="локальный порт (по умолчанию 8088)")
    browser = parser.add_mutually_exclusive_group()
    browser.add_argument("--no-browser", action="store_true", help="не открывать браузер автоматически")
    browser.add_argument("--open-browser", action="store_false", dest="no_browser", help="открыть браузер автоматически")
    parser.set_defaults(no_browser=False)
    parser.add_argument("--direct",action="store_true",help="HTTPS без системного HTTP-прокси")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true", help="локальные тесты без Аколы")
    mode.add_argument("--demo-chat", action="store_true", help="демонстрация очереди, заявок и чата без Аколы (demo/demo)")
    mode.add_argument("--check-vpn",action="store_true",help="проверить доступ к трём контурам без входа")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.check_vpn:
        result=check_contours(args.direct)
        for row in result["contours"]:
            console(row["host"]+"  "+row["message"])
        return 0 if all(row["ok"] for row in result["contours"]) else 1
    if not 1 <= args.port <= 65535:
        parser.error("Порт должен быть от 1 до 65535")
    try:
        if args.demo_chat:
            return self_test(demo_port=args.port, auto_open=not args.no_browser)
        with LocalServer(("127.0.0.1", args.port), Handler,lambda:Session(direct=args.direct),
                         network_check=lambda:check_contours(args.direct)) as server:
            return serve_panel(server, auto_open=not args.no_browser)
    except OSError as exc:
        parser.exit(1, f"Не удалось запустить панель на порту {args.port}. "
                       f"Проверьте доступность порта или укажите другой. {exc}\n")


def self_test(demo_port=None, auto_open=False):
    """Deterministic tests; real Session.api is blocked, all mutations use fake data."""
    import unittest
    from unittest.mock import patch
    from urllib.request import urlopen
    from concurrent.futures import ThreadPoolExecutor

    A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    U = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    AGENT = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    NEXT = "ffffffff-ffff-4fff-8fff-ffffffffffff"

    class Fake(Session):
        def __init__(self):
            super().__init__()
            self.calls = []
            self.db = {}
            self.fake_files = []
            self.timer_rows=[]
            self.directories = {}
            self.fail_file = None
            self.fail_put = False
            self.fail_patch = False
            for uid, number in ((A, "INC0000001"), (B, "INC0000002")):
                self.db[uid] = {**wire(deepcopy(INITIAL)), "id": uid,
                               "num": number, "number_task": number, "sys_type": "incident",
                               "title": number, "description": "Original", "sys_version": 1}

        def api(self, path, params=None, body=None, method=None):
            if path == "/api/file":
                if method != "POST" or not isinstance(body, MultipartFile):
                    raise AssertionError("Unexpected upload")
                self.calls.append((path, method, deepcopy(params), body.name))
                if self.fail_file == body.name:
                    return {"uploaded":False}
                item = {"id":str(uuid.uuid4()),"name":body.name,**params}
                self.fake_files.append(item)
                return {"uploaded":True,"id":item["id"],"fileName":item["name"]}
            self.calls.append((path, method, deepcopy(params), deepcopy(body)))
            if path == "/api/token/":
                return {"access": "mock-token-" + body["username"]}
            if path == "/api/token/refresh/":
                return {"access": "mock-refreshed"}
            if path == "/api/user/me":
                return {"id": U, "username": self.login, "fio": "Тестовый пользователь", "access": "not-exposed"}
            if path=="/api/table/timemanagerinstance" and method=="POST":
                nodes=body["filters"]["data"]
                assert nodes[1]==self.rule("time_manager_type.name","Выполнение")
                assert nodes[2]==self.rule("active","","is_true")
                select=nodes[0]
                wanted={n["data"]["value"] for n in (select["data"] if select["type"]=="or" else [select])}
                rows=[r for r in self.timer_rows if r["table_obj_id"] in wanted and r.get("active",True)
                      and r.get("timer_type","Выполнение")=="Выполнение"]
                projected=[{k:v for k,v in r.items() if k not in ("active","timer_type")} for r in rows]
                return {"count":len(rows),"results":deepcopy(projected[:body["limit"]])}
            if method == "POST" and body and "fields" in body:
                table = path.split("/")[3]
                if table in ("task", "incident", "servicerequest", "changerequest", "problem"):
                    records = list(self.db.values())
                    def matches(row, node):
                        if not node:
                            return True
                        if node["type"] in ("and", "or"):
                            vals = [matches(row, n) for n in node["data"]]
                            return all(vals) if node["type"] == "and" else any(vals)
                        f = node["data"]
                        v = ref(row.get(f["attribute"]))
                        return f["value"].casefold() in str(v or "").casefold() if f["operator"] == "*" else v == f["value"]
                    records = [r for r in records if matches(r, body.get("filters"))]
                    order=body.get("orderBy","").split(",")[0]
                    if order:
                        records.sort(key=lambda r:r.get(order.lstrip("-")) or "",reverse=order.startswith("-"))
                    offset, limit = body["offset"], body["limit"]
                    page=deepcopy(records[offset:offset+limit])
                    if table=="task" and "sys_type" in [f.get("name") for f in body["fields"]]:
                        for row in page:
                            for field in ("external_number","custom_addit_ext_num","addit"):
                                row.pop(field,None)
                    return {"results": page, "count": len(records)}

            if method=="POST" and body and "fields" in body:
                records=self.directories.get(path.split("/")[3],[])
                start=body["offset"]
                return {"count":len(records),"results":deepcopy(records[start:start+body["limit"]])}
            table = path.split("/")[3]
            if method == "OPTIONS":
                if table in ("task", "incident"):
                    return {"fields": [{"name": f} for f in self.QUEUE_FIELDS] + [{"name":"password"}, {"name":"custom_addit_inst","table":"ext_dict_instance","type":"ForeignKey","editable":True}, {"name":"custom_addit_org","table":"ext_dict_organisation","type":"ForeignKey","editable":True}, {"name":"custom_addit_ext_num","type":"CharField","editable":True,"max_length":30}]}
                if table in self.directories:
                    return {"fields":[{"name":"name","type":"CharField"}]}
                if table == "customer":
                    return {"fields": [{"name": "user", "table": "user"}]}
                if table == "user":
                    return {"fields": [{"name": "email"}]}
                if table == "statetransitions":
                    return {"fields": [{"name":"state_model","table":"statemodel"},
                                       {"name":"state_from","table":"state"},
                                       {"name":"state_to","table":"state"},
                                       {"name":"active"}]}
                return {"fields": [
                    {"name":"custom_addit_inst","table":"ext_dict_instance","type":"ForeignKey","editable":True},
                    {"name":"custom_addit_org","table":"ext_dict_organisation","type":"ForeignKey","editable":True},
                    {"name":"custom_addit_ext_num","type":"CharField","editable":True,"max_length":30},
                ]}
            if method == "PATCH":
                if self.fail_patch:
                    raise Failure("Mock timeout")
                row = self.db[path.rsplit("/", 1)[1]]
                row.update(body)
                row["sys_version"] += 1
                return {"Status":"OK"}
            if method == "PUT":
                if self.fail_put:
                    raise Failure("Mock timeout")
                self.db[C] = {**body,"id":C,"num":"INC0000003","number_task":"INC0000003",
                              "sys_type":"incident","sys_version":1}
                return {"id":C}
            if table == "messagecenter_message":
                uid = body["filters"]["data"]["value"]
                return {"results":[{"task":uid,"messages":"<p>Привет<br>мир</p>","author":{"fio":"Тест"},"sys_created_on":"2025-01-01"}]}
            if table.endswith("_history"):
                uid = body["filters"]["data"]["value"]
                return {"results":[{"obj_id":uid,"field":"title","old":"A","new":"B"}]}
            params = params or {}
            f = json.loads(params.get("filters", "{}")).get("data", {})
            if isinstance(f,list):f={}
            attr, val = f.get("attribute"), f.get("value")
            if table in ("task", "incident"):
                records = list(self.db.values())
                if any(k in params.get("orderBy","") for k in ("sys_updated_on","sys_created_on")):
                    key = params["orderBy"].split(",")[0]
                    records.sort(key=lambda r:r.get(key.lstrip("-"),""),reverse=key.startswith("-"))
            elif table == "fileinfo":
                records = self.fake_files
            elif table in self.directories:
                records = self.directories[table]
            elif table == "statetransitions":
                records = [{"id":C,"state_model":MODEL,"state_from":INITIAL["state"],
                            "state_to":{"id":NEXT,"name":"Новый статус"},"active":True}]
            elif table == "requests":
                records = [{"id":INITIAL["request"],"name":"Операция","category":INITIAL["category"],
                            "service":INITIAL["service"],"requests_type":TASK_TYPE,
                            "task_state_model":MODEL,"default_support_group":INITIAL["work_group"],
                            "default_impact":INITIAL["impact"],"sla":INITIAL["task_policy"]}]
            elif table == "statemodel":
                records = [{"id":MODEL,"first_state":INITIAL["state"]}]
            elif table == "agent":
                records = [{"id":AGENT,"customer":INITIAL["customer"],"workgroups":[INITIAL["work_group"]]}]
                if attr in ("workgroups.id", "customer.user", "workgroups"):
                    attr = None
            elif table == "customer":
                if attr == "user" and f.get("operator") == "me":
                    attr = None
                records = [{"id":INITIAL["customer"],"user":U,"name":"Потребитель"}]
            elif table == "sourcedata":
                records = [{"id":INITIAL["source"],"name":"Портал"}]
            elif table == "user":
                records = [{"id":U,"email":"test@example.invalid"}]
            else:
                ids = {ref(INITIAL.get(k)) for k, t in tables.items() if t == table and k in INITIAL}
                ids.update(v for k,v in INITIAL["addit"].items() if tables.get(k)==table)
                if table == "state":
                    ids.add(NEXT)
                ids.discard(None)
                records = [{"id":uid,"name":table+" test","active":True} for uid in ids if valid(uid)]
            match = [r for r in records if attr is None or ref(r.get(attr)) == val]
            offset, limit = int(params.get("offset",0)), int(params.get("limit",40))
            return {"results":deepcopy(match[offset:offset+limit]),"count":len(match)}

    # This adapter exists ONLY inside --self-test. No guessed upstream requests.
    class WritableFake(Fake):
        def __init__(self):
            super().__init__()
            self.comment_rows = {}
            self.comment_calls = []
            self.allow_create = self.allow_edit = True
            self.uncertain = False
            self.invalidate_result = False

        def comment_capabilities(self, task_id):
            return {"actor": U, "create": self.allow_create, "edit": self.allow_edit}

        def comment_lookup(self, task_id, message_id):
            row = self.comment_rows.get(message_id)
            if row is None:
                raise Failure("Комментарий не найден")
            return deepcopy(row)

        def comment_create_remote(self, task_id, text, request_id, extint, actor):
            self.comment_calls.append(("create", task_id, request_id))
            message_id = str(uuid.uuid4())
            self.comment_rows[message_id] = {"id": message_id, "task_id": task_id, "author_id": U,
                                             "text": text if not self.invalidate_result else "wrong", "extint": extint,
                                             "revision": "1", "editable": True, "plain": True}
            if self.uncertain:
                raise Failure("Mock timeout after write")
            return message_id

        def api(self, path, params=None, body=None, method=None, *, reply_headers=None, if_match=None):
            if path == "/api/table/messagecenter_message" and body and method is None:
                task_id = body["filters"]["data"]["value"]
                rows = [{"id":x["id"], "task":task_id, "messages":escape(x["text"]),
                         "author":{"id":x["author_id"],"fio":x.get("by","Тестовый пользователь")},
                         "extint":x.get("extint"), "sys_created_on":x.get("at","2025-01-01"),
                         "sys_updated_on":"2026-02-01" if x.get("edited") else None,
                         "messagecenter_message_simple":{"id":x.get("simple",x["id"])}}
                        for x in self.comment_rows.values() if x["task_id"]==task_id]
                offset = body.get("offset",0)
                return {"results":rows[offset:offset+body.get("limit",20)]}
            if path.startswith(("/api/table/messagecenter_message_simple/", "/api/table/messagecenter_message/")):
                simple = "_simple/" in path
                mid = path.rsplit("/", 1)[-1]
                row = next((x for x in self.comment_rows.values()
                            if (x.get("simple",x["id"]) if simple else x["id"]) == mid), None)
                if not row:
                    raise Failure("Нет записи")
                if method == "OPTIONS":
                    patchable = row.get("route","simple") == ("simple" if simple else "parent")
                    reply_headers["Allow"] = "GET, PATCH, OPTIONS" if patchable else "GET, OPTIONS"
                    return {"fields":[{"name":"messages","editable":row["editable"]}]}
                tag = '"' + row["revision"] + '"'
                if method == "GET":
                    reply_headers["ETag"] = tag
                    raw = escape(row["text"]) if row.get("plain") else "<b>Форматированный текст</b>"
                    return {"result":{"id":mid, "task":{"id":row["task_id"]}, "author":{"id":row["author_id"]},
                                      "messagecenter_message_ptr":{"id":row["id"]}, "extint":row["extint"],
                                      "sys_version":int(row["revision"]), "messages":raw}}
                if method == "PATCH":
                    self.comment_calls.append(("edit", path, deepcopy(body), if_match))
                    if row.get("denied") or not row["editable"] or if_match != tag:
                        raise EditRejected("Акола отклонила запрос")
                    row.update(text=self.comment_plain(body["messages"]),
                               revision=str(int(row["revision"])+1), edited=True)
                    if self.uncertain:
                        raise Failure("Mock timeout after edit")
                    if self.invalidate_result:
                        row["author_id"] = C
                    return {"Status":"Ok"}
                raise AssertionError("Unexpected method in demo")
            return super().api(path, params, body, method)

    class WireFake(Fake):
        """Transport stub only: exercises the production comment adapter unchanged."""
        def __init__(self):
            super().__init__()
            self.author_table = "customer"
            self.ambiguous = False
            self.bad_stage = None
            self.bad_read = None
            self.puts = []
            self.messages = []
            self.container = str(uuid.uuid4())

        def api(self, path, params=None, body=None, method=None, *, reply_headers=None, if_match=None):
            if path.startswith("/api/table/messagecenter_message") and method == "OPTIONS" and reply_headers is not None:
                reply_headers["Allow"]="GET, OPTIONS"
                return {}
            if path == "/api/table/messagecenter_message_simple" and method == "OPTIONS":
                return {"fields": [{"name": "author", "table": self.author_table}]}
            if path == "/api/table/agent" and params:
                rule = json.loads(params.get("filters", "{}")).get("data", {})
                if rule.get("operator") == "me" and self.ambiguous:
                    return {"results": [{"id": AGENT, "customer": INITIAL["customer"]},
                                        {"id": U, "customer": INITIAL["customer"]}]}
            if method == "PUT" and path in ("/api/table/filesmessage", "/api/table/messagecenter_message_simple"):
                self.puts.append((path, deepcopy(body)))
                if path.endswith("/filesmessage"):
                    if self.bad_stage == "container":
                        return {"Status": "Error", "id": self.container}
                    return {"Status": "Ok", "id": self.container}
                mid = str(uuid.uuid4())
                self.messages.insert(0, {"id": str(uuid.uuid4()), "messagecenter_message_simple": {"id": mid},
                    "task": body["task"], "author": {"id": body["author"], "fio": "Тест"},
                    "messages": body["messages"], "extint": body["extint"], "sys_created_on": "2025-01-01"})
                if self.bad_stage == "message":
                    raise Failure("Mock timeout after message write")
                return {"Status": "Ok", "id": mid}
            if path == "/api/table/messagecenter_message" and body and method is None:
                rows = deepcopy(self.messages)
                uid = body["filters"]["data"]["value"]
                rows = [r for r in rows if r["task"] == uid]
                if rows and self.bad_read:
                    key, val = self.bad_read
                    rows[0][key] = val
                return {"results": rows[body["offset"]:body["offset"]+body["limit"]]}
            return super().api(path, params, body, method)

    class LoopbackUpload(Session):
        transport = Session.api
        def api(self, path, *args, **kwargs):
            if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", self.base) or path != "/api/file":
                raise AssertionError("Only a local file receiver is allowed in this test")
            return self.transport(path, *args, **kwargs)

    class OtpFake(Fake):
        def api(self, path, params=None, body=None, method=None):
            if path == "/api/token/":
                return {"ephemeral_token": "private-eph-test"}
            if path == "/api/token/confirm/":
                if body != {"ephemeral_token": "private-eph-test", "code": "654321"}:
                    raise Failure("Mock invalid code")
                return {"access": "mock-otp-access"}
            return super().api(path, params, body, method)

    class Tests(unittest.TestCase):
        def setUp(self):
            self.temp = tempfile.TemporaryDirectory()
            self.addCleanup(self.temp.cleanup)
            self.home = patch.object(Path, "home", return_value=Path(self.temp.name))
            self.home.start()
            self.addCleanup(self.home.stop)
            self.s = Fake()
            self.s.act("login", {"login":"alice","password":"mock-password"})
            self.s.calls.clear()

        def read(self, session=None, number="INC0000001"):
            session = session or self.s
            t = session.act("read", {"number":number})["ticket"]
            return {"ticket_id":t["id"],"revision":t["revision"]}

        def confirmed(self, scope, changes):
            request = {**scope,"changes":changes}
            diff = self.s.act("diff", request)
            return {**request,"confirmation":diff["confirmation"]}

        def writes(self, method):
            return [x for x in self.s.calls if x[1] == method]

        def approved(self, s, action, payload):
            result = s.web_action("preparewrite", {"action":action,"payload":payload})
            return {**payload, "approval":result["approval"]}

        def file_meta(self, name="отчёт.csv", content=b"a,b\r\n"):
            return dict(name=name, size=len(content), sha256=hashlib.sha256(content).hexdigest())

        def test_queue_scopes_and_filters(self):
            s = self.s
            s.db[A].update(agent={"id":AGENT,"sys_label":"Инженер"}, title="Проверка сети")
            s.db[B].update(agent=None, work_group=B, state=NEXT)
            def hits(scope, **filters):
                return [r["id"] for r in s.web_action("queue",dict(scope=scope, **filters))["items"]]
            self.assertEqual(hits("all"), [A,B])
            self.assertEqual(hits("mine"), [A])
            self.assertEqual(hits("teams"), [A])
            self.assertEqual(hits("free"), [B])
            self.assertEqual(hits("teams",work_group=B), [])
            self.assertEqual(hits("all",state=NEXT, text="inc0000002"), [B])
            self.assertEqual(hits("all",text="СЕТИ",priority=INITIAL["priority"]), [A])
            with self.assertRaises(Failure):
                s.web_action("read", {"number":"INC0000001", "expected_id":B})

        def test_queue_unknown_actor(self):
            self.s.current_customer = None
            self.assertTrue(self.s.web_action("queuecatalog",{})["warnings"])
            for scope in ("mine","teams","unknown"):
                with self.assertRaises(Failure):
                    self.s.web_action("queue", {"scope":scope})
            self.assertEqual(len(self.s.web_action("queue",{})["items"]),2)

        def test_queue_pages_and_search_after_first_batch(self):
            s = self.s
            sample = s.db[A]
            s.db = {}
            for n in range(504):
                uid = str(uuid.uuid4())
                s.db[uid] = dict(sample, id=uid, number_task=f"INC{n:07}",title="Тест")
            page = s.web_action("queue", {"source":"get"})
            self.assertEqual(len(page["items"]),30)
            more = s.web_action("queue", {"offset":page["cursor"],"source":"get"})
            self.assertEqual(more["items"][0]["number"], "INC0000030")
            search = {"text":"INC0000503","source":"get","search_fields":["number_task"]}
            first = s.web_action("queue",search)
            self.assertEqual((first["items"],first["more"],first["offset"]),([],True,500))
            last = s.web_action("queue",dict(search,offset=first["offset"]))
            self.assertEqual(last["items"][0]["number"],search["text"])
            self.assertFalse(last["more"])

        def test_binary_multipart_on_wire(self):
            from email.parser import BytesParser
            from email import policy
            from urllib.parse import parse_qs
            captured = []
            class Receiver(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass
                def do_POST(self):
                    data = self.rfile.read(int(self.headers["Content-Length"]))
                    header = self.headers["Content-Type"]
                    captured.append((self.path, self.headers.get("Authorization"), header, data))
                    self.send_response(201)
                    self.end_headers()
                    self.wfile.write(json.dumps({"uploaded":True,"id":C}).encode())
            name, content = "отчёт.csv", b"a,b\r\n\xff\x00\r\n"
            with ThreadingHTTPServer(("127.0.0.1",0),Receiver) as server:
                thread = threading.Thread(target=server.serve_forever,args=(0.02,),daemon=True)
                thread.start()
                try:
                    from urllib.request import ProxyHandler
                    client = LoopbackUpload()
                    client.client = build_opener(ProxyHandler({}), NoRedirect())
                    client.base = "http://127.0.0.1:" + str(server.server_port)
                    client.token = "local-test"
                    result = client.upload_files("incident", A, [(name,memoryview(content))])
                finally:
                    server.shutdown()
                    thread.join()
            self.assertEqual(result,{"uploaded":[{"name":name,"id":C}]})
            (path, auth, header, body), = captured
            self.assertEqual(auth,"Bearer local-test")
            self.assertEqual(urlsplit(path).path,"/api/file")
            self.assertEqual(parse_qs(urlsplit(path).query),
                dict(table_url_path=["incident"],table_obj_id=[A],attachment=["true"],type=["file"]))
            envelope = BytesParser(policy=policy.default).parsebytes(
                b"Content-Type: " + header.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
            part, = envelope.iter_parts()
            self.assertEqual(part.get_param("name",header="Content-Disposition"),"filename")
            self.assertEqual(part.get_filename(),name)
            self.assertEqual(part.get_payload(decode=True),content)

        def test_file_limits(self):
            first = self.file_meta()
            for items in ([self.file_meta("../file")],[first]*2,[dict(first,size=0)],
                          [dict(first,size=MAX_UPLOAD),self.file_meta("b")],
                          [self.file_meta(str(n)) for n in range(MAX_FILES+1)]):
                with self.assertRaises(Failure):
                    check_manifest(items)
            self.assertEqual(check_manifest([dict(first,size=MAX_UPLOAD)]),MAX_UPLOAD)

        def test_ticket_file_confirmation_binding_and_replay(self):
            s, data = self.s, dict(self.read(),files=[self.file_meta()])
            content = b"a,b\r\n"
            with self.assertRaises(Failure):
                s.web_action("upload",data,content)
            for changed, body in (({},b"a;c\r\n"),({"files":[self.file_meta("b")]},content),({},b"")):
                req = self.approved(s,"upload",data)
                with self.assertRaises(Failure):
                    s.web_action("upload",{**req,**changed},body)
            self.assertFalse(s.fake_files)
            req = self.approved(s,"upload",data)
            self.assertEqual(len(s.web_action("upload",req,content)["uploaded"]),1)
            with self.assertRaises(Failure):
                s.web_action("upload",req,content)
            self.assertEqual(s.web_action("attachments",data)["items"],["отчёт.csv"])
            req = self.approved(s,"upload",data)
            next_ticket = self.read(s,"INC0000002")
            with self.assertRaises(Failure):
                s.web_action("upload",req,content)
            self.assertEqual(s.web_action("attachments",next_ticket)["items"],[])
            self.assertEqual(len(s.fake_files),1)

        def test_upload_stops_on_partial_failure(self):
            s = self.s
            s.fail_file = "2"
            data = dict(self.read(),files=[self.file_meta(name,b"x") for name in "123"])
            req = self.approved(s,"upload",data)
            r = s.web_action("upload",req,b"xxx")
            self.assertIn("1 из 3",r["warning"])
            self.assertEqual([x["name"] for x in r["uploaded"]],["1"])
            self.assertEqual([x[3] for x in self.writes("POST") if x[0]=="/api/file"],["1","2"])

        def test_create_files_respect_verified_id_and_duplicate(self):
            s = self.s
            def prepare():
                s.body.update(title="Проверка вложений", description="Тест")
                return self.approved(s,"create",dict(form_id=s.body["FormID"],files=[self.file_meta()]))
            req = prepare()
            s.body["title"] += "!"
            with self.assertRaises(Failure):
                s.web_action("create",req,b"a,b\r\n")
            self.assertFalse(self.writes("PUT"))
            self.assertEqual(len(s.web_action("create",prepare(),b"a,b\r\n")["uploaded"]),1)
            self.assertEqual(s.fake_files[0]["table_obj_id"],C)
            duplicate = s.web_action("create",prepare(),b"a,b\r\n")
            self.assertEqual(duplicate["uploaded"],[])
            self.assertTrue(duplicate["warning"])
            self.assertEqual(len(s.fake_files),1)
            self.assertEqual(len(self.writes("PUT")),1)

        def test_partial_upload_belongs_to_new_ticket_only(self):
            s = self.s
            s.fail_file = "2"
            payload = dict(form_id=s.body["FormID"],files=[self.file_meta(name,b"x") for name in "123"])
            req = self.approved(s,"create",payload)
            result = s.web_action("create",req,b"xxx")
            self.assertEqual(result["pending_ticket"],C)
            self.assertNotEqual(payload["form_id"],result["form_id"])
            self.assertEqual([x["name"] for x in result["uploaded"]],["1"])
            self.assertEqual([x[3] for x in self.writes("POST") if x[0]=="/api/file"],["1","2"])

        def test_new_comment_files_and_failure(self):
            s, scope = self.writable()
            data = dict(self.comment_payload(scope),files=[self.file_meta()])
            with self.assertRaises(Failure):
                s.web_action("commentcreate",data,b"a,b\r\n")
            self.assertFalse(s.comment_calls or s.fake_files)
            s.web_action("commentcreate",self.approved(s,"commentcreate",data),b"a,b\r\n")
            self.assertEqual(s.fake_files[0]["table_url_path"],"FormID")
            self.assertEqual(s.fake_files[0]["table_obj_id"],s.comment_calls[0][2])
            s.fail_file = "ошибка.txt"
            data = dict(self.comment_payload(scope,"Ошибка"),files=[self.file_meta(s.fail_file)])
            with self.assertRaises(AttachmentFailure):
                s.web_action("commentcreate",self.approved(s,"commentcreate",data),b"a,b\r\n")
            self.assertEqual(len(s.comment_calls),1)
            with self.assertRaises(Failure):
                s.web_action("commentcreate",self.approved(s,"commentcreate",data),b"a,b\r\n")
            data.update(request_id=str(uuid.uuid4()),files=[])
            s.web_action("commentcreate",self.approved(s,"commentcreate",data))
            self.assertEqual(len(s.comment_calls),2)

        def test_comment_edit_requires_exact_confirmation(self):
            for foreign in (False,True):
                s, record, edit = self.setup_edit(foreign=foreign)
                edit["confirm_foreign"] = foreign
                with self.assertRaises(Failure):
                    s.web_action("commentedit",edit)
                req = self.approved(s,"commentedit",edit)
                with self.assertRaises(Failure):
                    s.web_action("commentedit",dict(req,text="Другая правка"))
                self.assertEqual(len(s.comment_calls),1)
                req = self.approved(s,"commentedit",edit)
                s.web_action("commentedit",req)
                self.assertEqual(record["text"],edit["text"])
                with self.assertRaises(Failure):
                    s.web_action("commentedit",req)

        def test_vpn_probe_allowlist_and_no_auth(self):
            from unittest.mock import MagicMock
            response=MagicMock()
            response.__enter__.return_value=response
            response.code=302
            opener=MagicMock()
            opener.open.return_value=response
            with patch(__name__+".network_opener",return_value=opener) as factory:
                result=check_contours(direct=True)
                self.assertEqual(len(result["contours"]),len(CONTOURS))
                self.assertTrue(all(x["ok"] for x in result["contours"]))
                self.assertEqual(result["mode"],"direct")
                requests=[c.args[0] for c in opener.open.call_args_list]
                self.assertEqual({q.full_url for q in requests},{x+"/" for x in CONTOURS})
                self.assertTrue(all(q.get_method()=="HEAD" and not q.has_header("Authorization") and not q.has_header("Cookie") and q.data is None for q in requests))
                self.assertEqual(factory.call_count,len(CONTOURS))
                with self.assertRaises(Failure):check_contour("https://example.invalid")
                self.assertEqual(factory.call_count,len(CONTOURS))

        def test_network_failure_messages(self):
            self.assertIn("DNS",network_error_message(URLError(socket.gaierror())))
            self.assertIn("сертификат",network_error_message(URLError(ssl.SSLCertVerificationError())))
            self.assertIn("ожидания",network_error_message(TimeoutError()))
            from unittest.mock import MagicMock
            opener=MagicMock()
            opener.open.side_effect=URLError(socket.gaierror())
            with patch(__name__+".network_opener",return_value=opener):
                result=check_contour(CONTOURS[0])
            self.assertFalse(result["ok"])
            self.assertIn("DNS",result["message"])

        def test_vpn_proxy_mode_is_shared_with_session(self):
            from unittest.mock import MagicMock
            with patch(__name__+".build_opener",return_value=MagicMock()) as factory:
                session=Session(direct=True)
                self.assertEqual(factory.call_args.args[0].proxies,{})
                self.assertTrue(any(isinstance(h,HTTPCookieProcessor) for h in factory.call_args.args))
                network_opener(True)
                self.assertEqual(factory.call_args.args[0].proxies,{})
                self.assertFalse(any(isinstance(h,HTTPCookieProcessor) for h in factory.call_args.args))

        def test_vpn_check_local_endpoint(self):
            result={"mode":"demo","contours":[]}
            with LocalServer(("127.0.0.1",0),Handler,Fake,network_check=lambda:result) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
                try:
                    url=f"http://127.0.0.1:{server.server_address[1]}/api/checkvpn"
                    req=Request(url,data=b"{}",headers={"X-App":"1","Content-Type":"application/json"})
                    with urlopen(req,timeout=3) as r:self.assertEqual(json.load(r),result)
                    bad=Request(url,data=b'{"host":"https://example.invalid"}',headers={"X-App":"1","Content-Type":"application/json"})
                    with self.assertRaises(HTTPError) as err:urlopen(bad,timeout=3)
                    self.assertEqual(err.exception.code,400)
                finally:
                    server.shutdown();thread.join(2)

        def test_notification_hosts_from_title(self):
            cases = (
                ("В системе мониторинга сработал алерт по сервису 1.1.1 (hostname) в регионе PD20.", "hostname"),
                ("Сервис ( host-a.example, host-b.example ) в регионе PD20.", "host-a.example, host-b.example"),
                ("Сервис 1.1.1 в регионе PD20.", ""),
                ("Сервис () в регионе PD20.", ""),
                ("Сервис (   ) в регионе PD20.", ""),
                ("Сервис (hostname в регионе PD20.", ""),
                ("Сервис (host (detail))", ""),
                (None, ""),
            )
            for title, expected in cases:
                with self.subTest(title=title):
                    self.assertEqual(self.s.notification_hosts(title), expected)
            self.s.db[A]["title"] = cases[0][0]
            self.s.db[B]["title"] = cases[2][0]
            first = self.s.act("read", {"number":"INC0000001"})["ticket"]["notification"]
            second = self.s.act("read", {"number":"INC0000002"})["ticket"]["notification"]
            self.assertEqual(first["hosts"],"hostname")
            self.assertEqual(second["hosts"],"")
            self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in self.s.calls))

        def test_notification_snapshot_both_contours_and_switch(self):
            for contour in CONTOURS:
                session = Fake()
                session.act("login", {"login":"alert-user","password":"mock","base":contour})
                session.db[A].update(title="Сбой сервиса GTOPS-1234", description="GTOPS-1234",
                    service={"id":INITIAL["service"],"name":"Сервис А"},
                    custom_addit_inst={"id":INITIAL["addit"]["custom_addit_inst"],"name":"PD40"},
                    custom_addit_org={"id":INITIAL["addit"]["custom_addit_org"],"name":"Ведомство А"})
                t = session.act("read",{"number":"INC0000001"})["ticket"]
                alert=t["notification"]
                self.assertEqual(alert["title"],"Сбой сервиса GTOPS-1234")
                self.assertEqual(alert["region"],"PD40")
                self.assertEqual(alert["service"],"Сервис А")
                self.assertEqual(alert["department"],"Ведомство А")
                self.assertEqual(alert["gtops"],"GTOPS-1234")
                self.assertEqual(alert["number"],"INC0000001")
                self.assertEqual(alert["inc_url"],contour+"/portal/Divo2_0/TaskList/Task_NEW?id="+A)
                second=session.act("read",{"number":"INC0000002"})["ticket"]["notification"]
                self.assertNotEqual(second["title"],alert["title"])
                self.assertEqual(second["inc_url"],contour+"/portal/Divo2_0/TaskList/Task_NEW?id="+B)
                self.assertEqual(second["gtops"],"")
                self.assertEqual(second["number"],"INC0000002")
                self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in session.calls))

        def test_notification_unknown_fields_not_uuid_or_wrong_gtops(self):
            record={"id":A,"number_task":"INC0000001","title":"GTOPS-1111 и GTOPS-2222",
                    "custom_addit_inst":B,"custom_addit_org":None,"service":C}
            with patch.object(self.s,"shown",side_effect=lambda k,v:v):
                alert=self.s.notification_view(record)
            self.assertEqual([alert[k] for k in ("region","department","service","gtops")],["","","",""])
            self.assertEqual(alert["inc_url"],CONTOURS[0]+"/portal/Divo2_0/TaskList/Task_NEW?id="+A)

        def test_sla_timestamp_and_seconds(self):
            expected=1767225600000
            self.assertEqual(self.s.sla_deadline_ms("2026-01-01T00:00:00Z"),expected)
            self.assertEqual(self.s.sla_deadline_ms("2026-01-01 03:00:00", "+03:00"),expected)
            self.assertIsNone(self.s.sla_deadline_ms("2026-01-01 00:00:00"))
            self.assertIsNone(self.s.sla_deadline_ms("not a date"))
            self.assertEqual(self.s.sla_seconds(15,"minutes"),900)
            self.assertIsNone(self.s.sla_seconds(15,"duration"))

        def test_only_resolution_in_queue_and_ticket(self):
            self.s.db[A]["reaction_remaining_seconds"]=15
            self.s.db[A]["sla_remaining_seconds"]=25
            self.s.timer_rows=[{"id":C,"table_obj_id":A,"state":{"id":"in_progress"},
                "duration_plan":486000,"working_time_after":477358,"is_breached":False}]
            self.s.calls.clear()
            row=self.s.act("queue",{})["rows"][0]
            self.assertEqual(set(row["sla_metrics"]),{"resolution"})
            self.assertEqual(row["sla"]["seconds"],477358)
            calls=[c for c in self.s.calls if c[0] in ("/api/table/task","/api/table/incident","/api/table/timemanagerinstance")]
            self.assertEqual([(c[0],c[1]) for c in calls],
                             [("/api/table/task","POST"),("/api/table/timemanagerinstance","POST")])
            self.assertEqual(calls[0][3]["fields"],[{"name":k} for k in self.s.QUEUE_FIELDS])
            self.s.calls.clear()
            self.assertEqual(self.s.ticket_sla(A,"В работе"),row["sla_metrics"])
            self.assertEqual([(c[0],c[1]) for c in self.s.calls],[("/api/table/timemanagerinstance","POST")])

        def test_sla_diagnostics_no_metadata_requests(self):
            self.s.calls.clear()
            diag=self.s.act("slameta",{})["schema"]
            self.assertEqual(set(diag),{"timemanagerinstance"})
            self.assertEqual(diag["timemanagerinstance"]["filters"]["time_manager_type.name"],"Выполнение")
            self.assertFalse(any(c[0].startswith("/api/table/") for c in self.s.calls))

        def test_missing_resolution_does_not_use_other_metrics(self):
            self.s.db[A].update(reaction_remaining_seconds=15,sla_remaining_seconds=25)
            row=self.s.act("queue",{})["rows"][0]
            self.assertEqual(row["sla_metrics"],{"resolution":{"mode":"unknown"}})
            self.assertEqual(self.s.ticket_sla(A,"В работе"),row["sla_metrics"])

        def test_confirmed_resolution_contract(self):
            # Screenshot values, synthetic ticket/record IDs.
            row={"id":C,"table_obj_id":A,"duration_plan":486000,"duration_fact":0,
                 "planned_end_time":"2026-12-30T09:49:03Z","end_time":None,
                 "working_time_after":477358,"working_time_before":8642,
                 "percent":2,"is_breached":False,"state":{"id":"in_progress"}}
            self.s.timer_rows=[row,{**row,"id":NEXT,"timer_type":"Реакция","working_time_after":1}]
            out=self.s.act("queue",{})["rows"]
            by_id={r["id"]:r["sla"] for r in out}
            value=by_id[A]
            self.assertEqual(value["mode"],"remaining")
            self.assertEqual(value["seconds"],477358)
            self.assertEqual(value["target_seconds"],486000)
            self.assertEqual(value["used_seconds"],8642)
            self.assertEqual(value["planned_at"],"2026-12-30T09:49:03Z")
            self.assertFalse(value["late"])
            self.assertEqual(by_id[B]["mode"],"unknown")
            calls=[c for c in self.s.calls if c[0]=="/api/table/timemanagerinstance"]
            self.assertEqual(len(calls),1)
            self.assertEqual(calls[0][1],"POST")
            self.assertEqual(calls[0][3]["filters"]["data"][1],self.s.rule("time_manager_type.name","Выполнение"))
            self.assertEqual(self.s.ticket_sla(A,"В работе")["resolution"],value)
            self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in self.s.calls))

        def test_resolution_completed_breached_and_ambiguous(self):
            row={"id":C,"table_obj_id":A,"state":{"id":"done"},"duration_fact":0,
                 "is_breached":False,"end_time":"2026-12-24T18:49:35Z"}
            self.s.timer_rows=[row]
            self.assertEqual(self.s.resolution_timers([A])[A]["elapsed_seconds"],0)
            self.assertEqual(self.s.resolution_timers([A])[A]["mode"],"done")
            self.s.timer_rows=[{**row,"state":{"id":"in_progress"},"end_time":None,
                                "working_time_after":0,"is_breached":True}]
            self.assertTrue(self.s.resolution_timers([A])[A]["late"])
            self.s.timer_rows=[row,{**row,"id":NEXT}]
            self.assertEqual(self.s.resolution_timers([A]),{})
            self.assertEqual(self.s.resolution_timers([A,B]),{})

        def test_resolution_foreign_id_and_read_failure(self):
            bad={"count":1,"results":[{"id":C,"table_obj_id":B}]}
            with patch.object(self.s,"api",return_value=bad):
                self.assertEqual(self.s.resolution_timers([A]),{})
            with patch.object(self.s,"api",side_effect=Failure("read denied")):
                self.assertEqual(self.s.resolution_timers([A]),{})

        def test_queue_search_filters_and_pagination(self):
            self.s.db[A]["initiator"] = self.s.current_customer
            self.s.db[B]["initiator"] = B
            self.s.db[B]["customer"] = B
            self.assertEqual(len(self.s.act("queue", {})["rows"]), 2)
            result = self.s.act("queue", {"mine": True})
            self.assertEqual([r["id"] for r in result["rows"]], [A])
            result = self.s.act("queue", {"q": "0000002", "filters": {"state": INITIAL["state"]}})
            self.assertEqual([r["id"] for r in result["rows"]], [B])
            self.assertEqual(self.s.act("queue", {"offset":30})["rows"], [])
            for i in range(31):
                uid = str(uuid.uuid4())
                self.s.db[uid] = {**self.s.db[A], "id":uid, "number_task":f"INC{i+10:07}"}
            first = self.s.act("queue", {})
            second = self.s.act("queue", {"offset":30})
            self.assertTrue(first["next"])
            self.assertEqual(len(first["rows"]),30)
            self.assertFalse(second["next"])
            self.assertEqual(len(second["rows"]),3)
            self.assertFalse({x["id"] for x in first["rows"]}&{x["id"] for x in second["rows"]})

        def test_page_count_is_not_total(self):
            for i in range(63):
                uid=str(uuid.uuid4())
                self.s.db[uid]={**self.s.db[A],"id":uid,"number_task":f"INC{i+10:07}"}
            original=self.s.api
            def page_count(path,params=None,body=None,method=None):
                out=original(path,params,body,method)
                if path in ("/api/table/task","/api/table/incident") and method=="POST":
                    out["count"]=len(out["results"])
                return out
            with patch.object(self.s,"api",side_effect=page_count):
                first=self.s.act("queue",{})
                second=self.s.act("queue",{"offset":30})
                third=self.s.act("queue",{"offset":60})
                back=self.s.act("queue",{"offset":30})
                self.assertEqual([len(x["rows"]) for x in (first,second,third)],[30,30,5])
                self.assertEqual([x["next"] for x in (first,second,third)],[True,True,False])
                self.assertEqual([x["count"] for x in (first,second,third)],[None,None,65])
                ids=lambda page:{r["id"] for r in page["rows"]}
                self.assertFalse(ids(first)&ids(second))
                self.assertFalse(ids(second)&ids(third))
                self.assertEqual(ids(back),ids(second))
                explore=self.s.act("explorer",{"table":"task","fields":["title"]})
                self.assertTrue(explore["next"])
                self.assertIsNone(explore["count"])
                self.assertEqual(len(explore["rows"]),30)
            self.assertTrue(any(c[0]=="/api/table/task" and c[1]=="POST" and c[3]["offset"]==30 and c[3]["limit"]==1 for c in self.s.calls))
            self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in self.s.calls))

        def test_page_exact_multiple_and_ignored_offset(self):
            for i in range(28):
                uid=str(uuid.uuid4())
                self.s.db[uid]={**self.s.db[A],"id":uid,"number_task":f"INC{i+10:07}"}
            result=self.s.act("queue",{})
            self.assertFalse(result["next"])
            self.assertEqual(result["count"],30)
            original=self.s.read_page
            def ignore_offset(table,fields,offset=0,limit=30,rule=None,order=None):
                return original(table,fields,0,limit,rule,order)
            with patch.object(self.s,"read_page",side_effect=ignore_offset):
                out=self.s.act("queue",{})
                self.assertFalse(out["next"])
                self.assertIsNone(out["count"])
                self.assertIn("повторил",out["paging_note"])

        def test_paging_probe_failure_keeps_rows(self):
            for i in range(28):
                uid=str(uuid.uuid4())
                self.s.db[uid]={**self.s.db[A],"id":uid,"number_task":f"INC{i+10:07}"}
            original=self.s.read_page
            def fail_probe(table,fields,offset=0,limit=30,rule=None,order=None):
                if offset==30 and limit==1:raise Failure("mock timeout")
                return original(table,fields,offset,limit,rule,order)
            with patch.object(self.s,"read_page",side_effect=fail_probe):
                out=self.s.act("queue",{})
                self.assertEqual(len(out["rows"]),30)
                self.assertTrue(out["next"])
                self.assertIsNone(out["count"])
                self.assertIn("Не удалось проверить",out["paging_note"])

        def test_queue_validation_and_ignored_filter(self):
            for d in ({"filters":{"state":"bad"}},{"filters":{"password":A}},
                      {"mine":"false"},{"offset":-1},{"order":"invalid"}):
                with self.assertRaises(Failure):
                    self.s.act("queue",d)
            with patch.object(self.s,"read_page",return_value=([self.s.db[B]],1)):
                with self.assertRaisesRegex(Failure,"не подтвердил фильтры"):
                    self.s.act("queue",{"q":"INC0000001","search_fields":["number_task"]})
            self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in self.s.calls))

        def test_explorer_readonly_schema_and_profile(self):
            tables = self.s.act("explorertables",{})["tables"]
            self.assertIn("task",tables)
            self.assertNotIn("user",tables)
            schema = self.s.act("explorer",{"table":"task","schema_only":True})["schema"]
            self.assertNotIn("password",[x["name"] for x in schema])
            row = self.s.act("explorer",{"table":"task","fields":["title"]})["rows"][0]
            self.assertEqual(set(row),{"title","id"})
            for d in ({"table":"user","schema_only":True}, {"table":"../task","schema_only":True},
                      {"table":"task","fields":["password"]}):
                with self.assertRaises(Failure):
                    self.s.act("explorer",d)
            profile = self.s.act("profile",{})["profile"]
            self.assertEqual(profile["login"],"alice")
            self.assertNotIn("access",profile)
            self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in self.s.calls))

        def test_description_breaks(self):
            raw="Добрый день!<br>Текст<BR /><br/>x < 3 и <host><br>"
            plain="Добрый день!\nТекст\n\nx < 3 и <host>\n"
            self.s.db[A]["description"]=raw
            scope=self.read()
            def desc(fields):
                return next(f["v"] for f in fields if f["k"]=="description")
            self.assertEqual(desc(self.s.ticket_view()["fields"]),plain)
            self.assertEqual(self.s.STATE["old"]["description"],raw)
            self.assertEqual(self.s.act("diff",dict(scope,changes={"description":plain}))["count"],0)
            data=self.s.ticket_template(dict(scope,fields=["description"]))
            self.assertEqual(data["description"],plain)
            data["description"]=raw
            atomic_json(self.s.folder/"legacy.json",data)
            self.assertEqual(desc(self.s.act("load",{"name":"legacy"})["draft"]),plain)
            self.assertFalse(self.writes("PATCH"))
            result=self.s.act("commit",self.confirmed(scope,{"description":plain+"Готово"}))
            self.assertEqual(desc(result["ticket"]["fields"]),plain+"Готово")
            self.assertEqual(len(self.writes("PATCH")),1)
            self.assertEqual(description_text("а\r\nб\rв"),"а\nб\nв")

        def test_ticket_to_template(self):
            scope=self.read()
            before=deepcopy(self.s.body)
            old=deepcopy(self.s.STATE['old'])
            data=dict(scope,source="ticket",name="Заявка 1.1",fields=["title"],edits={"title":"Новая тема 1.1"})
            nonce=self.s.web_action("preparewrite",dict(action="save",payload=data))
            self.s.web_action("save",dict(data,**nonce))
            self.assertEqual(self.s.body,before)
            self.assertEqual(self.s.STATE['old'],old)
            self.s.act("load",{"name":data["name"]})
            self.assertEqual(self.s.body["title"],"Новая тема 1.1")
            self.assertEqual(self.s.body["state"],INITIAL["state"])
            self.assertNotEqual(self.s.body["FormID"],before["FormID"])
            for k in ["id","state","number_task","customer","filesmessage"]:
                with self.assertRaises(Failure):
                    self.s.ticket_template(dict(data,fields=[k],edits={}))
            with self.assertRaises(Failure):
                self.s.ticket_template(dict(data,revision="stale"))

        def test_reconnect_after_failed_renewal(self):
            self.read()
            revision=self.s.ticket_revision
            token=self.s.token
            self.s.STATE["at"]-=241
            with patch.object(self.s,"api",side_effect=Disconnected("offline")):
                with self.assertRaises(Disconnected):
                    self.s.web_action("heartbeat",{})
            self.assertEqual(self.s.token,token)
            self.s.calls.clear()
            self.assertTrue(self.s.web_action("heartbeat",{})["connected"])
            self.assertEqual([c[0] for c in self.s.calls],["/api/token/refresh/","/api/user/me"])
            self.assertEqual(self.s.ticket_revision,revision)
            self.assertEqual(self.s.token,"mock-refreshed")
        def test_reconnect_wire(self):
            from email.message import Message
            def response(code, obj):
                r=io.BytesIO(json.dumps(obj).encode())
                r.code=code
                r.headers=Message()
                r.headers["Content-Type"]="application/json"
                return r
            for method in ("GET", "PATCH"):
                s=Session()
                s.api=LoopbackUpload.transport.__get__(s)
                s.base="http://127.0.0.1:1"
                s.token="expired"
                s.STATE["at"]=time.monotonic()
                with patch.object(s.client,"open",side_effect=[
                        response(401,{}),response(200,{"access":"fresh"}),response(200,{"connected":True})]) as op:
                    if method=="GET":
                        self.assertTrue(s.web_action("heartbeat",{})["connected"])
                        self.assertEqual(op.call_count,3)
                    else:
                        with self.assertRaises(Failure):
                            s.api("/api/table/task/test",body={},method="PATCH")
                        self.assertEqual(op.call_count,2)
                    self.assertEqual(s.token,"fresh")
                    self.assertEqual(op.call_args_list[1].args[0].full_url,s.base+"/api/token/refresh/")
                s.STATE["at"]-=241
                with patch.object(s.client,"open",side_effect=[URLError(TimeoutError()),response(503,{}),response(401,{})]):
                    for _ in range(2):
                        with self.assertRaises(Disconnected):
                            s.act("heartbeat",{})
                        self.assertEqual(s.token,"fresh")
                    with self.assertRaises(Failure):
                        s.act("heartbeat",{})
                    self.assertFalse(s.token)

        def test_refresh_without_password_and_no_write_replay(self):
            self.assertEqual(self.s.password,"")
            self.s.STATE["at"] -= 241
            self.s.act("profile",{})
            self.assertEqual(self.s.token,"mock-refreshed")
            self.assertEqual(sum(c[0]=="/api/token/refresh/" for c in self.s.calls),1)
            self.s.STATE["at"] -= 241
            before = len(self.s.calls)
            with patch.object(self.s,"refresh_auth",side_effect=Failure("expired")):
                with self.assertRaises(Failure):
                    self.s.act("create",{"form_id":self.s.body["FormID"]})
            self.assertEqual(len(self.s.calls),before)

        def test_otp_http_pending_confirm_and_cleanup(self):
            with LocalServer(("127.0.0.1",0),Handler,OtpFake) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                try:
                    url=f"http://127.0.0.1:{server.server_address[1]}/api/"
                    def post(a,d,token=""):
                        req=Request(url+a,data=json.dumps(d).encode(),headers={"X-App":"1","X-Session":token,"Content-Type":"application/json"})
                        try:
                            with urlopen(req,timeout=5) as r:
                                return r.status,json.load(r)
                        except HTTPError as e:
                            with e:
                                return e.code,json.load(e)
                    code,r=post("login",{"login":"otp-user","password":"mock"})
                    self.assertEqual(code,200)
                    self.assertTrue(r["two_factor"])
                    self.assertNotIn("private-eph-test",json.dumps(r))
                    token=r["session"]
                    self.assertEqual(post("profile",{},token)[0],401)
                    self.assertEqual(post("loginconfirm",{"code":"000000"},token)[0],400)
                    self.assertEqual(post("loginconfirm",{"code":"654321"},token)[0],200)
                    self.assertEqual(post("profile",{},token)[0],200)
                    self.assertEqual(post("loginconfirm",{"code":"654321"},token)[0],400)
                    self.assertEqual(post("logout",{},token)[0],200)
                    self.assertEqual(post("profile",{},token)[0],401)
                    code,r=post("login",{"login":"timeout","password":"mock"})
                    token=r["session"]
                    server.manager.sessions[token].otp_until=0
                    self.assertEqual(post("loginconfirm",{"code":"654321"},token)[0],401)
                finally:
                    server.shutdown()
                    thread.join(2)

        def test_nested_comment_visibility(self):
            self.assertIs(Session.comment_visibility({"messagecenter_message_simple":{"extint":True}}),True)
            self.assertIs(Session.comment_visibility({"extint":False}),False)
            self.assertIsNone(Session.comment_visibility({"extint":True,"messagecenter_message_simple":{"extint":False}}))
            session, scope = self.wire_session()
            original = session.api
            def nested(path, params=None, body=None, method=None):
                out=original(path,params,body,method)
                if path.endswith("/messagecenter_message") and body:
                    for row in out["results"]:
                        row["messagecenter_message_simple"]["extint"]=row.pop("extint")
                return out
            with patch.object(session,"api",side_effect=nested):
                result=session.act("commentcreate",{**self.comment_payload(scope),"extint":True})
                self.assertTrue(valid(result["comment_id"]))
                self.assertIs(session.act("chat",scope)["rows"][0]["extint"],True)

        def test_pd33_two_factor_and_upload(self):
            class Both(OtpFake):
                def auth(self):
                    if not self.pd33_confirmed:
                        raise PD33NameMismatch("Имя не совпадает")
                    return super().auth()
            mgr = SessionManager(Both)
            login = {"login":"dev@example.invalid","password":"one-time-test","base":PD33}
            digest = bytes(range(32))
            with patch(__name__+".pd33_preview", return_value=(digest,{"host":PD33_HOST})):
                challenge = mgr.login(login)["pd33"]
                approved = dict(login,confirm_pd33=challenge["confirmation"])
                result = mgr.login(approved)
                with self.assertRaises(Failure):
                    mgr.login(approved)
            self.assertTrue(result["pd33_confirmed"] and result["two_factor"])
            self.assertNotIn("private-eph-test", str(result))
            s = mgr.sessions[result["session"]]
            self.assertEqual(s.password,"")
            self.assertTrue(any(isinstance(h,PD33Handler) and h.approved_digest==digest
                                for h in s.client.handlers))
            with self.assertRaises(Failure):
                s.web_action("profile",{})
            with self.assertRaises(Failure):
                s.web_action("loginconfirm",{"code":"9999"})
            ready = s.web_action("loginconfirm",{"code":"654321"})
            self.assertEqual(ready["queue_key"],s.folder.name)
            self.assertIsNone(s.pending_otp)
            self.assertEqual(s.web_action("profile",{})["profile"]["contour"],PD33)
            scope = self.read(s)
            payload = {**scope,"files":[self.file_meta("check.txt",b"ok")]}
            with self.assertRaises(Failure):
                s.web_action("upload",payload,b"ok")
            upload = self.approved(s,"upload",payload)
            self.assertEqual(len(s.web_action("upload",upload,b"ok")["uploaded"]),1)
            with self.assertRaises(Failure):
                s.web_action("upload",upload,b"ok")
            mgr.logout(result["session"],s)
            self.assertFalse(s.pd33_confirmed or s.token or mgr.sessions)

        def test_queue_types_personal_and_group_intersection(self):
            s = self.s
            s.directories["tasktype"]=[dict(id=TASK_TYPE,name="Инцидент"),dict(id=B,name="Запрос")]
            s.db[A].update(agent=AGENT,customer=B,initiator=B)
            s.db[B].update(agent=None,task_type=B,customer=s.current_customer,work_group=B)
            metadata = s.web_action("queuemeta",{})["filters"]["task_type"]
            self.assertEqual({x["id"]:x["text"] for x in metadata},{TASK_TYPE:"Инцидент",B:"Запрос"})
            before = len(s.calls)
            s.web_action("queuecatalog",{})
            self.assertEqual(len(s.calls),before)
            for source in ("post","get"):
                def hits(scope, **filters):
                    page=s.web_action("queue",dict(scope=scope,source=source,**filters))
                    return [x["id"] for x in page["items"]]
                self.assertEqual(hits("mine"),[A])
                self.assertEqual(hits("related"),[A,B])
                self.assertEqual(hits("related",task_type=B),[B])
                self.assertEqual(hits("teams",work_group=B),[])
                self.assertEqual(hits("teams",task_type=TASK_TYPE),[A])
                self.assertEqual(hits("free",task_type=B),[B])
            self.assertFalse(any(c[1] in ("PUT","PATCH","DELETE") for c in s.calls))

        def test_queue_legacy_get_preserves_type_scope_and_sla(self):
            s=self.s
            s.db[A].update(agent=AGENT,task_type=B)
            s.db[B].update(agent=AGENT,task_type=TASK_TYPE)
            s.timer_rows=[dict(id=C,table_obj_id=A,state="in_progress",working_time_after=1500)]
            upstream=s.api
            def compat(path,params=None,body=None,method=None):
                if path=="/api/table/task" and method=="POST":
                    raise Failure("POST unsupported")
                return upstream(path,params,body,method)
            with patch.object(s,"api",side_effect=compat):
                result=s.web_action("queue",dict(scope="mine",task_type=B))
                self.assertEqual(result["source"],"get")
                self.assertEqual([x["id"] for x in result["items"]],[A])
                self.assertEqual(result["items"][0]["sla"]["seconds"],1500)

        def test_wire_readonly_messages(self):
            s,scope=self.wire_session()
            s.act("commentcreate",self.comment_payload(scope))
            s.metadata["messagecenter_message_simple"]["messages"]={"editable":False}
            result=s.act("chat",scope)
            self.assertFalse(result["comment"]["edit"])
            self.assertFalse(result["rows"][0]["can_edit"])
            with self.assertRaises(Failure):
                s.web_action("commentprepare",dict(scope,message_id=s.messages[0]["id"]))

        def test_sidebar_disclosures(self):
            for target in ("nav","views"):
                self.assertEqual(PAGE.count('aria-controls="'+target+'"'),1)
            for key in ("sidebar","queueMenu"):
                self.assertIn("preference('"+key+"'",PAGE)
                self.assertIn("rememberNav('"+key+"'",PAGE)

        def test_workspace_widgets(self):
            self.assertNotIn("Время реакции", PAGE)
            for name in ("menu","nav","tc","te","tq","foldQueues","views","typesNav","allTypes","systemNav","tx","tp",
                         "ticketSla","qType","ticketInput","draftInput","chatInput","otpform",
                         "review","backqueue","alertdlg","quickText"):
                self.assertEqual(PAGE.count('id="'+name+'"'),1,name)
            self.assertIn("Время решения",PAGE)
            self.assertIn("Назначено мне",PAGE)
            self.assertIn("Мои заявки",PAGE)

        def test_agent_without_workgroups_field(self):
            s = self.s
            upstream = s.fetch
            def employee(table,columns,*args,**kwargs):
                if table=="agent" and "workgroups" in columns:
                    raise Failure("Поле недоступно")
                if table=="agent":
                    return [{"id":AGENT,"customer":s.current_customer}]
                return upstream(table,columns,*args,**kwargs)
            with patch.object(s,"fetch",side_effect=employee):
                s.db[A].update(agent=AGENT)
                self.assertEqual([x["id"] for x in s.web_action("queue",{"scope":"mine"})["items"]],[A])
                with self.assertRaises(Failure):
                    s.web_action("queue",{"scope":"teams"})

        def test_multiselect_with_scope_and_multiple_fields(self):
            s=self.s
            s.db[A].update(state=C,priority=U,task_type=TASK_TYPE)
            s.db[B].update(state=NEXT,work_group=B,priority=B,task_type=B)
            fields=dict(state=[C,NEXT],priority=[U,B],task_type=[TASK_TYPE,B],
                        work_group=[ref(s.db[A]["work_group"]),B])
            for source in ("post","get"):
                def hits(scope, **options):
                    r=s.web_action("queue",dict(scope=scope,source=source,filters={**fields,**options}))
                    return [i["id"] for i in r["items"]]
                self.assertEqual(hits("all"),[A,B])
                self.assertEqual(hits("teams"),[A])
                self.assertEqual(hits("all",priority=[B,B]),[B])
                self.assertEqual(hits("all",state=[NEXT],priority=[U]),[])
                self.assertEqual(hits("all",state=C),[A])
                self.assertEqual(hits("all",state=[]),[A,B])

        def test_queue_text_search_checkbox_subset(self):
            s=self.s
            s.db[A]["title"]="Оборудование"
            s.db[B]["title"]="Повтор INC0000001"
            for source in ("post","get"):
                def hits(*keys):
                    result=s.web_action("queue",dict(text="inc0000001",source=source,search_fields=list(keys)))
                    return [i["id"] for i in result["items"]]
                self.assertEqual(hits("number_task"),[A])
                self.assertEqual(hits("title"),[B])
                self.assertEqual(hits("title","number_task"),[A,B])

        def test_global_search(self):
            s=self.s
            s.db[A].update(description="<p>Сбой&nbsp;сети</p>",agent={"id":AGENT,"sys_label":"Пётр Смирнов"},
                service={"id":A,"name":"Базы данных"},custom_addit_ext_num="GTOPS-98271",
                custom_addit_inst={"id":A,"name":"PD43_PROD"},sys_created_on="2026-12-22T22:00:00Z",
                custom_addit_org={"id":B,"name":"Компания"},password="dontindex",addit={"custom_addit_num":"CST-385"})
            s.db[B]["sys_created_on"]="2026-12-20T11:00:00Z"
            for source in ("post","get"):
                for text in ("сбой сети","петр","БАЗЫ","PD43","GTOPS-98271","CST-385","компания","23.12.2026"):
                    got=s.web_action("queue",dict(text=text,source=source,columns=[]))
                    self.assertEqual([x["id"] for x in got["items"]],[A],(source,text))
                    self.assertTrue(got["items"][0]["matched_field"])
                    self.assertNotIn("description",got["items"][0])
            self.assertFalse(s.queue(dict(text="dontindex"))["items"])
            self.assertFalse(s.queue(dict(text="петр",search_fields=["description"]))["items"])
            self.assertFalse(s.queue(dict(text="петр",filters={"state":B}))["items"])
            self.assertIn("Поиск по всем полям",PAGE)

        def test_global_pages_and_hidden_fields(self):
            s=self.s
            template=s.db[A]
            s.db={}
            for i in range(37):
                uid=str(uuid.uuid4())
                s.db[uid]=dict(template,id=uid,number_task=f"INC{i:07}",title="Оборудование",description="Тест")
            s.db[uid]["description"]="Редкое совпадение"
            s.db[uid]["custom_addit_ext_num"]="GTOPS-99123"
            for source in ("get","post"):
                for text in ("Редкое совпадение","GTOPS-99123"):
                    d=dict(text=text,columns=["title"],scope="all",source=source)
                    page=s.queue(d)
                    self.assertEqual((page["items"],page["more"],page["cursor"]),([],True,30))
                    last=s.queue(dict(d,offset=page["cursor"]))
                    self.assertEqual([x["id"] for x in last["items"]],[uid])
                    self.assertFalse(last["more"])

        def test_queue_invalid_checkboxes(self):
            for d in (dict(state=[A,"bad"]),dict(priority=[A]*201),dict(task_type=[{"id":A}]),
                      dict(columns=["password"]),dict(columns="external"),dict(columns=[{}]),
                      dict(search_fields=[]),dict(search_fields=["password"]),dict(search_fields="title")):
                with self.assertRaises(Failure):
                    self.s.web_action("queue",d)
            self.assertEqual(self.s.calls,[])

        def test_queue_external_refresh_by_id_and_no_cache(self):
            s=self.s
            s.db[A].update(custom_addit_ext_num=None)
            s.db[B].update(custom_addit_ext_num="GTOPS-234")
            def numbers():
                res=s.web_action("queue",dict(columns=["number","external"]))
                return {i["id"]:i["external"] for i in res["items"]}
            self.assertEqual(numbers(),{A:"",B:"GTOPS-234"})
            calls=[c for c in self.writes("POST") if c[0]=="/api/table/incident"]
            self.assertEqual(len(calls),1)
            self.assertEqual(calls[0][3]["filters"]["type"],"or")
            s.db[A]["custom_addit_ext_num"]="GTOPS-710"
            self.assertEqual(numbers(),{A:"GTOPS-710",B:"GTOPS-234"})

        def test_queue_skip_hidden_columns(self):
            s=self.s
            with patch.object(s,"resolution_timers") as timers,patch.object(s,"queue_numbers") as numbers:
                page=s.web_action("queue",dict(columns=["number","initiator","customer","created"]))
                self.assertIn("customer",page["items"][0])
                self.assertIn("initiator",page["items"][0])
                self.assertNotIn("external",page["items"][0])
                numbers.assert_not_called()
                timers.assert_not_called()

        def test_queue_external_aliases_and_types(self):
            s=self.s
            for record,expected in (({} ,None),({"external_number":"  "},""),
                    (dict(custom_addit_ext_num=None,external_number=328),"328"),
                    (dict(addit='{"custom_addit_ext_num":"GTOPS-128"}'),"GTOPS-128"),
                    (dict(addit={"custom_addit_ext_num":"GTOPS-12"},external_number="331"),"GTOPS-12")):
                self.assertEqual(s.queue_external_value(record),expected)
            for table in ("incident","problem","servicerequest","changerequest"):
                self.assertEqual(s.queue_number_table({"sys_type":{"id":table}},{"number":"N-1"}),table)

        def test_queue_external_mismatched_results(self):
            s=self.s
            for other in ({"id":B},{"id":A,"number_task":"INC0000002"}):
                item=dict(id=A,number="INC0000001")
                with patch.object(s,"read_page",return_value=([{**other,"custom_addit_ext_num":"GTOPS-748"}],1)):
                    s.queue_numbers([dict(id=A,sys_type="incident")],[item])
                    self.assertIsNone(item["external"])

        def test_queue_external_restricted_still_lists_tasks(self):
            s=self.s
            upstream=s.api
            def denied(path,params=None,body=None,method=None):
                if path=="/api/table/incident":
                    raise Failure("Поле недоступно")
                return upstream(path,params,body,method)
            with patch.object(s,"api",side_effect=denied):
                r=s.web_action("queue",dict(columns=["external"]))
                self.assertEqual([x["external"] for x in r["items"]],[None,None])

        def test_queue_external_legacy_projection(self):
            s=self.s
            item=dict(id=A,number="INC0000001")
            with patch.object(s,"read_page",side_effect=Failure("Нет POST")), \
                 patch.object(s,"fetch",return_value=[dict(id=A,addit={"custom_addit_ext_num":"GTOPS-111"})]):
                s.queue_numbers([dict(id=A,sys_type="incident")],[item])
                self.assertEqual(item["external"],"GTOPS-111")

        def test_defaults_and_wire(self):
            self.assertEqual(self.s.body["state_model"], MODEL)
            self.assertEqual(wire(self.s.body)["custom_addit_inst"], INITIAL["addit"]["custom_addit_inst"])
            self.assertNotIn("addit", wire(self.s.body))
            self.assertTrue(valid(self.s.body["FormID"]))

        def test_portal_source_default(self):
            self.assertEqual(self.s.body['source'], INITIAL['source'])
            self.assertEqual(self.s.display(self.s.body, 'source'), 'Портал')
            self.s.body['source'] = None
            self.s.act('reset', {})
            self.assertEqual(self.s.body['source'], INITIAL['source'])

        def test_contour_and_customer_defaults(self):
            other = Fake()
            other.act("login", {"login":"bob","password":"secret","base":CONTOURS[1]})
            self.assertEqual(other.base, CONTOURS[1])
            self.assertEqual(self.s.base, CONTOURS[0])
            self.assertEqual(other.body['customer'], INITIAL['customer'])
            self.assertEqual(other.body['initiator'], other.body['customer'])
            self.assertEqual(other.body['title'], DEFAULT_TITLE)
            other.act('reset', {})
            self.assertEqual(other.body['initiator'], other.current_customer)
            with self.assertRaises(Failure):
                Fake().act('login', {'login':'x','password':'x','base':'https://example.invalid'})

        def test_pd33_and_contour_options(self):
            pd33 = "https://divosm.pd33.udp.gtn"
            self.assertEqual(CONTOURS[-1], pd33)
            choices = PAGE.split('<select id="contour">',1)[1].split('</select>',1)[0]
            self.assertEqual(re.findall(r'<option value="([^"]+)">', choices), list(CONTOURS))
            for url in (pd33, pd33 + "/"):
                s = Fake()
                s.act("login", {"login":"alice", "password":"mock", "base":url})
                self.assertEqual(s.base, pd33)
                self.assertNotEqual(s.folder, self.s.folder)
                self.assertNotEqual(s.last_path, self.s.last_path)
                self.assertEqual(self.read(s)["ticket_id"], A)
            for invalid in (pd33 + "/api", pd33 + ".example.invalid", pd33 + "//"):
                with self.assertRaises(Failure):
                    Fake().act("login", {"login":"alice", "password":"mock", "base":invalid})

        def test_pd33_confirmation_is_local_and_single_use(self):
            class Mismatch(Fake):
                def auth(self):
                    if not self.pd33_confirmed:
                        raise PD33NameMismatch("Имя не совпадает")
                    super().auth()
            mgr = SessionManager(Mismatch)
            data = dict(login="dev",password="test-secret",base=PD33)
            digest = hashlib.sha256(b"local server").digest()
            with patch(__name__+".pd33_preview", return_value=(digest,{"host":PD33_HOST})) as preview:
                with self.assertRaises(Failure):
                    mgr.login(dict(data,base=base))
                preview.assert_not_called()
                response = mgr.login(data)
                self.assertNotIn("session",response)
                self.assertFalse(mgr.sessions)
                self.assertNotIn("test-secret",str(response))
                req = dict(data,confirm_pd33=response["pd33"]["confirmation"])
                logged = mgr.login(req)
                self.assertTrue(logged["pd33_confirmed"])
                session = mgr.sessions[logged["session"]]
                handlers = [h for h in session.client.handlers if isinstance(h,HTTPSHandler)]
                self.assertEqual(len(handlers),1)
                self.assertEqual(handlers[0].approved_digest,digest)
                self.assertEqual(handlers[0]._context.verify_mode,ssl.CERT_REQUIRED)
                with self.assertRaises(Failure):
                    mgr.login(req)
                mgr.logout(logged["session"],session)
                self.assertFalse(session.pd33_confirmed)
                self.assertFalse(any(isinstance(h,PD33Handler) for h in session.client.handlers))

        def test_pd33_confirmation_scope_and_expiry(self):
            mgr = SessionManager(Fake)
            payload = dict(login="dev",password="test-secret",base=PD33,confirm_pd33="proof")
            for wrong in ({"login":"another"},{"base":base},{"base":CONTOURS[1]},{"confirm_pd33":[]},
                          {"confirm_pd33":"f"*64}):
                mgr.pending_pd33["proof"] = ("dev",bytes(32))
                with self.assertRaises(Failure):
                    mgr.login({**payload,**wrong})
            with patch("time.monotonic",return_value=time.monotonic()+181):
                with self.assertRaises(Failure):
                    mgr.login(payload)
            self.assertFalse(mgr.sessions)

        def test_pd33_transport_only_accepts_exact_origin(self):
            with self.assertRaises(Failure):
                PD33Handler(b"bad")
            handler = PD33Handler(bytes(32))
            for url in (base,PD33+".example.invalid",PD33+":444",PD33.replace("https:","http:")):
                with patch.object(handler,"do_open",side_effect=AssertionError("not a PD33 URL")):
                    with self.assertRaises(Failure):
                        handler.https_open(Request(url))

        def test_pd33_create_and_read(self):
            s = Fake()
            form = s.act("login", {"login":"tester@example.invalid", "password":"mock", "base":CONTOURS[2]})
            s.act("set", {"k":"title","v":"PD33 demo"})
            result = s.act("create", {"form_id":form["form_id"]})
            self.assertEqual(result["last"], "INC0000003")
            self.assertEqual(self.read(s, result["last"])["ticket_id"], C)

        def test_windows_launch(self):
            url = "http://127.0.0.1:8088/"
            with patch.object(sys, "platform", "win32"), patch.object(os, "startfile", create=True) as start, \
                    patch.object(webbrowser, "open_new_tab", return_value=True) as fallback:
                open_panel(url)
                start.assert_called_once_with(url)
                fallback.assert_not_called()
                start.side_effect = OSError("no default browser")
                open_panel(url)
                fallback.assert_called_once_with(url)
            with patch("sys.stdout", None):
                console("Привет")
            with patch("sys.stdout", io.TextIOWrapper(io.BytesIO(), encoding="cp866")):
                console("ДИВО ДС • локальная панель")

        @patch.object(sys, "platform", "linux")
        def test_browser_launch_and_fallback(self):
            url = "http://127.0.0.1:8088/"
            with patch.object(webbrowser,"open_new_tab",return_value=True) as launch:
                open_panel(url)
                launch.assert_called_once_with(url)
            with patch.object(webbrowser,"open_new_tab",side_effect=webbrowser.Error()), \
                    patch("sys.stdout", new_callable=io.StringIO) as output:
                open_panel(url)
                self.assertIn(url, output.getvalue())

        def test_startup_no_browser(self):
            with LocalServer(("127.0.0.1",0), Handler, Fake) as server, \
                    patch.object(server, "serve_forever", side_effect=KeyboardInterrupt), \
                    patch("threading.Thread") as thread, patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(serve_panel(server, auto_open=False), 0)
                thread.assert_not_called()
                self.assertIn(f"http://127.0.0.1:{server.server_address[1]}/", output.getvalue())
                self.assertIn("Ctrl+C", output.getvalue())

        def test_isolated_sessions(self):
            other = Fake()
            other.act("login", {"login":"bob","password":"other-secret"})
            self.s.act("set", {"k":"title","v":"alice only"})
            a = self.read()
            b = self.read(other,"INC0000002")
            self.assertEqual(other.body["title"], DEFAULT_TITLE)
            self.assertNotEqual(self.s.body["FormID"],other.body["FormID"])
            self.assertNotEqual(self.s.token,other.token)
            self.assertNotEqual(self.s.jar,other.jar)
            with self.assertRaises(Failure):
                other.act("diff",{**a,"changes":{"title":"wrong"}})
            self.assertEqual(other.STATE["old"]["id"],b["ticket_id"])

        def test_stale_ticket_rejected(self):
            old = self.read()
            request = self.confirmed(old,{"title":"Updated"})
            self.read(number="INC0000002")
            with self.assertRaises(Failure):
                self.s.act("commit",request)
            self.assertEqual(self.writes("PATCH"),[])

        def test_confirmation_bound_to_exact_patch(self):
            scope = self.read()
            request = self.confirmed(scope,{"title":"Approved"})
            with self.assertRaises(Failure):
                self.s.act("commit",{**request,"changes":{"title":"Not approved"}})
            self.assertEqual(self.writes("PATCH"),[])

        def test_successful_patch_and_replay(self):
            scope = self.read()
            request = self.confirmed(scope,{"title":"Updated"})
            result = self.s.act("commit",request)
            self.assertEqual(result["ticket"]["id"],A)
            self.assertEqual(self.writes("PATCH")[0][0],"/api/table/incident/"+A)
            self.assertEqual(self.s.db[A]["title"],"Updated")
            with self.assertRaises(Failure):
                self.s.act("commit",request)
            self.assertEqual(len(self.writes("PATCH")),1)

        def test_same_ticket_sessions_conflict(self):
            other = Fake()
            other.act("login", {"login":"bob", "password":"other-secret"})
            other.db = self.s.db
            sa, sb = self.read(), self.read(other)
            ra = self.confirmed(sa, {"title":"First"})
            patch_b = {"description":"Second"}
            diff_b = other.act("diff", {**sb, "changes":patch_b})
            rb = {**sb, "changes":patch_b, "confirmation":diff_b["confirmation"]}
            def write(session, request):
                try:
                    session.act("commit", request)
                    return True
                except Failure:
                    return False
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [f.result() for f in (pool.submit(write,self.s,ra), pool.submit(write,other,rb))]
            self.assertEqual(sum(results), 1)
            self.assertEqual(len([c for c in self.s.calls+other.calls if c[1]=="PATCH"]),1)

        def test_conflict_blocks_patch(self):
            request = self.confirmed(self.read(),{"title":"Updated"})
            self.s.db[A]["sys_version"]=2
            with self.assertRaises(Failure):
                self.s.act("commit",request)
            self.assertEqual(self.writes("PATCH"),[])

        def test_unknown_patch_no_retry(self):
            request = self.confirmed(self.read(),{"title":"Updated"})
            self.s.fail_patch=True
            with self.assertRaises(Failure):
                self.s.act("commit",request)
            with self.assertRaises(Failure):
                self.s.act("commit",request)
            self.assertEqual(len(self.writes("PATCH")),1)

        def test_state_transition(self):
            scope = self.read()
            choices = self.s.act("states",scope)["items"]
            self.assertEqual(choices[0]["id"],NEXT)
            self.s.act("commit",self.confirmed(scope,{"state":NEXT}))
            self.assertEqual(self.s.db[A]["state"],NEXT)

        def test_custom_field_patch(self):
            scope = self.read()
            # Offer a new link through a previously fetched directory.
            self.s.RECORDS["ext_dict_instance",C]={"id":C,"name":"Other"}
            self.s.act("commit",self.confirmed(scope,{"custom_addit_inst":C}))
            self.assertEqual(self.writes("PATCH")[0][3]["custom_addit_inst"],C)
            self.assertNotIn("addit",self.writes("PATCH")[0][3])

        def test_create_and_dedup(self):
            self.s.act("set",{"k":"title","v":"New test"})
            self.s.act("set",{"k":"description","v":"Details"})
            form = self.s.body["FormID"]
            result = self.s.act("create",{"form_id":form})
            self.assertNotEqual(result["form_id"],form)
            self.assertEqual(result["last"],"INC0000003")
            self.assertEqual(len(self.writes("PUT")),1)
            with self.assertRaises(Failure):
                self.s.act("create",{"form_id":form})
            self.s.act("set",{"k":"title","v":"New test"})
            self.s.act("set",{"k":"description","v":"Details"})
            self.s.act("create",{"form_id":self.s.body["FormID"]})
            self.assertEqual(len(self.writes("PUT")),1)

        def test_unknown_create_marker(self):
            self.s.body.update(title="Uncertain",description="Test")
            self.s.fail_put=True
            form = self.s.body["FormID"]
            with self.assertRaises(Failure):
                self.s.act("create",{"form_id":form})
            with self.assertRaises(Failure):
                self.s.act("create",{"form_id":form})
            self.assertEqual(len(self.writes("PUT")),1)

        def test_options_mail_cache(self):
            items=self.s.act("options",{"mode":"create","k":"customer"})["items"]
            self.assertIn("test@example.invalid",items[0]["text"])
            before=len(self.s.calls)
            self.assertEqual(items,self.s.act("options",{"mode":"create","k":"customer"})["items"])
            self.assertEqual(before,len(self.s.calls))
            self.assertFalse(any(c[2] and c[2].get("limit")==200 for c in self.s.calls))

        def test_auto_and_operation(self):
            items=self.s.act("options",{"mode":"create","k":"request","by":"service"})["items"]
            self.s.act("set",{"k":"request","v":items[0]["id"]})
            self.s.act("auto",{"mode":"create"})
            self.assertEqual(self.s.body["agent"],AGENT)
            self.assertEqual(self.s.body["work_group"],INITIAL["work_group"])

        def test_chat_history(self):
            scope=self.read()
            self.assertIn("Привет\nмир",self.s.act("chat",scope)["rows"][0]["text"])
            self.assertEqual(self.s.act("history",scope)["rows"][0]["new"],"B")

        def test_templates(self):
            self.s.act("set",{"k":"title","v":"Шаблон"})
            self.s.act("save",{"name":"Тест"})
            self.s.act("reset",{})
            self.s.act("load",{"name":"Тест"})
            self.assertEqual(self.s.body["title"],"Шаблон")
            with self.assertRaises(Failure):
                self.s.act("save",{"name":"../escape"})

        def writable(self):
            session = WritableFake()
            session.act("login", {"login":"comment-tester","password":"mock"})
            return session, self.read(session)

        def comment_payload(self, scope, text="Проверка комментария"):
            return {**scope, "text":text, "extint":False, "request_id":str(uuid.uuid4())}

        def test_real_chat_write_disabled(self):
            scope = self.read()
            self.assertFalse(self.s.act("chat", scope)["comment"]["create"])
            n = len(self.s.calls)
            with self.assertRaises(Failure):
                self.s.act("commentcreate", self.comment_payload(scope))
            self.assertEqual(len(self.s.calls), n)
            self.assertFalse((Path.home()/".akola-comment-sent").exists())

        def test_comment_create_edit_and_refresh(self):
            session, scope = self.writable()
            payload = self.comment_payload(scope)
            mid = session.act("commentcreate",payload)["comment_id"]
            read = session.act("chat",scope)
            self.assertTrue(read["comment"]["create"])
            row = read["rows"][0]
            self.assertEqual(row["text"],payload["text"])
            self.assertTrue(row["can_edit"])
            self.assertEqual(row["id"],mid)
            info = session.act("commentprepare",{**scope,"message_id":mid})["editing"]
            edit = {**self.comment_payload(scope,"Новый текст"),"message_id":mid,
                    "message_revision":info["revision"]}
            session.act("commentedit",edit)
            row = session.act("chat",scope)["rows"][0]
            self.assertTrue(row["edited"])
            self.assertEqual(row["text"],"Новый текст")
            self.assertEqual(len(session.comment_calls),2)

        def test_comment_create_dedup(self):
            session, scope = self.writable()
            payload = self.comment_payload(scope)
            session.act("commentcreate", payload)
            with self.assertRaises(Failure):
                session.act("commentcreate", payload)
            self.assertEqual(len(session.comment_calls),1)

        def test_comment_uncertain_result_blocks_new_request(self):
            session, scope = self.writable()
            session.uncertain = True
            payload = self.comment_payload(scope)
            with self.assertRaisesRegex(Failure,"Автоповтора нет"):
                session.act("commentcreate",payload)
            session.uncertain = False
            for retry in (payload,self.comment_payload(scope)):
                with self.assertRaises(Failure):
                    session.act("commentcreate",retry)
            self.assertEqual(len(session.comment_calls),1)
            self.assertEqual(len(session.comment_rows),1)

        def test_comment_readback_mismatch(self):
            session, scope = self.writable()
            session.invalidate_result = True
            with self.assertRaisesRegex(Failure,"не подтверждён"):
                session.act("commentcreate",self.comment_payload(scope))
            self.assertEqual(len(session.comment_calls),1)

        def setup_edit(self, *, foreign=False, route="simple"):
            s, scope = self.writable()
            mid = s.act("commentcreate", self.comment_payload(scope))["comment_id"]
            record = s.comment_rows[mid]
            record.update(simple=C, route=route, author_id=B if foreign else U, extint=foreign)
            s.act("chat", scope)
            current = s.act("commentprepare", {**scope, "message_id":mid})["editing"]
            self.assertIs(current["foreign"], foreign)
            edit = {**self.comment_payload(scope, "Исправлено <тест> &\nготово"), "message_id":mid,
                    "message_revision":current["revision"], "extint":foreign}
            return s, record, edit

        def test_comment_permission_and_ownership(self):
            s, record, edit = self.setup_edit()
            for key, invalid in (("author_id", A), ("task_id",B), ("editable",False),
                                 ("plain",False), ("revision","2"), ("extint",True), ("text","уже изменено")):
                old=record[key];record[key]=invalid
                with self.assertRaises(Failure):
                    s.act("commentedit",edit)
                record[key]=old
            s.allow_edit = False
            with self.assertRaises(Failure):
                s.act("commentedit",edit)
            self.assertEqual(len(s.comment_calls),1)

        def test_foreign_comment_and_parent_route(self):
            for route in ("simple", "parent"):
                s, record, edit = self.setup_edit(foreign=True, route=route)
                with self.assertRaisesRegex(Failure,"другого автора"):
                    s.act("commentedit",edit)
                self.assertEqual(len(s.comment_calls),1)
                edit.update(confirm_foreign=True, author=U, task=B)
                with self.assertRaises(Failure):
                    s.act("commentedit",{**edit,"extint":False})
                s.act("commentedit",edit)
                self.assertEqual(record["author_id"],B)
                self.assertIs(record["extint"],True)
                self.assertEqual(record["text"],edit["text"])
                target = "messagecenter_message_simple/"+C if route=="simple" else "messagecenter_message/"+record["id"]
                self.assertEqual(s.comment_calls[1], ("edit","/api/table/"+target,
                    {"messages":"<p>Исправлено &lt;тест&gt; &amp;<br>готово</p>"}, '"1"'))
                with self.assertRaises(Failure):
                    s.act("commentedit",edit)
                self.assertEqual(len(s.comment_calls),2)

        def test_unknown_method_refusal_and_no_retry(self):
            s, record, edit = self.setup_edit(foreign=True)
            edit.update(confirm_foreign=True)
            record["route"] = "none"
            with self.assertRaisesRegex(Failure,"не объявила PATCH"):
                s.act("commentedit",edit)
            self.assertEqual(len(s.comment_calls),1)
            record.update(route="simple", denied=True)
            with self.assertRaises(EditRejected):
                s.act("commentedit",edit)
            self.assertEqual(len(s.comment_calls),2)
            self.assertNotEqual(record["text"],edit["text"])

        def test_edit_snapshot_bound_to_selection(self):
            s, record, edit = self.setup_edit()
            for key, bad in (("message_id", B), ("message_revision","forged"), ("message_revision", [])):
                with self.assertRaises(Failure):
                    s.act("commentedit", {**edit,key:bad})
            with self.assertRaises(Failure):
                s.act("commentprepare",{**edit,"message_id":B})
            self.assertEqual(len(s.comment_calls),1)

        def test_edit_readback_verifies_author(self):
            s, record, edit = self.setup_edit()
            s.invalidate_result=True
            with self.assertRaisesRegex(Failure, "не подтверждён"):
                s.act("commentedit",edit)
            self.assertEqual(len(s.comment_calls),2)

        def test_only_advertised_patch(self):
            self.assertFalse(Session.patch_available({"fields":[{"name":"messages","editable":True}]},{}))
            self.assertTrue(Session.patch_available({"actions":{"PATCH":{"messages":{}}}},{}))
            self.assertFalse(Session.patch_available({},{"Allow":"GET, OPTIONS"}))
            self.assertFalse(Session.patch_available({},{"Allow":"PATCH", "Accept-Patch":"application/json-patch+json"}))
            with self.assertRaises(EditRejected):
                Session.patch_available({"fields":[{"name":"messages","read_only":True}]},{"Allow":"PATCH"})

        def test_comment_stale_ticket_and_validation(self):
            session, scope = self.writable()
            self.read(session,"INC0000002")
            with self.assertRaises(Failure):
                session.act("commentcreate",self.comment_payload(scope))
            scope = self.read(session)
            for invalid in ("", " "*4, "x"*5001, None):
                with self.assertRaises(Failure):
                    session.act("commentcreate",self.comment_payload(scope,invalid))
            self.assertEqual(session.comment_calls,[])

        def test_comment_edit_uncertain(self):
            session, record, edit = self.setup_edit()
            session.uncertain=True
            with self.assertRaisesRegex(Failure,"Автоповтора нет"):
                session.act("commentedit",edit)
            with self.assertRaises(Failure):
                session.act("commentedit",edit)
            self.assertEqual(len(session.comment_calls),2)

        def wire_session(self, contour=CONTOURS[0], target="customer"):
            session = WireFake()
            session.author_table = target
            session.act("login", {"login":"wire-tester","password":"mock","base":contour})
            return session, self.read(session)

        def test_wire_confirmed_contract_all_contours_and_visibility(self):
            for contour, extint, target, actor in (
                    (CONTOURS[0], True, "customer", INITIAL["customer"]),
                    (CONTOURS[1], False, "agent", AGENT),
                    (CONTOURS[2], True, "agent", AGENT),
                    (CONTOURS[0], False, "user", U)):
                session, scope = self.wire_session(contour, target)
                self.assertEqual(session.act("chat", scope)["comment"]["create"], True)
                payload = {**self.comment_payload(scope, "A <b>&\nБ"), "extint": extint, "author": B}
                result = session.act("commentcreate", payload)
                self.assertTrue(valid(result["comment_id"]))
                self.assertEqual(session.puts, [
                    ("/api/table/filesmessage", {"task": A, "filesmessage": None, "FormID": payload["request_id"]}),
                    ("/api/table/messagecenter_message_simple", {"task": A, "agent": True, "author": actor,
                     "extint": extint, "filemes": session.container, "messages": "<p>A &lt;b&gt;&amp;<br>Б</p>",
                     "messagecenter": None, "FormID": payload["request_id"]})])
                chat = session.act("chat", scope)
                self.assertTrue(chat["rows"][0]["can_edit"])
                # Methods for the selected item are checked only on explicit edit.
                with self.assertRaisesRegex(Failure, "не объявила PATCH"):
                    session.act("commentprepare", {**scope,"message_id":chat["rows"][0]["id"]})
                self.assertEqual(chat["rows"][0]["text"], payload["text"])
                self.assertIs(chat["rows"][0]["extint"], extint)
                with self.assertRaises(Failure):
                    session.act("commentcreate", payload)
                with self.assertRaises(Failure):
                    session.act("commentedit", {**payload, "message_id":result["comment_id"]})
                self.assertEqual(len(session.puts), 2)

        def test_wire_first_put_failure_never_sends_message(self):
            session, scope = self.wire_session()
            session.bad_stage = "container"
            with self.assertRaises(Failure):
                session.act("commentcreate", self.comment_payload(scope))
            self.assertEqual(len(session.puts), 1)
            with self.assertRaises(Failure):
                session.act("commentcreate", self.comment_payload(scope))
            self.assertEqual(len(session.puts), 1)

        def test_wire_timeout_no_replay_even_if_visibility_changes(self):
            session, scope = self.wire_session()
            session.bad_stage = "message"
            payload = self.comment_payload(scope)
            with self.assertRaisesRegex(Failure, "Автоповтора нет"):
                session.act("commentcreate", payload)
            with self.assertRaises(Failure):
                session.act("commentcreate", {**self.comment_payload(scope), "extint": True})
            self.assertEqual(len(session.puts), 2)
            self.assertEqual(len(session.messages), 1)

        def test_wire_readback_visibility_author_and_task(self):
            for key, wrong in (("extint", True), ("author", B), ("task", B), ("messages", "wrong")):
                session, scope = self.wire_session()
                session.bad_read = (key, wrong)
                with self.assertRaisesRegex(Failure, "не подтверждён"):
                    session.act("commentcreate", self.comment_payload(scope, key))
                self.assertEqual(len(session.puts), 2)

        def test_wire_unknown_author_and_ambiguous_employee(self):
            session, scope = self.wire_session(target="unknown")
            with self.assertRaises(Failure):
                session.act("commentcreate", self.comment_payload(scope))
            self.assertEqual(session.puts, [])
            session, scope = self.wire_session()
            session.ambiguous = True
            with self.assertRaises(Failure):
                session.act("commentcreate", self.comment_payload(scope))
            self.assertEqual(session.puts, [])

        def test_wire_limit_and_boolean(self):
            session, scope = self.wire_session()
            for payload in (self.comment_payload(scope, "x"*5001),
                            {**self.comment_payload(scope), "extint": "false"},
                            {**self.comment_payload(scope), "extint": 0}):
                with self.assertRaises(Failure):
                    session.act("commentcreate", payload)
            self.assertEqual(session.puts, [])
            session.act("commentcreate", self.comment_payload(scope, "x"*5000))
            self.assertEqual(len(session.puts), 2)

        def test_cache_expiry_and_limit(self):
            cache=TTLCache(2,1)
            with patch("time.monotonic",return_value=10):
                cache["a"]=1; cache["b"]=2; cache["c"]=3
                self.assertNotIn("a",cache)
            with patch("time.monotonic",return_value=12):
                self.assertNotIn("b",cache)
                self.assertEqual(len(cache),0)

        def test_http_isolation_logout_validation(self):
            with LocalServer(("127.0.0.1",0),Handler,Fake) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                self.addCleanup(thread.join,2)
                self.addCleanup(server.shutdown)
                url=f"http://127.0.0.1:{server.server_address[1]}"
                def post(a,d,token="",headers=None):
                    h={"X-App":"1","Content-Type":"application/json","X-Session":token}
                    h.update(headers or {})
                    req=Request(url+"/api/"+a,data=json.dumps(d).encode(),headers=h)
                    try:
                        with urlopen(req,timeout=5) as r:
                            return r.status,json.load(r)
                    except HTTPError as e:
                        with e:
                            return e.code,json.load(e)
                with urlopen(url,timeout=5) as r:
                    self.assertIn(b"v10.4.1",r.read())
                with ThreadPoolExecutor(max_workers=2) as pool:
                    logins=list(pool.map(lambda name:post("login",{"login":name,"password":"secret"}),["x","y"]))
                self.assertEqual([x[0] for x in logins],[200,200])
                a,b=[x[1]["session"] for x in logins]
                self.assertNotEqual(a,b)
                self.assertEqual(post("set",{"k":"title","v":"X"},a)[0],200)
                self.assertEqual(post("preview",{},b)[1]["json"]["title"],DEFAULT_TITLE)
                self.assertEqual(post("preview",{},a)[1]["json"]["title"],"X")
                self.assertEqual(post("preview",{},a,{"Origin":"https://example.invalid"})[0],403)
                self.assertEqual(post("set",{"k":[],"v":{}},a)[0],400)
                self.assertEqual(post("logout",{},a)[0],200)
                self.assertEqual(post("preview",{},a)[0],401)
                self.assertEqual(post("preview",{},b)[0],200)
                with server.manager.lock:
                    self.assertEqual(server.manager.sessions[b].active, 0)
                    server.manager.sessions[b].last_seen -= SESSION_TTL + 1
                self.assertEqual(post("preview",{},b)[0],401)

    if demo_port is not None:
        class DemoSession(WritableFake):
            # Keep sample labels local to the demo. Production uses the selected directory.
            examples = {
                "category":"Инфраструктура", "service":"Мониторинг", "request":"Восстановление работы",
                "work_group":"Дежурная смена", "priority":"Средний", "critically":"Средняя",
                "impact":"Один сервис", "source":"Портал", "address":"Площадка № 1",
                "customer":"Тестовый пользователь", "initiator":"Тестовый пользователь",
                "custom_addit_inst":"Тестовый стенд", "custom_addit_org":"Демо-организация",
                "task_policy":"Стандартная", "state_model":"Инцидент", "state":"Зарегистрирован",
            }

            def __init__(self):
                super().__init__()
                self.directories = {
                    "workgroup":[{"id":INITIAL["work_group"],"name":"Дежурная смена"},{"id":B,"name":"Сетевые сервисы"}],
                    "priority":[{"id":INITIAL["priority"],"name":"Средний"},{"id":B,"name":"Высокий"}],
                    "state":[{"id":INITIAL["state"],"name":"Зарегистрирован"},{"id":NEXT,"name":"В работе"},
                             {"id":C,"name":"Решён"}]}
                self.labels["agent", AGENT] = "Тестовый пользователь"
                self.labels["agent", B] = "Инженер поддержки"
                self.db[A].update(title="Задержка ответов сервиса мониторинга (demo-01)",
                                  description="Увеличилось время ответа сервиса. Проверяем состояние узлов.",
                                  agent=AGENT,sys_created_on="2026-01-15T10:15:00",sys_updated_on="2026-01-15T10:28:00")
                self.db[B].update(title="Недоступен шлюз филиала",work_group=B,priority=B,
                                  sys_created_on="2026-01-15T10:05:00",sys_updated_on="2026-01-15T10:09:00")
                for i,title in enumerate(["Контроль резервного копирования","Потеря пакетов на узле связи",
                                           "Уведомления о заполнении диска","Проверка синхронизации времени",
                                           "Ошибка выгрузки отчёта","Плановая проверка канала"],4):
                    uid, number = str(uuid.uuid4()), f"INC{i:07d}"
                    date = f"2026-01-15T0{12-i}:30:00"
                    self.db[uid] = {**self.db[A],"id":uid,"title":title,"num":number,"number_task":number,
                        "agent":(AGENT,"",B)[i%3],"work_group":B if i%2 else INITIAL["work_group"],
                        "sys_created_on":date,"sys_updated_on":date,"state":C if i==9 else NEXT,
                        "priority":B if i==5 else INITIAL["priority"]}
                self.directories["tasktype"]=[{"id":TASK_TYPE,"name":"Инцидент"},{"id":B,"name":"Запрос на обслуживание"}]
                for i,(uid,row) in enumerate(self.db.items()):
                    if i in (3,6):row["task_type"]=B
                    if i in (1,3,5):row.update(initiator=B, customer=B)
                    row.update(custom_addit_ext_num="GTOPS-1248" if i==0 else None)
                    if i==1: row.update(external_number="2468")
                    remaining=(1560,-990,11940,720,19240,3400,8400,0)[i]
                    self.timer_rows.append({"id":str(uuid.uuid4()),"table_obj_id":uid,
                        "state":"done" if i==7 else "in_progress","duration_plan":21600,
                        "duration_fact":7800 if i==7 else 0,"working_time_after":remaining,
                        "working_time_before":21600-remaining,"is_breached":remaining<0,
                        "planned_end_time":"2026-01-15T14:00:00+03:00"})
                types=self.directories["tasktype"]
                for name in ("Задача","Проблема","Запрос на изменение"):
                    types.append({"id":str(uuid.uuid4()),"name":name})
                for i in range(10,67):
                    uid, number = str(uuid.uuid4()), f"INC{i:07d}"
                    created = (datetime(2026,1,15,3,15)-timedelta(minutes=i)).isoformat()
                    self.db[uid]={**deepcopy(self.db[A]),"id":uid,"title":f"Проверка сервиса № {i} (demo-{i})",
                        "num":number,"number_task":number,"task_type":types[i%len(types)]["id"],
                        "agent":(AGENT,"",B)[i%3],"work_group":B if i%2 else INITIAL["work_group"],
                        "custom_addit_ext_num":f"GTOPS-{3000+i}","state":NEXT if i%2 else C,
                        "priority":B if i%7 else INITIAL["priority"],"sys_created_on":created,"sys_updated_on":created}
                for row in self.db.values():
                    for field in ("customer","initiator"):
                        if row.get(field):
                            self.labels[tables[field],ref(row[field])]="Тестовый пользователь" if ref(row[field])!=B else "Служба поддержки"
                self.comment_rows["11111111-1111-4111-8111-111111111111"] = {
                    "id":"11111111-1111-4111-8111-111111111111", "task_id":A,
                    "by":"Тестовый пользователь", "at":"2026-01-15T10:28:00",
                    "author_id":U, "text":"Проводится анализ алерта.", "revision":"1",
                    "editable":True, "plain":True, "extint":False}
                self.comment_rows["22222222-2222-4222-8222-222222222222"] = {
                    "id":"22222222-2222-4222-8222-222222222222", "task_id":A,
                    "by":"Служба поддержки", "at":"2026-01-15T10:15:00",
                    "author_id":B, "text":"Инцидент зарегистрирован.", "revision":"1",
                    "editable":True, "plain":True, "extint":True}

            def act(self, a, d):
                if a == "login" and (d.get("login"),d.get("password")) != ("demo","demo"):
                    raise Failure("Демонстрация: используйте только demo / demo, не реальные учётные данные")
                result = super().act(a,d)
                if a == "login":
                    result["last"] = "INC0000001"
                    result["message"] = "ДЕМО: все записи вымышлены, внешних запросов нет."
                ticket = result.get("ticket", {})
                if ticket.get("state") == "state test":
                    ticket["state"] = self.examples["state"]
                if ticket.get("notification"):
                    ticket["notification"].update(service=self.examples["service"],
                        region=self.examples["custom_addit_inst"],department=self.examples["custom_addit_org"])
                for field in result.get("draft", []) + ticket.get("fields", []):
                    key = field["k"]
                    if key in self.examples and field["v"] == self.getval(INITIAL, key):
                        field["text"] = self.examples[key]
                    if key == "agent" and field["v"]:
                        field["text"] = self.labels.get(("agent",field["v"])) or field["text"]
                return result

        class DemoHandler(Handler):
            def do_GET(self):
                if not self.local() or urlsplit(self.path).path != "/":
                    return self.reply(b"", "text/plain", 404)
                demo_page = PAGE.replace("Локальная панель Аколы · v10.4.1",
                                         "ДЕМО · локальные вымышленные данные")
                demo_page = demo_page.replace("<h1>Вход в Аколу</h1>", "<h1>Вход в деморежим</h1>")
                demo_page = demo_page.replace("Введите рабочий email целиком, включая домен.",
                    "Только demo / demo. Не вводите реальные данные. Откройте INC0000001.")
                demo_page = demo_page.replace('inputmode="email" placeholder="name@example.ru"', 'placeholder="demo"')
                demo_page = demo_page.replace('id="login" autocomplete=', 'id="login" value="demo" autocomplete=')
                demo_page = demo_page.replace('id="pass" type=', 'id="pass" value="demo" type=')
                self.reply(demo_page.encode("utf-8"), "text/html")

        with tempfile.TemporaryDirectory() as home, patch.object(Path,"home",return_value=Path(home)), \
                patch.object(Session,"api",side_effect=AssertionError("External API forbidden in demo")):
            def demo_network():
                return {"demo":True,"mode":"demo","contours":[{"host":urlsplit(c).hostname,
                    "ok":True,"status":"reachable","message":"Демонстрационные данные; проверка сети не выполнялась."} for c in CONTOURS]}
            with LocalServer(("127.0.0.1",demo_port),DemoHandler,DemoSession,network_check=demo_network) as server:
                return serve_panel(server, auto_open=auto_open, demo=True)

    # Real external requests cannot occur even if a test accidentally constructs Session.
    with patch.object(Session,"api",side_effect=AssertionError("External API forbidden in self-test")), patch("time.sleep"):
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
