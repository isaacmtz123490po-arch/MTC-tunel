"""mtc_addon.py - Complemento de mitmproxy para MTC.sh

Registra en logs/mtc-trafico.log (una línea por evento):
  START / STOP, CONN / DISCONN, CONNECT, REQ, RESP, ERROR, TLS_FAIL

Privacidad (valores predeterminados):
  * No se guardan cuerpos de solicitudes ni de respuestas.
  * De los encabezados solo se guardan los NOMBRES; únicamente unos pocos
    valores inocuos (Host, Content-Type, Content-Length, User-Agent...) se
    registran completos. Authorization, Cookie, Set-Cookie, tokens, etc. nunca.
  * En la URL se omiten los VALORES de la query (solo nombres de parámetros),
    salvo que se defina MTC_LOG_QUERY=1. Un token dentro de la RUTA (por
    ejemplo /reset/<token>) sí quedaría en el registro: es una limitación.

Variables de entorno (las define MTC.sh):
  MTC_LOG_DIR     carpeta de registros (predeterminado: ./logs)
  MTC_LOG_QUERY   1 para registrar valores de la query (predeterminado: 0)

Nota: mitmproxy recibe las conexiones desde el filtro socat de MTC.sh, por lo
que aquí la IP de origen aparece como 127.0.0.1. La IP real de cada cliente
queda en logs/mtc.log (registro de socat, donde se aplica la lista blanca).
"""
import logging
import os
import re
import time
from logging.handlers import RotatingFileHandler
from urllib.parse import parse_qsl

from mitmproxy import connection, http, tls

LOG_DIR = os.environ.get("MTC_LOG_DIR", "logs")
LOG_QUERY = os.environ.get("MTC_LOG_QUERY", "0") == "1"
LOG_NAME = "mtc-trafico.log"

# Valores de encabezado que se consideran seguros de registrar.
SAFE_VALUES = {
    "host", "user-agent", "content-type", "content-length", "content-encoding",
    "accept", "accept-encoding", "accept-language", "cache-control", "server",
    "connection", "transfer-encoding", "upgrade",
}

_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value, limit=200):
    """Quita caracteres de control (evita inyección de líneas) y limita largo."""
    text = _CTRL.sub("?", str(value))
    return text if len(text) <= limit else text[:limit] + "..."


def _peer(conn):
    peer = getattr(conn, "peername", None)
    if not peer:
        return "-"
    return f"{peer[0]}:{peer[1]}"


def _fmt_headers(headers):
    seen = []
    for name in headers.keys():
        if name not in seen:
            seen.append(name)
    parts = []
    for name in seen:
        if name.lower() in SAFE_VALUES:
            parts.append(f"{_clean(name, 40)}={_clean(headers.get(name, ''), 120)}")
        else:
            parts.append(_clean(name, 40))
    return ",".join(parts) if parts else "-"


def _fmt_url(flow):
    req = flow.request
    default = {"http": 80, "https": 443}.get(req.scheme)
    host = req.pretty_host
    if ":" in host:
        host = f"[{host}]"
    port = "" if req.port == default else f":{req.port}"
    path, _, query = req.path.partition("?")
    url = f"{req.scheme}://{host}{port}{_clean(path)}"
    if query:
        if LOG_QUERY:
            url += "?" + _clean(query)
        else:
            keys = []
            for key, _value in parse_qsl(query, keep_blank_values=True):
                if key not in keys:
                    keys.append(key)
            url += "?[" + ",".join(_clean(k, 40) for k in keys) + "]"
    return url


class MTCAddon:
    def __init__(self):
        self.log = logging.getLogger("mtc")
        self.log.setLevel(logging.INFO)
        self.log.propagate = False
        self.ready = False
        try:
            os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
            path = os.path.join(LOG_DIR, LOG_NAME)
            fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            os.close(fd)
            os.chmod(path, 0o600)
            handler = RotatingFileHandler(
                path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self.log.addHandler(handler)
            self.ready = True
        except OSError as exc:  # el proxy debe seguir aunque falle el registro
            logging.getLogger().error("MTC: no se pudo abrir el registro: %s", exc)

    def _w(self, event, **fields):
        if not self.ready:
            return
        try:
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            body = " ".join(f"{k}={_clean(v, 400)}" for k, v in fields.items())
            self.log.info("%s %-9s %s", stamp, event, body)
        except Exception:  # nunca romper el flujo por un problema de registro
            pass

    # ------------------------------------------------------------ ciclo de vida
    def running(self):
        self._w("START", detalle="mitmdump listo", query_valores="si" if LOG_QUERY else "no")

    def done(self):
        self._w("STOP", detalle="mitmdump cerrado")

    # ---------------------------------------------------------------- conexiones
    def client_connected(self, client: connection.Client):
        self._w("CONN", cliente=_peer(client))

    def client_disconnected(self, client: connection.Client):
        self._w("DISCONN", cliente=_peer(client))

    # --------------------------------------------------------------------- HTTP
    def http_connect(self, flow: http.HTTPFlow):
        req = flow.request
        self._w("CONNECT", id=flow.id[:8], destino=f"{_clean(req.host, 255)}:{req.port}")

    def request(self, flow: http.HTTPFlow):
        try:
            req = flow.request
            self._w(
                "REQ", id=flow.id[:8], cliente=_peer(flow.client_conn),
                metodo=req.method, url=_fmt_url(flow), http=req.http_version,
                encabezados=_fmt_headers(req.headers),
            )
        except Exception:
            pass

    def response(self, flow: http.HTTPFlow):
        try:
            resp = flow.response
            ctype = resp.headers.get("content-type", "-").split(";")[0].strip() or "-"
            size = len(resp.raw_content or b"")
            dur = "-"
            if resp.timestamp_end and flow.request.timestamp_start:
                dur = f"{(resp.timestamp_end - flow.request.timestamp_start) * 1000:.0f}ms"
            self._w(
                "RESP", id=flow.id[:8], estado=resp.status_code, tipo=_clean(ctype, 80),
                bytes=size, tiempo=dur, url=_fmt_url(flow),
                encabezados=_fmt_headers(resp.headers),
            )
        except Exception:
            pass

    def error(self, flow: http.HTTPFlow):
        try:
            msg = flow.error.msg if flow.error else "desconocido"
            self._w("ERROR", id=flow.id[:8], cliente=_peer(flow.client_conn), detalle=msg)
        except Exception:
            pass

    # ---------------------------------------------------------------------- TLS
    def tls_failed_client(self, data: tls.TlsData):
        # Típico con certificate pinning o cuando el cliente no confía en la CA.
        try:
            sni = getattr(data.conn, "sni", None) or "-"
            self._w("TLS_FAIL", lado="cliente", cliente=_peer(data.conn), sni=sni,
                    detalle=getattr(data.conn, "error", None) or "desconocido")
        except Exception:
            pass

    def tls_failed_server(self, data: tls.TlsData):
        try:
            self._w("TLS_FAIL", lado="servidor", destino=_peer(data.conn),
                    sni=getattr(data.conn, "sni", None) or "-",
                    detalle=getattr(data.conn, "error", None) or "desconocido")
        except Exception:
            pass


addons = [MTCAddon()]
