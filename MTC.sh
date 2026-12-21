#!/usr/bin/env bash
# MTC.sh - Túnel, proxy, inspección (mitmproxy) y gestión de archivos para Termux/Android.
# Seguridad: lista blanca de IP de origen + registro de conexiones.
# IMPORTANTE: el registro no vuelca cuerpos, cookies, contraseñas ni tokens.
#
# INSTALACIÓN:
#   ./MTC.sh instalar
#   ./MTC.sh cert [IP...]
#   ./MTC.sh confiar
#
# INSPECCIÓN CON MITMPROXY (proxy explícito, HTTP y HTTPS por CONNECT):
#   ./MTC.sh mitm [PUERTO] [-d] [--guardar]   (-d: en segundo plano; --guardar: sesión .mitm)
#   ./MTC.sh estado
#   ./MTC.sh logs [trafico|conexiones|eventos|errores|mitmdump] [N] [-f]
#   ./MTC.sh detener
#   ./MTC.sh config            (sin argumentos: muestra la configuración de mtc.conf)
#
# TÚNELES:
#   ./MTC.sh directo PUERTO DEST_HOST DEST_PORT
#   ./MTC.sh proxy PUERTO DEST_HOST DEST_PORT PROXY_HOST PROXY_PORT
#   ./MTC.sh ssh PUERTO DEST_HOST DEST_PORT usuario@servidor
#   ./MTC.sh ssl PUERTO DEST_HOST DEST_PORT [cert.pem key.pem]
#   ./MTC.sh ssl-out PUERTO DEST_HOST DEST_PORT
#   INSEGURO=1 ./MTC.sh ssl-out PUERTO DEST_HOST DEST_PORT
#   ./MTC.sh vpn PUERTO DEST_HOST DEST_PORT
#
# ARCHIVOS PHP:
#   ./MTC.sh config URL TOKEN
#   ./MTC.sh subir ARCHIVO_O_CARPETA
#   ./MTC.sh descargar NOMBRE [SALIDA]
#   ./MTC.sh listar
#   ./MTC.sh borrar NOMBRE
#
# PROXY PIN / LOG:
#   TUNEL_ALLOW_CIDR=10.7.0.1/32 ./MTC.sh vpn 8443 127.0.0.1 8080
#   TUNEL_ALLOW_CIDR=10.7.0.0/24 ./MTC.sh ssl 8443 127.0.0.1 8080
#   TUNEL_LOG=/ruta/mtc.log ./MTC.sh vpn 8443 127.0.0.1 8080
#
# CONFIGURACIÓN: edita mtc.conf (IP, puertos, lista blanca). Cualquier variable
# MTC_* del entorno tiene prioridad sobre el archivo. No hace falta tocar el código.
#
# Por seguridad, el valor predeterminado solo permite el origen 10.7.0.1.
# El filtro (socat range=) admite UN solo CIDR; para varias IP usa un CIDR que
# las abarque. No expongas un rango más amplio de lo necesario.
#
# LÍMITES TÉCNICOS:
# * Los listeners usan TCP4/pf=ip4 (socat 1.8 exige familia IPv4 para range=a.b.c.d/n).
# * El filtro de IP se aplica en socat, ANTES de que la conexión llegue a mitmproxy.
# * Esto es un proxy EXPLÍCITO: solo ve el tráfico de apps/dispositivos configurados
#   para usarlo. No es interceptación transparente y no captura "todo el teléfono".
# * Instalar la CA no descifra todas las apps: muchas apps (certificate pinning, o
#   Android 7+ sin confiar en CA de usuario) rechazarán el certificado. MTC no
#   intenta eludirlo.
# * Un túnel TCP/TLS (directo, ssl, vpn...) no puede mostrar contenido HTTP.

set -Eeuo pipefail
umask 077

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
DIR="$(dirname "$SELF")"
SELF_NAME="$(basename "$SELF")"

# Configuración no secreta (IP, puertos, lista blanca). Las MTC_* del entorno ganan.
[[ -f "$DIR/mtc.conf" ]] && source "$DIR/mtc.conf"
: "${MTC_VPN_IP:=10.7.1.1}"
: "${MTC_DEVICE_IP:=10.7.0.1}"
: "${MTC_ALLOW_CIDR:=10.7.0.1/32}"
: "${MTC_PROXY_PORT:=8080}"
: "${MTC_BIND_ADDR:=0.0.0.0}"
: "${MTC_BACKEND_HOST:=127.0.0.1}"
: "${MTC_BACKEND_PORT:=18081}"
: "${MTC_SAVE_SESSIONS:=0}"
: "${MTC_LOG_QUERY:=0}"
: "${MTC_MITM_ARGS:=}"

CERTS="${CERTS_DIR:-$DIR/certs}"
LOG_DIR="${TUNEL_LOG_DIR:-$DIR/logs}"
LOG_FILE="${TUNEL_LOG:-$LOG_DIR/mtc.log}"
ALLOW_CIDR="${TUNEL_ALLOW_CIDR:-$MTC_ALLOW_CIDR}"
IPS_DEFECTO=("$MTC_VPN_IP" "$MTC_DEVICE_IP" 127.0.0.1)
MARCA="# --- MTC.sh CA local ---"
UA="Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"
PROXY_ARGS=()

RUN_DIR="${MTC_RUN_DIR:-$DIR/run}"
MITM_DIR="${MTC_MITM_DIR:-$CERTS/mitm}"
ADDON="$DIR/mtc_addon.py"
VENV="${MTC_VENV:-$DIR/.venv}"
SESIONES_DIR="$LOG_DIR/sesiones"
EVENTOS_LOG="$LOG_DIR/mtc-eventos.log"
MITMDUMP=""
TUNEL_PUERTO="x"

error() { printf '[ERROR] %s\n' "$*" >&2; }
info()  { printf '[*] %s\n' "$*"; }
ok()    { printf '[+] %s\n' "$*"; }
aviso() { printf '[!] %s\n' "$*" >&2; }

uso() {
  sed -n '2,/^$/p' "$SELF" | sed 's/^# \{0,1\}//'
  exit 1
}

necesita() {
  command -v "$1" >/dev/null 2>&1 || {
    error "Falta '$1'. Ejecuta: ./MTC.sh instalar"
    exit 1
  }
}

validar_puerto() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] && (( p >= 1 && p <= 65535 )) || {
    error "Puerto no válido: $p"; exit 1;
  }
}

validar_host() {
  [[ -n "$1" && "$1" != -* ]] || { error "Host no válido."; exit 1; }
}

# Valida un CIDR IPv4 (a.b.c.d o a.b.c.d/n). Rechaza /0.
validar_cidr() {
  local c="$1" o
  [[ "$c" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(/([0-9]{1,2}))?$ ]] || {
    error "Lista blanca no válida: '$c' (use a.b.c.d/n)"; exit 1;
  }
  local -a m=("${BASH_REMATCH[@]}")
  for o in 1 2 3 4; do
    (( 10#${m[$o]} <= 255 )) || { error "Octeto fuera de rango en '$c'"; exit 1; }
  done
  if [[ -n "${m[6]}" ]]; then
    (( 10#${m[6]} >= 1 && 10#${m[6]} <= 32 )) || { error "Prefijo no válido en '$c' (1-32)"; exit 1; }
    (( 10#${m[6]} >= 16 )) || aviso "Rango muy amplio (/${m[6]}): expones el proxy a muchas IP."
  fi
}

preparar_log() {
  mkdir -p "$LOG_DIR" "$(dirname "$LOG_FILE")"
  chmod 700 "$LOG_DIR" 2>/dev/null || true
  touch "$LOG_FILE"
  chmod 600 "$LOG_FILE"
}

# Evento de inicio/cierre del lado de MTC.sh.
evento() {
  mkdir -p "$LOG_DIR"
  touch "$EVENTOS_LOG"; chmod 600 "$EVENTOS_LOG"
  printf '%s %s\n' "$(date +%Y-%m-%dT%H:%M:%S%z)" "$*" >> "$EVENTOS_LOG"
}

# Añade opciones de diagnóstico de socat. No usa -v/-x: esos modos pueden
# registrar tokens, cookies, credenciales y datos privados.
socat_log_args() {
  preparar_log
  SOCAT_LOG_ARGS=(-d -d -lf "$LOG_FILE")
}

# Filtro de origen. socat aplica range en el lado que acepta TCP/TLS.
# Se acepta un único CIDR; usa un rango común mínimo si necesitas varias IP.
listener_opts() {
  printf 'TCP4-LISTEN:%s,fork,reuseaddr,range=%s' "$1" "$ALLOW_CIDR"
}

# ------------------------------------------------------- Procesos y PID files
es_termux() { [[ -n "${TERMUX_VERSION:-}" || "${PREFIX:-}" == *com.termux* ]]; }

# pid_vivo PID PATRON: el proceso existe y su línea de comandos contiene PATRON
# (evita matar un PID reutilizado por otro programa).
pid_vivo() {
  local pid="$1" pat="$2" cmd
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  if [[ -r "/proc/$pid/cmdline" ]]; then
    cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    [[ "$cmd" == *"$pat"* ]] || return 1
  fi
  return 0
}

patron_de() {
  case "$1" in
    *ssh*) echo "ssh" ;;
    *backend*) echo "mitmdump" ;;
    *socat*|tunel-*) echo "socat" ;;
    *) echo "$SELF_NAME" ;;
  esac
}

pid_de() { local f="$1"; [[ -s "$f" ]] && head -n1 "$f" || true; }

parar_pid() {
  local f="$1" name pid i
  [[ -e "$f" ]] || return 0
  name="$(basename "$f" .pid)"
  pid="$(pid_de "$f")"
  if [[ -n "$pid" ]] && pid_vivo "$pid" "$(patron_de "$name")"; then
    kill -TERM "$pid" 2>/dev/null || true
    for i in {1..50}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.2
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
      aviso "$name (PID $pid) no cerró a tiempo: se forzó el cierre."
    else
      ok "Detenido: $name (PID $pid)"
    fi
  else
    info "Sin proceso activo para $name (PID obsoleto)."
  fi
  rm -f "$f"
}

puerto_ocupado() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

esperar_puerto() { # puerto pid segundos
  local i max=$(( $3 * 10 ))
  for ((i = 0; i < max; i++)); do
    puerto_ocupado "$1" && return 0
    kill -0 "$2" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

# ------------------------------------------------------------------ Instalar
cmd_instalar() {
  local sudo_cmd=() venv_flags=()
  if es_termux; then
    pkg update -y
    pkg install -y python socat openssl-tool openssh curl tar
    venv_flags=(--system-site-packages)
  elif command -v apt-get >/dev/null 2>&1; then
    if [[ "${EUID:-$(id -u)}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
      sudo_cmd=(sudo)
    fi
    "${sudo_cmd[@]}" apt-get update
    "${sudo_cmd[@]}" apt-get install -y python3 python3-venv python3-pip socat openssl openssh-client curl tar
  else
    error "No encontré Termux ni apt-get. Instala python, socat, openssl, openssh, curl y tar."
    exit 1
  fi

  local py
  py="$(command -v python3 || command -v python || true)"
  [[ -n "$py" ]] || { error "No se encontró Python tras la instalación."; exit 1; }
  "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
    error "Python $("$py" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))') es demasiado antiguo para mitmproxy (se requiere >= 3.10)."
    exit 1
  }

  info "Creando entorno virtual en $VENV"
  "$py" -m venv "${venv_flags[@]}" "$VENV" || { error "No se pudo crear el entorno virtual."; exit 1; }

  info "Instalando mitmproxy con pip (puede tardar)..."
  local pip=("$VENV/bin/python" -m pip)
  "${pip[@]}" install -q --upgrade pip || true
  if ! "${pip[@]}" install --prefer-binary mitmproxy; then
    if es_termux; then
      aviso "Falló la instalación directa. Intentando con herramientas de compilación de Termux..."
      pkg install -y rust binutils python-cryptography libffi clang make || true
      "${pip[@]}" install --prefer-binary mitmproxy || true
    fi
  fi

  if ! "$VENV/bin/mitmdump" --version >/dev/null 2>&1; then
    error "mitmdump no quedó funcional. Revisa los errores de pip de arriba."
    error "Algunas dependencias de mitmproxy no tienen paquetes para todas las versiones de Python/Android."
    exit 1
  fi
  ok "Dependencias instaladas."
  "$VENV/bin/mitmdump" --version | sed 's/^/    /'
  for c in socat openssl ssh curl tar; do
    command -v "$c" >/dev/null 2>&1 && printf '    %s: OK\n' "$c" || aviso "Falta $c"
  done
}

# ------------------------------------------------------------ Certificados
asegurar_ca() {
  necesita openssl
  mkdir -p "$CERTS"
  chmod 700 "$CERTS"
  if [[ ! -s "$CERTS/ca.key" || ! -s "$CERTS/ca.pem" ]]; then
    info "Creando CA local..."
    openssl genrsa -out "$CERTS/ca.key" 3072 2>/dev/null
    openssl req -x509 -new -nodes -key "$CERTS/ca.key" -sha256 -days 3650 \
      -subj "/CN=MTC Local CA" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out "$CERTS/ca.pem"
    chmod 600 "$CERTS/ca.key"
    chmod 644 "$CERTS/ca.pem"
  fi
}

cmd_cert() {
  necesita openssl
  local ips=("$@")
  ((${#ips[@]})) || ips=("${IPS_DEFECTO[@]}")
  asegurar_ca
  cd "$CERTS"

  local san="DNS:localhost" ip
  for ip in "${ips[@]}"; do
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$ip" == *:* ]]; then
      san+=",IP:${ip}"
    else
      san+=",DNS:${ip}"
    fi
  done

  info "Creando certificado de servidor para: ${ips[*]}"
  openssl genrsa -out server.key 2048 2>/dev/null
  openssl req -new -key server.key -subj "/CN=${ips[0]}" -out server.csr
  cat > server.ext <<EXT
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=${san}
EXT
  openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out server.crt -days 397 -sha256 -extfile server.ext 2>/dev/null
  cat server.crt ca.pem > server.pem
  cp ca.pem tunel-ca.crt
  chmod 600 server.key
  chmod 644 server.crt server.pem tunel-ca.crt ca.pem
  rm -f server.csr server.ext

  openssl verify -CAfile ca.pem server.crt
  preparar_ca_mitm
  ok "Certificados listos en: $CERTS"
  echo "No compartas ca.key ni server.key."
  echo "Siguiente paso: ./MTC.sh confiar"
}

# Deja la CA de MTC como CA de mitmproxy (confdir). mitmproxy lee
# mitmproxy-ca.pem (llave + certificado); si existe, NO genera otra CA.
preparar_ca_mitm() {
  necesita openssl
  asegurar_ca
  mkdir -p "$MITM_DIR"
  chmod 700 "$MITM_DIR"
  local tmp
  tmp="$(mktemp "$MITM_DIR/.ca.XXXXXX")"
  cat "$CERTS/ca.key" "$CERTS/ca.pem" > "$tmp"
  chmod 600 "$tmp"
  if [[ ! -f "$MITM_DIR/mitmproxy-ca.pem" ]] || ! cmp -s "$tmp" "$MITM_DIR/mitmproxy-ca.pem"; then
    mv -f "$tmp" "$MITM_DIR/mitmproxy-ca.pem"
  else
    rm -f "$tmp"
  fi
  chmod 600 "$MITM_DIR/mitmproxy-ca.pem"
  # Archivos PÚBLICOS derivados (los sirve la página mitm.it del proxy). Sin llave privada.
  cp "$CERTS/ca.pem" "$MITM_DIR/mitmproxy-ca-cert.pem"
  openssl x509 -in "$CERTS/ca.pem" -outform der -out "$MITM_DIR/mitmproxy-ca-cert.cer"
  openssl pkcs12 -export -nokeys -in "$CERTS/ca.pem" -passout pass: \
    -out "$MITM_DIR/mitmproxy-ca-cert.p12" >/dev/null 2>&1 || rm -f "$MITM_DIR/mitmproxy-ca-cert.p12"
  chmod 644 "$MITM_DIR"/mitmproxy-ca-cert.* 2>/dev/null || true
}

cmd_confiar() {
  [[ -s "$CERTS/tunel-ca.crt" ]] || cmd_cert
  preparar_ca_mitm
  local ca="$CERTS/tunel-ca.crt"
  local bundle="${PREFIX:-}/etc/tls/cert.pem"

  if [[ -n "${PREFIX:-}" && -f "$bundle" ]]; then
    if grep -qF "$MARCA" "$bundle"; then
      echo "[=] Termux ya contiene la marca de la CA."
    else
      cp "$bundle" "${bundle}.bak"
      { printf '%s\n' "$MARCA"; cat "$ca"; } >> "$bundle"
      ok "CA agregada al bundle de Termux."
    fi
  else
    echo "[i] No se modificó el almacén del sistema."
  fi

  local destino=""
  for d in "$HOME/storage/downloads" /sdcard/Download /storage/emulated/0/Download; do
    if [[ -d "$d" && -w "$d" ]]; then destino="$d"; break; fi
  done
  if [[ -n "$destino" ]]; then
    cp "$ca" "$destino/tunel-ca.crt"
    cp "$MITM_DIR/mitmproxy-ca-cert.cer" "$destino/tunel-ca.cer"
    ok "CA pública copiada a: $destino/tunel-ca.crt (PEM) y tunel-ca.cer (DER)"
  else
    echo "[!] Sin acceso a Descargas. Ejecuta termux-setup-storage y repite."
  fi
  echo "[i] Certificado público para compartir: $ca"
  echo "[i] Huella SHA-256: $(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2)"
  echo "[i] La llave privada (certs/ca.key) NO se exporta ni se comparte."

  if command -v am >/dev/null 2>&1; then
    am start -a android.settings.SECURITY_SETTINGS >/dev/null 2>&1 || true
  fi

  cat <<'TXT'

Instalación manual (MTC no instala nada automáticamente en iOS):
 Android: Ajustes > Seguridad > Cifrado y credenciales > Instalar certificado CA
          (elige tunel-ca.crt de Descargas).
 iPhone:  envía tunel-ca.crt al iPhone (AirDrop/Archivos), ábrelo para descargar el
          perfil, instálalo en Ajustes > General > VPN y gestión de dispositivos y
          luego actívalo en Ajustes > General > Información > Ajustes de confianza
          de certificados.
 Opcional: con el proxy ya configurado en el dispositivo y mitmproxy en marcha,
          http://mitm.it entrega la misma CA pública.

LÍMITES DE CONFIANZA:
 * Instalar la CA solo permite descifrar apps que confían en CA instaladas por el usuario.
 * Android 7+: la mayoría de apps ignoran las CA de usuario (los navegadores suelen aceptarlas).
 * Apps con certificate pinning rechazarán la conexión: MTC no intenta eludirlo y el
   fallo queda en el registro como TLS_FAIL.
 * Solo ves el tráfico de dispositivos/apps que usan el proxy (proxy explícito).
TXT
}

asegurar_cert() {
  if [[ ! -s "$CERTS/server.pem" || ! -s "$CERTS/server.key" ]]; then
    cmd_cert
  fi
}

# ------------------------------------------------------------------ mitmproxy
buscar_mitmdump() {
  if [[ -x "$VENV/bin/mitmdump" ]]; then
    MITMDUMP="$VENV/bin/mitmdump"
  elif command -v mitmdump >/dev/null 2>&1; then
    MITMDUMP="$(command -v mitmdump)"
  else
    error "No encuentro mitmdump. Ejecuta: ./MTC.sh instalar"
    exit 1
  fi
}

cmd_mitm() {
  local puerto="$MTC_PROXY_PORT" bg=0 guardar="$MTC_SAVE_SESSIONS" arg
  while (($#)); do
    arg="$1"; shift
    case "$arg" in
      -d|--bg) bg=1 ;;
      --guardar) guardar=1 ;;
      [0-9]*) puerto="$arg" ;;
      *) error "Argumento desconocido para mitm: $arg"; exit 1 ;;
    esac
  done
  validar_puerto "$puerto"
  validar_puerto "$MTC_BACKEND_PORT"
  validar_cidr "$ALLOW_CIDR"
  validar_host "$MTC_BACKEND_HOST"
  [[ "$MTC_BACKEND_HOST" == 127.* || "$MTC_BACKEND_HOST" == localhost ]] || {
    error "El backend de mitmproxy debe quedar en loopback (127.x), no se expone."; exit 1;
  }
  necesita socat
  buscar_mitmdump
  [[ -r "$ADDON" ]] || { error "Falta el complemento: $ADDON"; exit 1; }

  # Evitar procesos duplicados
  mkdir -p "$RUN_DIR"; chmod 700 "$RUN_DIR"
  local sup
  sup="$(pid_de "$RUN_DIR/mitm-supervisor.pid")"
  if [[ -n "$sup" ]] && pid_vivo "$sup" "$SELF_NAME"; then
    error "MTC mitm ya está en ejecución (PID $sup). Usa: ./MTC.sh detener"
    exit 1
  fi
  rm -f "$RUN_DIR"/mitm-*.pid
  puerto_ocupado "$puerto" && { error "El puerto $puerto ya está en uso."; exit 1; }
  puerto_ocupado "$MTC_BACKEND_PORT" && { error "El puerto interno $MTC_BACKEND_PORT ya está en uso."; exit 1; }

  # Modo segundo plano: se relanza en primer plano bajo nohup
  if (( bg )); then
    mkdir -p "$LOG_DIR"
    local extra=()
    (( guardar )) && extra=(--guardar)
    nohup "$SELF" mitm "$puerto" "${extra[@]}" >> "$LOG_DIR/mtc-mitm.out" 2>&1 &
    local hijo=$!
    if esperar_puerto "$puerto" "$hijo" 30; then
      ok "mitm en segundo plano (PID $hijo), puerto $puerto. Ver: ./MTC.sh estado"
      return 0
    fi
    error "No arrancó. Revisa: $LOG_DIR/mtc-mitm.out y $LOG_DIR/mitmdump.log"
    exit 1
  fi

  # Una sola CA: la de MTC
  preparar_ca_mitm
  preparar_log

  local args=(
    --listen-host "$MTC_BACKEND_HOST" --listen-port "$MTC_BACKEND_PORT"
    --set "confdir=$MITM_DIR" -s "$ADDON"
    --set termlog_verbosity=warn --set flow_detail=0
  )
  if (( guardar )); then
    mkdir -p "$SESIONES_DIR"; chmod 700 "$SESIONES_DIR"
    local sesion="$SESIONES_DIR/mtc-$(date +%Y%m%d-%H%M%S).mitm"
    args+=(-w "$sesion")
    aviso "Guardado de sesión ACTIVADO: $sesion"
    aviso "Ese archivo contiene el tráfico completo (cuerpos, cookies, contraseñas). Protégelo."
  fi
  if [[ -n "$MTC_MITM_ARGS" ]]; then
    local extra_args
    read -r -a extra_args <<< "$MTC_MITM_ARGS"
    args+=("${extra_args[@]}")
  fi

  export MTC_LOG_DIR="$LOG_DIR" MTC_LOG_QUERY
  info "Iniciando mitmdump en ${MTC_BACKEND_HOST}:${MTC_BACKEND_PORT} (solo loopback)"
  "$MITMDUMP" "${args[@]}" >> "$LOG_DIR/mitmdump.log" 2>&1 &
  local mpid=$!
  echo "$mpid" > "$RUN_DIR/mitm-backend.pid"

  if ! esperar_puerto "$MTC_BACKEND_PORT" "$mpid" 30; then
    error "mitmdump no arrancó. Últimas líneas de $LOG_DIR/mitmdump.log:"
    tail -n 15 "$LOG_DIR/mitmdump.log" >&2 || true
    kill "$mpid" 2>/dev/null || true
    rm -f "$RUN_DIR"/mitm-*.pid
    exit 1
  fi

  info "Filtro de origen (lista blanca): ${ALLOW_CIDR}"
  socat -d -d -lf "$LOG_FILE" \
    "TCP4-LISTEN:${puerto},bind=${MTC_BIND_ADDR},fork,reuseaddr,range=${ALLOW_CIDR}" \
    "TCP:${MTC_BACKEND_HOST}:${MTC_BACKEND_PORT}" &
  local spid=$!
  echo "$spid" > "$RUN_DIR/mitm-socat.pid"
  echo "$$" > "$RUN_DIR/mitm-supervisor.pid"
  sleep 0.3
  if ! kill -0 "$spid" 2>/dev/null; then
    error "socat no pudo abrir el puerto ${puerto}. Revisa $LOG_FILE"
    kill "$mpid" 2>/dev/null || true
    rm -f "$RUN_DIR"/mitm-*.pid
    exit 1
  fi

  limpiar_mitm() {
    trap - INT TERM HUP EXIT
    evento "STOP mitm puerto=${puerto}"
    local p
    for p in "$spid" "$mpid"; do
      kill -TERM "$p" 2>/dev/null || true
    done
    local i
    for i in {1..50}; do
      kill -0 "$spid" 2>/dev/null || kill -0 "$mpid" 2>/dev/null || break
      sleep 0.2
    done
    for p in "$spid" "$mpid"; do
      kill -KILL "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -f "$RUN_DIR"/mitm-*.pid
  }
  trap 'limpiar_mitm; exit 0' INT TERM HUP
  trap limpiar_mitm EXIT

  evento "START mitm puerto=${puerto} permitido=${ALLOW_CIDR} backend=${MTC_BACKEND_HOST}:${MTC_BACKEND_PORT}"
  ok "Proxy de inspección activo en ${MTC_BIND_ADDR}:${puerto} (clientes: ${ALLOW_CIDR})"
  echo "    Configura el proxy MANUAL del dispositivo: ${MTC_VPN_IP}:${puerto}"
  echo "    Registros: ./MTC.sh logs   |   Estado: ./MTC.sh estado   |   Parar: Ctrl+C o ./MTC.sh detener"

  wait -n "$spid" "$mpid" 2>/dev/null || wait -n 2>/dev/null || true
  aviso "Un proceso del proxy terminó; cerrando el resto."
  evento "ERROR un proceso de mitm terminó inesperadamente"
}

cmd_estado() {
  local f name pid pat vivo=0 total=0
  echo "== MTC: configuración =="
  printf '  Servidor VPN:        %s\n  Dispositivo:         %s\n  Lista blanca:        %s\n' "$MTC_VPN_IP" "$MTC_DEVICE_IP" "$ALLOW_CIDR"
  printf '  Proxy (frontal):     %s:%s\n  Backend mitmproxy:   %s:%s (solo loopback)\n' "$MTC_BIND_ADDR" "$MTC_PROXY_PORT" "$MTC_BACKEND_HOST" "$MTC_BACKEND_PORT"
  echo "== Procesos =="
  for f in "$RUN_DIR"/*.pid; do
    [[ -e "$f" ]] || continue
    total=$((total + 1))
    name="$(basename "$f" .pid)"; pid="$(pid_de "$f")"; pat="$(patron_de "$name")"
    if [[ -n "$pid" ]] && pid_vivo "$pid" "$pat"; then
      printf '  %-22s activo   (PID %s)\n' "$name" "$pid"; vivo=$((vivo + 1))
    else
      printf '  %-22s inactivo (PID obsoleto %s)\n' "$name" "${pid:-?}"
    fi
  done
  (( total )) || echo "  (ningún proceso registrado)"
  echo "== Puertos =="
  puerto_ocupado "$MTC_PROXY_PORT" && echo "  $MTC_PROXY_PORT: escuchando" || echo "  $MTC_PROXY_PORT: libre"
  puerto_ocupado "$MTC_BACKEND_PORT" && echo "  $MTC_BACKEND_PORT: escuchando (backend)" || echo "  $MTC_BACKEND_PORT: libre"
  echo "== Conexiones =="
  if command -v ss >/dev/null 2>&1; then
    printf '  Establecidas en el puerto %s: %s\n' "$MTC_PROXY_PORT" \
      "$(ss -Htn state established "( sport = :$MTC_PROXY_PORT )" 2>/dev/null | wc -l | tr -d ' ')"
  else
    echo "  (ss no disponible; se muestra el historial del registro)"
  fi
  if [[ -f "$LOG_FILE" ]]; then
    printf '  Aceptadas (histórico):  %s\n' "$(grep -c 'accepting connection from' "$LOG_FILE" || true)"
    printf '  Rechazadas (histórico): %s\n' "$(grep -c 'refusing connection from' "$LOG_FILE" || true)"
  fi
  if [[ -f "$LOG_DIR/mtc-trafico.log" ]]; then
    printf '  Solicitudes HTTP registradas: %s\n' "$(grep -c ' REQ ' "$LOG_DIR/mtc-trafico.log" || true)"
    printf '  Fallos TLS (p. ej. pinning):  %s\n' "$(grep -c ' TLS_FAIL ' "$LOG_DIR/mtc-trafico.log" || true)"
  fi
  (( vivo )) && return 0 || return 0
}

cmd_logs() {
  local tipo="trafico" n=50 seguir=0 a archivo
  for a in "$@"; do
    case "$a" in
      -f|--seguir) seguir=1 ;;
      [0-9]*) n="$a" ;;
      trafico|conexiones|eventos|errores|mitmdump) tipo="$a" ;;
      *) error "Opción de logs desconocida: $a"; exit 1 ;;
    esac
  done
  [[ "$n" =~ ^[0-9]+$ ]] || { error "N no válido."; exit 1; }
  case "$tipo" in
    trafico) archivo="$LOG_DIR/mtc-trafico.log" ;;
    conexiones) archivo="$LOG_FILE" ;;
    eventos) archivo="$EVENTOS_LOG" ;;
    mitmdump) archivo="$LOG_DIR/mitmdump.log" ;;
    errores)
      { grep -h -E ' (ERROR|TLS_FAIL) ' "$LOG_DIR/mtc-trafico.log" 2>/dev/null || true
        grep -h -E 'refusing connection| E | F ' "$LOG_FILE" 2>/dev/null || true; } | tail -n "$n"
      return 0 ;;
  esac
  [[ -f "$archivo" ]] || { info "Aún no hay registro: $archivo"; return 0; }
  if (( seguir )); then tail -n "$n" -f "$archivo"; else tail -n "$n" "$archivo"; fi
}

cmd_detener() {
  local f
  [[ -d "$RUN_DIR" ]] || { info "No hay procesos de MTC registrados."; return 0; }
  # Primero el supervisor (limpia a sus hijos), luego lo que quede.
  [[ -e "$RUN_DIR/mitm-supervisor.pid" ]] && parar_pid "$RUN_DIR/mitm-supervisor.pid"
  for f in "$RUN_DIR"/*.pid; do
    [[ -e "$f" ]] || continue
    parar_pid "$f"
  done
  ok "Procesos de MTC detenidos."
}

mostrar_config() {
  echo "Configuración de MTC (mtc.conf; MTC_* del entorno tiene prioridad):"
  printf '  MTC_VPN_IP=%s\n  MTC_DEVICE_IP=%s\n  MTC_ALLOW_CIDR=%s (efectivo: %s)\n' \
    "$MTC_VPN_IP" "$MTC_DEVICE_IP" "$MTC_ALLOW_CIDR" "$ALLOW_CIDR"
  printf '  MTC_PROXY_PORT=%s\n  MTC_BIND_ADDR=%s\n  MTC_BACKEND_HOST=%s\n  MTC_BACKEND_PORT=%s\n' \
    "$MTC_PROXY_PORT" "$MTC_BIND_ADDR" "$MTC_BACKEND_HOST" "$MTC_BACKEND_PORT"
  printf '  MTC_SAVE_SESSIONS=%s\n  MTC_LOG_QUERY=%s\n' "$MTC_SAVE_SESSIONS" "$MTC_LOG_QUERY"
  echo "Para el PHP: ./MTC.sh config URL TOKEN"
}

# ------------------------------ Configuración del PHP / InfinityFree
[[ -f "$DIR/tunel.conf" ]] && source "$DIR/tunel.conf"

cmd_config() {
  if (($# == 0)); then mostrar_config; return 0; fi
  local url="${1:-}" token="${2:-}"
  [[ -n "$url" && -n "$token" ]] || uso
  [[ "$url" == http://* || "$url" == https://* ]] || {
    error "La URL debe comenzar con http:// o https://"; exit 1;
  }
  umask 077
  printf 'TUNEL_URL=%q\nTUNEL_TOKEN=%q\n' "$url" "$token" > "$DIR/tunel.conf"
  chmod 600 "$DIR/tunel.conf"
  ok "Configuración guardada en tunel.conf."
}

preparar_php() {
  necesita curl
  [[ -n "${TUNEL_URL:-}" && -n "${TUNEL_TOKEN:-}" ]] || {
    error "Falta URL/token. Ejecuta: ./MTC.sh config URL TOKEN"; exit 1;
  }
  PROXY_ARGS=()
  if [[ -n "${TUNEL_PROXY:-}" ]]; then PROXY_ARGS=(-x "$TUNEL_PROXY"); fi
}

php_curl() {
  curl -4 --http1.1 -A "$UA" "${PROXY_ARGS[@]}" "$@"
}

solo_json() {
  local r
  r="$(cat)"
  if [[ "$r" == \{* || "$r" == \[* ]]; then
    printf '%s\n' "$r"
  else
    error "El servidor no devolvió JSON. Puede ser la verificación de InfinityFree o una URL incorrecta."
    printf '%s\n' "Respuesta inicial: ${r:0:200}" >&2
    return 1
  fi
}

cmd_subir() {
  local archivo="${1:-}" temporal="" rc=0
  [[ -n "$archivo" ]] || uso
  if [[ -d "$archivo" ]]; then
    necesita tar
    local base padre
    base="$(basename "$(cd "$archivo" && pwd)")"
    padre="$(dirname "$(cd "$archivo" && pwd)")"
    temporal="$(mktemp -d)"
    tar -czf "$temporal/${base}.tar.gz" -C "$padre" "$base"
    archivo="$temporal/${base}.tar.gz"
    info "Carpeta comprimida: ${base}.tar.gz"
  fi
  [[ -f "$archivo" ]] || { error "No existe: $archivo"; [[ -n "$temporal" ]] && rm -rf "$temporal"; exit 1; }
  preparar_php
  php_curl -sS -X POST -H "X-Token: ${TUNEL_TOKEN}" \
    -F "archivo=@${archivo}" -F "token=${TUNEL_TOKEN}" \
    "${TUNEL_URL}?i=1" | solo_json || rc=$?
  if [[ -n "$temporal" ]]; then rm -rf "$temporal"; fi
  return "$rc"
}

cmd_descargar() {
  local nombre="${1:-}" salida="${2:-}"
  [[ -n "$nombre" ]] || uso
  [[ -n "$salida" ]] || salida="$(basename "$nombre")"
  preparar_php
  php_curl -fL --retry 3 -H "X-Token: ${TUNEL_TOKEN}" -G \
    --data-urlencode "f=${nombre}" --data-urlencode "i=1" \
    -o "$salida" "${TUNEL_URL}"
  ok "Guardado en: $salida"
  if [[ "$salida" == *.tar.gz ]]; then echo 'Para extraer: tar -xzf "ARCHIVO.tar.gz"'; fi
}

cmd_listar() {
  preparar_php
  php_curl -sS -H "X-Token: ${TUNEL_TOKEN}" -G \
    --data-urlencode "lista=1" --data-urlencode "i=1" "${TUNEL_URL}" | solo_json
}

cmd_borrar() {
  local nombre="${1:-}"
  [[ -n "$nombre" ]] || uso
  preparar_php
  php_curl -sS -H "X-Token: ${TUNEL_TOKEN}" -G \
    --data-urlencode "borrar=${nombre}" --data-urlencode "i=1" "${TUNEL_URL}" | solo_json
}

# ------------------------------------------- Túneles y protección de origen
iniciar_socat() {
  local descripcion="$1"; shift
  socat_log_args
  info "$descripcion"
  info "Proxy Pin activo: solo origen dentro de ${ALLOW_CIDR}"
  info "Registro de conexiones: $LOG_FILE"
  mkdir -p "$RUN_DIR"; chmod 700 "$RUN_DIR"
  echo "$$" > "$RUN_DIR/tunel-socat-${TUNEL_PUERTO}.pid"   # exec conserva el PID
  exec socat "${SOCAT_LOG_ARGS[@]}" "$@"
}

main_tunel() {
  [[ $# -ge 4 ]] || uso
  local modo="$1" puerto="$2" destino="$3" dport="$4"
  validar_puerto "$puerto"
  validar_puerto "$dport"
  validar_host "$destino"
  necesita socat
  TUNEL_PUERTO="$puerto"

  case "$modo" in
    directo)
      iniciar_socat "TCP ${puerto} -> ${destino}:${dport}" \
        "TCP4-LISTEN:${puerto},fork,reuseaddr,range=${ALLOW_CIDR}" \
        "TCP:${destino}:${dport}"
      ;;
    proxy)
      local ph="${5:-}" pp="${6:-}"
      [[ -n "$ph" && -n "$pp" ]] || uso
      validar_host "$ph"; validar_puerto "$pp"
      iniciar_socat "TCP ${puerto} -> proxy ${ph}:${pp} -> ${destino}:${dport}" \
        "TCP4-LISTEN:${puerto},fork,reuseaddr,range=${ALLOW_CIDR}" \
        "PROXY:${ph}:${destino}:${dport},proxyport=${pp}"
      ;;
    ssh)
      local ssh_dest="${5:-}"
      [[ -n "$ssh_dest" ]] || uso
      necesita ssh
      preparar_log
      info "Túnel SSH local 127.0.0.1:${puerto} -> ${ssh_dest} -> ${destino}:${dport}"
      info "El reenvío SSH queda limitado a loopback."
      mkdir -p "$RUN_DIR"; chmod 700 "$RUN_DIR"
      echo "$$" > "$RUN_DIR/tunel-ssh-${puerto}.pid"
      exec ssh -N -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes \
        -L "127.0.0.1:${puerto}:${destino}:${dport}" "$ssh_dest"
      ;;
    ssl|vpn)
      local cert key
      if [[ "$modo" == ssl && -n "${5:-}" && -n "${6:-}" ]]; then
        cert="$5"; key="$6"
      else
        asegurar_cert
        cert="$CERTS/server.pem"; key="$CERTS/server.key"
      fi
      [[ -r "$cert" && -r "$key" ]] || { error "No se puede leer certificado o llave."; exit 1; }
      if [[ "$modo" == vpn ]]; then
        echo "Direcciones previstas:"
        local ip
        for ip in "${IPS_DEFECTO[@]}"; do
          printf '  https://%s:%s\n' "$ip" "$puerto"
        done
      fi
      iniciar_socat "TLS ${puerto} -> ${destino}:${dport}" \
        "OPENSSL-LISTEN:${puerto},pf=ip4,cert=${cert},key=${key},verify=0,fork,reuseaddr,range=${ALLOW_CIDR}" \
        "TCP:${destino}:${dport}"
      ;;
    ssl-out)
      local verificar=1
      [[ "${INSEGURO:-0}" == 1 ]] && verificar=0
      iniciar_socat "TCP ${puerto} -> TLS ${destino}:${dport} (verify=${verificar})" \
        "TCP4-LISTEN:${puerto},fork,reuseaddr,range=${ALLOW_CIDR}" \
        "OPENSSL:${destino}:${dport},verify=${verificar},commonname=${destino}"
      ;;
    *)
      uso
      ;;
  esac
}

[[ $# -ge 1 ]] || uso
case "$1" in
  instalar) shift; cmd_instalar "$@"; exit 0 ;;
  cert) shift; cmd_cert "$@"; exit 0 ;;
  confiar) shift; cmd_confiar "$@"; exit 0 ;;
  config) shift; cmd_config "$@"; exit 0 ;;
  subir) shift; cmd_subir "$@"; exit 0 ;;
  descargar) shift; cmd_descargar "$@"; exit 0 ;;
  listar) shift; cmd_listar "$@"; exit 0 ;;
  borrar) shift; cmd_borrar "$@"; exit 0 ;;
  mitm) shift; cmd_mitm "$@"; exit 0 ;;
  estado) shift; cmd_estado "$@"; exit 0 ;;
  logs) shift; cmd_logs "$@"; exit 0 ;;
  detener) shift; cmd_detener "$@"; exit 0 ;;
  ayuda|-h|--help) uso ;;
  *) main_tunel "$@" ;;
esac
