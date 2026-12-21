#!/usr/bin/env bash
# tunel.sh - Túnel / reenvío de peticiones con SSL de confianza (pensado para Termux).
#
# PREPARACIÓN (una sola vez):
#   ./tunel.sh instalar          instala socat, openssl y ssh
#   ./tunel.sh cert [IP...]      crea tu CA propia + certificado con esas IP
#                                (por defecto: 10.7.1.1 10.7.0.1 127.0.0.1)
#   ./tunel.sh confiar           instala la CA en Termux y la deja lista
#                                para instalar en Android / iPhone
#
# TÚNEL:
#   ./tunel.sh directo PUERTO DEST_HOST DEST_PORT
#   ./tunel.sh proxy   PUERTO DEST_HOST DEST_PORT PROXY_HOST PROXY_PORT
#   ./tunel.sh ssh     PUERTO DEST_HOST DEST_PORT usuario@servidor
#   ./tunel.sh ssl     PUERTO DEST_HOST DEST_PORT [cert.pem key.pem]
#   ./tunel.sh ssl-out PUERTO DEST_HOST DEST_PORT      (INSEGURO=1 omite validación)
#   ./tunel.sh vpn     PUERTO DEST_HOST DEST_PORT      (TLS de confianza para la IP del VPN)
#
# ARCHIVOS (con archivos.php subido a InfinityFree u otro hosting):
#   ./tunel.sh config URL TOKEN        guarda la URL del PHP y el token (tunel.conf)
#   ./tunel.sh subir ARCHIVO|CARPETA   sube un archivo (o una carpeta completa) al PHP
#   ./tunel.sh descargar NOMBRE [SALIDA]   baja un archivo del PHP
#   ./tunel.sh listar                  lista lo que hay en el PHP
#   ./tunel.sh borrar NOMBRE           borra un archivo del PHP
#   (opcional) TUNEL_PROXY=http://127.0.0.1:8080 para salir por un proxy/túnel local
#
# Ejemplo típico con LocalDevVPN:
#   ./tunel.sh instalar && ./tunel.sh cert && ./tunel.sh confiar
#   ./tunel.sh vpn 8443 127.0.0.1 8080
#   -> https://10.7.1.1:8443

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS="${CERTS_DIR:-$DIR/certs}"
IPS_DEFECTO=(10.7.1.1 10.7.0.1 127.0.0.1)
MARCA="# --- tunel.sh CA local ---"

uso() {
  sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
  exit 1
}

necesita() {
  command -v "$1" >/dev/null 2>&1 || { echo "Falta '$1'. Ejecuta: ./tunel.sh instalar" >&2; exit 1; }
}

# ---------------------------------------------------------------- instalar
cmd_instalar() {
  if command -v pkg >/dev/null 2>&1; then
    pkg update -y
    pkg install -y socat openssl-tool openssh
  elif command -v apt-get >/dev/null 2>&1; then
    SUDO=""; [[ $EUID -ne 0 ]] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
    $SUDO apt-get update
    $SUDO apt-get install -y socat openssl openssh-client
  else
    echo "No encontré pkg ni apt-get. Instala socat, openssl y openssh a mano." >&2
    exit 1
  fi
  echo "[+] Dependencias instaladas."
}

# -------------------------------------------------------------------- cert
cmd_cert() {
  necesita openssl
  local ips=("$@")
  [[ ${#ips[@]} -eq 0 ]] && ips=("${IPS_DEFECTO[@]}")

  mkdir -p "$CERTS"; chmod 700 "$CERTS"
  cd "$CERTS"

  if [[ ! -f ca.key || ! -f ca.pem ]]; then
    echo "[*] Creando CA local (10 años)..."
    openssl genrsa -out ca.key 2048 2>/dev/null
    openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
      -subj "/CN=Tunel Local CA" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -out ca.pem
    chmod 600 ca.key
  fi

  local san="DNS:localhost" ip
  for ip in "${ips[@]}"; do
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$ip" == *:* ]]; then
      san+=",IP:${ip}"
    else
      san+=",DNS:${ip}"
    fi
  done

  echo "[*] Creando certificado de servidor para: ${ips[*]}"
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
  cat server.crt ca.pem > server.pem        # cadena completa
  cp ca.pem tunel-ca.crt                    # archivo para instalar en teléfonos
  chmod 600 server.key
  rm -f server.csr server.ext

  openssl verify -CAfile ca.pem server.crt
  echo "[+] Certificado listo en: $CERTS"
  echo "    Siguiente paso: ./tunel.sh confiar"
}

# ------------------------------------------------------------------ confiar
cmd_confiar() {
  [[ -f "$CERTS/tunel-ca.crt" ]] || cmd_cert
  local ca="$CERTS/tunel-ca.crt"

  # 1) Que Termux (curl, openssl, etc.) confíe en la CA
  local bundle="${PREFIX:-}/etc/tls/cert.pem"
  if [[ -n "${PREFIX:-}" && -f "$bundle" ]]; then
    if grep -qF "$MARCA" "$bundle"; then
      echo "[=] Termux ya confiaba en la CA."
    else
      cp "$bundle" "${bundle}.bak"
      { echo "$MARCA"; cat "$ca"; } >> "$bundle"
      echo "[+] CA instalada en Termux ($bundle)."
    fi
  else
    echo "[i] No es Termux; omito el bundle del sistema."
  fi

  # 2) Dejar el archivo a mano para Android / iPhone
  local destino=""
  for d in "$HOME/storage/downloads" /sdcard/Download /storage/emulated/0/Download; do
    [[ -d "$d" && -w "$d" ]] && { destino="$d"; break; }
  done
  if [[ -n "$destino" ]]; then
    cp "$ca" "$destino/tunel-ca.crt"
    echo "[+] Copiado a: $destino/tunel-ca.crt"
  else
    echo "[!] Sin acceso al almacenamiento. Ejecuta 'termux-setup-storage' y repite."
  fi

  # 3) Abrir ajustes de seguridad de Android (si existe)
  command -v am >/dev/null 2>&1 && \
    am start -a android.settings.SECURITY_SETTINGS >/dev/null 2>&1 || true

  cat <<TXT

Para terminar la instalación en el teléfono:

 ANDROID:
   Ajustes > Seguridad > Cifrado y credenciales > Instalar un certificado
   > Certificado de CA > elige tunel-ca.crt (carpeta Descargas).
   Nota: Chrome lo acepta; muchas apps no confían en CA de usuario.

 iPHONE:
   Envíate tunel-ca.crt (AirDrop / Archivos) y ábrelo > Perfil descargado.
   Ajustes > General > VPN y gestión de dispositivos > instalar.
   Luego: Ajustes > General > Información > Ajustes de confianza de
   certificados > activa "Tunel Local CA".
TXT
}

# --------------------------------------------------------- asegurar certificado
asegurar_cert() {
  if [[ ! -f "$CERTS/server.pem" || ! -f "$CERTS/server.key" ]]; then
    cmd_cert
  fi
}

# ----------------------------------------------------------------- archivos
[[ -f "$DIR/tunel.conf" ]] && source "$DIR/tunel.conf"

cmd_config() {
  local url="${1:-}" token="${2:-}"
  [[ -z "$url" || -z "$token" ]] && uso
  umask 077
  printf 'TUNEL_URL=%q\nTUNEL_TOKEN=%q\n' "$url" "$token" > "$DIR/tunel.conf"
  echo "[+] Guardado en $DIR/tunel.conf"
}

preparar_php() {
  necesita curl
  [[ -n "${TUNEL_URL:-}" && -n "${TUNEL_TOKEN:-}" ]] || {
    echo "Falta la URL/token. Ejecuta: ./tunel.sh config URL TOKEN" >&2; exit 1; }
  PROXY_ARGS=()
  if [[ -n "${TUNEL_PROXY:-}" ]]; then
    PROXY_ARGS=(-x "$TUNEL_PROXY")
  fi
}

cmd_subir() {
  local archivo="${1:-}" temporal="" rc=0
  if [[ -d "$archivo" ]]; then
    necesita tar
    local base padre
    base="$(basename "$(cd "$archivo" && pwd)")"
    padre="$(dirname "$(cd "$archivo" && pwd)")"
    temporal="$(mktemp -d)"
    tar -czf "$temporal/${base}.tar.gz" -C "$padre" "$base"
    archivo="$temporal/${base}.tar.gz"
    echo "[*] Carpeta comprimida con todo su contenido: ${base}.tar.gz"
  fi
  if [[ ! -f "$archivo" ]]; then
    echo "No existe el archivo o carpeta: $archivo" >&2
    exit 1
  fi
  preparar_php
  curl -fsS ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} -X POST \
    -H "X-Token: ${TUNEL_TOKEN}" \
    -F "archivo=@${archivo}" -F "token=${TUNEL_TOKEN}" \
    "${TUNEL_URL}?i=1" || rc=$?
  echo
  if [[ -n "$temporal" ]]; then
    rm -rf "$temporal"
  fi
  return "$rc"
}

cmd_descargar() {
  local nombre="${1:-}" salida="${2:-}"
  [[ -z "$nombre" ]] && uso
  [[ -z "$salida" ]] && salida="$(basename "$nombre")"
  preparar_php
  curl -fL --retry 3 ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} \
    -H "X-Token: ${TUNEL_TOKEN}" -G \
    --data-urlencode "f=${nombre}" --data-urlencode "i=1" \
    -o "$salida" "${TUNEL_URL}"
  echo "[+] Guardado en: $salida"
  if [[ "$salida" == *.tar.gz ]]; then
    echo "    Es una carpeta comprimida. Para abrirla: tar -xzf \"$salida\""
  fi
}

cmd_listar() {
  preparar_php
  curl -fsS ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} \
    -H "X-Token: ${TUNEL_TOKEN}" -G \
    --data-urlencode "lista=1" --data-urlencode "i=1" "${TUNEL_URL}"
  echo
}

cmd_borrar() {
  local nombre="${1:-}"
  [[ -z "$nombre" ]] && uso
  preparar_php
  curl -fsS ${PROXY_ARGS[@]+"${PROXY_ARGS[@]}"} \
    -H "X-Token: ${TUNEL_TOKEN}" -G \
    --data-urlencode "borrar=${nombre}" --data-urlencode "i=1" "${TUNEL_URL}"
  echo
}

# -------------------------------------------------------------------- main
[[ $# -lt 1 ]] && uso

case "$1" in
  instalar) cmd_instalar; exit 0 ;;
  cert)     shift; cmd_cert "$@"; exit 0 ;;
  confiar)  cmd_confiar; exit 0 ;;
  config)     shift; cmd_config "$@"; exit 0 ;;
  subir)      shift; cmd_subir "$@"; exit 0 ;;
  descargar)  shift; cmd_descargar "$@"; exit 0 ;;
  listar)     cmd_listar; exit 0 ;;
  borrar)     shift; cmd_borrar "$@"; exit 0 ;;
esac

[[ $# -lt 4 ]] && uso

MODO="$1"
PUERTO_LOCAL="$2"
DEST_HOST="$3"
DEST_PORT="$4"

case "$MODO" in
  directo)
    necesita socat
    echo "[*] 0.0.0.0:${PUERTO_LOCAL} -> ${DEST_HOST}:${DEST_PORT}"
    exec socat -d TCP-LISTEN:"${PUERTO_LOCAL}",fork,reuseaddr \
               TCP:"${DEST_HOST}":"${DEST_PORT}"
    ;;

  proxy)
    necesita socat
    PROXY_HOST="${5:-}"; PROXY_PORT="${6:-}"
    [[ -z "$PROXY_HOST" || -z "$PROXY_PORT" ]] && uso
    echo "[*] 0.0.0.0:${PUERTO_LOCAL} -> proxy ${PROXY_HOST}:${PROXY_PORT} -> ${DEST_HOST}:${DEST_PORT}"
    exec socat -d TCP-LISTEN:"${PUERTO_LOCAL}",fork,reuseaddr \
               PROXY:"${PROXY_HOST}":"${DEST_HOST}":"${DEST_PORT}",proxyport="${PROXY_PORT}"
    ;;

  ssh)
    necesita ssh
    SSH_DESTINO="${5:-}"
    [[ -z "$SSH_DESTINO" ]] && uso
    echo "[*] localhost:${PUERTO_LOCAL} -> ${SSH_DESTINO} -> ${DEST_HOST}:${DEST_PORT}"
    exec ssh -N -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes \
             -L "${PUERTO_LOCAL}:${DEST_HOST}:${DEST_PORT}" "${SSH_DESTINO}"
    ;;

  ssl|vpn)
    necesita socat
    if [[ "$MODO" == "ssl" && -n "${5:-}" && -n "${6:-}" ]]; then
      CERT="$5"; KEY="$6"
    else
      asegurar_cert
      CERT="$CERTS/server.pem"; KEY="$CERTS/server.key"
    fi
    echo "[*] TLS 0.0.0.0:${PUERTO_LOCAL} -> ${DEST_HOST}:${DEST_PORT}"
    if [[ "$MODO" == "vpn" ]]; then
      for ip in "${IPS_DEFECTO[@]}"; do echo "    https://${ip}:${PUERTO_LOCAL}"; done
    fi
    exec socat -d OPENSSL-LISTEN:"${PUERTO_LOCAL}",cert="${CERT}",key="${KEY}",verify=0,fork,reuseaddr \
               TCP:"${DEST_HOST}":"${DEST_PORT}"
    ;;

  ssl-out)
    necesita socat
    VERIFICAR=1
    [[ "${INSEGURO:-0}" == "1" ]] && VERIFICAR=0
    echo "[*] 0.0.0.0:${PUERTO_LOCAL} -> TLS ${DEST_HOST}:${DEST_PORT} (verify=${VERIFICAR})"
    exec socat -d TCP-LISTEN:"${PUERTO_LOCAL}",fork,reuseaddr \
               OPENSSL:"${DEST_HOST}":"${DEST_PORT}",verify="${VERIFICAR}",commonname="${DEST_HOST}"
    ;;

  *) uso ;;
esac
