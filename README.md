# MTC.sh + mitmproxy

Proxy de inspección **explícito** (HTTP y HTTPS por CONNECT) basado en el motor oficial
`mitmdump`, con la CA propia de MTC, lista blanca de IP y registros sin datos sensibles.
Mantiene todas las funciones anteriores (túneles, PHP/InfinityFree, certificados).

## Arquitectura

```
iPhone/Android ──(proxy manual 10.7.1.1:8080)──► socat  ──► mitmdump (127.0.0.1:18081) ──► Internet
                                   lista blanca 10.7.0.1/32   solo loopback, complemento mtc_addon.py
```

* El filtro de IP lo aplica `socat` (`range=`) **antes** de que la conexión llegue a mitmproxy.
* mitmproxy usa la CA de MTC (`certs/mitm/mitmproxy-ca.pem` = `ca.key` + `ca.pem`); no crea otra.
* Solo se ve el tráfico de apps/dispositivos configurados para usar el proxy. No es interceptación
  transparente ni captura "todo el teléfono".

## Instalación

```bash
chmod +x MTC.sh
./MTC.sh instalar     # Termux (pkg) o Debian/Ubuntu (apt); crea .venv e instala mitmproxy con pip
./MTC.sh cert         # CA propia + certificado de servicio con SAN 10.7.1.1, 10.7.0.1, 127.0.0.1
./MTC.sh confiar      # exporta la CA pública y explica cómo instalarla
```

Requiere Python >= 3.10. Si `pip` no puede instalar alguna dependencia de mitmproxy en tu
versión de Python/Android, `instalar` termina con error en lugar de fingir que funcionó.

## Configuración (`mtc.conf`, sin secretos)

| Variable | Predeterminado |
|---|---|
| `MTC_VPN_IP` | `10.7.1.1` |
| `MTC_DEVICE_IP` | `10.7.0.1` |
| `MTC_ALLOW_CIDR` | `10.7.0.1/32` (un solo CIDR) |
| `MTC_PROXY_PORT` | `8080` |
| `MTC_BACKEND_HOST` / `PORT` | `127.0.0.1` / `18081` |
| `MTC_SAVE_SESSIONS` | `0` |
| `MTC_LOG_QUERY` | `0` |

Las variables `MTC_*` del entorno tienen prioridad: `MTC_ALLOW_CIDR=10.7.0.0/24 ./MTC.sh mitm`.
`TUNEL_ALLOW_CIDR` (nombre anterior) sigue funcionando. Los datos del PHP siguen en `tunel.conf`
(`./MTC.sh config URL TOKEN`), que está en `.gitignore`.

## Uso

```bash
./MTC.sh mitm              # primer plano, puerto 8080 (Ctrl+C cierra limpio)
./MTC.sh mitm 8080 -d      # segundo plano
./MTC.sh mitm --guardar    # además guarda logs/sesiones/*.mitm (contiene datos privados)
./MTC.sh estado            # procesos, puertos, aceptadas/rechazadas, solicitudes, fallos TLS
./MTC.sh logs              # tráfico (últimas 50 líneas); también: conexiones | eventos | errores | mitmdump
./MTC.sh logs conexiones 100 -f
./MTC.sh detener           # detiene mitm y los túneles iniciados por MTC
./MTC.sh config            # muestra la configuración de mtc.conf
```

Registros en `logs/`: `mtc.log` (socat: IP de origen, aceptadas/rechazadas), `mtc-trafico.log`
(CONN, CONNECT, REQ, RESP, ERROR, TLS_FAIL), `mtc-eventos.log` (inicio/cierre), `mitmdump.log`.
Se guardan métodos, dominios, rutas, códigos, tipos de contenido y nombres de encabezados.
No se guardan cuerpos, cookies, Authorization ni valores de la query. Un token dentro de la
**ruta** de la URL sí quedaría registrado. En `mtc-trafico.log` la IP de origen aparece como
127.0.0.1 (es socat); la IP real está en `mtc.log`.

## Conectar Android

1. `./MTC.sh confiar` y, en el dispositivo, Ajustes > Seguridad > Cifrado y credenciales >
   Instalar certificado CA > `tunel-ca.crt`.
2. Wi-Fi > red actual > Proxy manual: host `10.7.1.1`, puerto `8080`.
3. Limitación: Android 7+ hace que la mayoría de apps ignoren las CA de usuario; los
   navegadores suelen aceptarlas.

## Conectar iPhone

1. Envía `tunel-ca.crt` al iPhone (AirDrop/Archivos), ábrelo e instala el perfil
   (Ajustes > General > VPN y gestión de dispositivos).
2. Actívalo en Ajustes > General > Información > Ajustes de confianza de certificados.
3. Wi-Fi > (i) de la red > Configurar proxy > Manual: servidor `10.7.1.1`, puerto `8080`.
   MTC no instala nada automáticamente en iOS.
4. Con el proxy ya activo, `http://mitm.it` entrega la misma CA pública.

## Límites de confianza y certificate pinning

Instalar la CA solo permite descifrar apps que confían en CA instaladas por el usuario. Las
apps con certificate pinning rechazarán la conexión; MTC no lo elude y el fallo queda como
`TLS_FAIL` en `mtc-trafico.log`. No se desactiva la validación TLS hacia los servidores
(`ssl_insecure` queda en su valor predeterminado, falso).

## Seguridad

Sin root, sin tocar reglas de red del sistema, backend de mitmproxy solo en loopback,
`ca.key`/`server.key` con permisos 600 y fuera de Git, sin procesos duplicados, cierre limpio
con SIGINT/SIGTERM. Nunca compartas `certs/ca.key`; `certs/mitm/mitmproxy-ca.pem` también
contiene la llave.
