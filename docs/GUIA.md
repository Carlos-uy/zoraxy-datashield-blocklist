# Guía completa: Data-Shield Blocklist para Zoraxy

Guía de instalación, configuración y uso de la versión 1.12. Todos los dominios y direcciones de los ejemplos son ficticios (`example.com`, `203.0.113.x`, `198.51.100.x`).

## Índice

1. [Qué hace y cómo funciona](#1-qué-hace-y-cómo-funciona)
2. [Instalación y actualización](#2-instalación-y-actualización)
3. [El archivo `config.yaml`](#3-el-archivo-configyaml)
4. [Referencia de cada opción](#4-referencia-de-cada-opción)
5. [Listas de bloqueo](#5-listas-de-bloqueo)
6. [Detrás de un CDN o proxy (`trusted_proxies`)](#6-detrás-de-un-cdn-o-proxy-trusted_proxies)
7. [Allowlist y bloqueo manual](#7-allowlist-y-bloqueo-manual)
8. [Página de bloqueo](#8-página-de-bloqueo)
9. [Redirección a una página externa (`block_page_url`)](#9-redirección-a-una-página-externa-block_page_url)
10. [Alertas de listas desactualizadas](#10-alertas-de-listas-desactualizadas)
11. [La interfaz web](#11-la-interfaz-web)
12. [Archivos que crea el plugin](#12-archivos-que-crea-el-plugin)
13. [Migración desde `config.json`](#13-migración-desde-configjson)
14. [API de la interfaz](#14-api-de-la-interfaz)
15. [Qué nunca se bloquea y límites de seguridad](#15-qué-nunca-se-bloquea-y-límites-de-seguridad)
16. [Resolución de problemas](#16-resolución-de-problemas)
17. [Compilar y publicar versiones](#17-compilar-y-publicar-versiones)

---

## 1. Qué hace y cómo funciona

El plugin bloquea las conexiones cuya IP aparece en la lista [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) (unas 100 000 IPs) y en las listas extra que configures.

Funciona en modo *Dynamic Capture* de Zoraxy, en dos pasos por cada petición:

1. **`/sniff`**: Zoraxy pregunta al plugin si debe capturar la petición. El plugin averigua la IP real del cliente, la busca en memoria y responde "bloquear" o "dejar pasar". La búsqueda no usa disco ni red.
2. **`/block`**: si se bloquea, Zoraxy envía la petición al plugin, que responde con la página de bloqueo (403) o con una redirección (302) a tu página externa. La petición nunca llega a tus servicios.

Al arrancar, el plugin carga primero las listas guardadas en disco, así que protege desde el primer segundo. En segundo plano descarga las listas y repite la descarga cada `refresh_minutes`.

## 2. Instalación y actualización

**Desde release:** descarga el binario de la release de GitHub, ponlo en la carpeta `plugins/datashield-blocklist/` de Zoraxy y actívalo desde la sección *Plugins*.

**Compilando:**

```bash
CGO_ENABLED=0 go build -o datashield-blocklist .
cp datashield-blocklist /ruta/a/zoraxy/plugins/datashield-blocklist/
```

**Primer arranque:** el plugin crea `config.yaml` con todas las opciones comentadas. Si existía un `config.json` de una versión anterior, sus valores se copian al nuevo archivo (ver [sección 13](#13-migración-desde-configjson)).

**Actualizar desde Zoraxy:** publica primero la release en GitHub y espera unos 2 minutos a que la Action adjunte los binarios. Si pulsas *Update* antes, Zoraxy devuelve un 404.

**Aplicar cambios de configuración:** guarda `config.yaml` y reinicia el plugin (desactivar y activar en Zoraxy).

## 3. El archivo `config.yaml`

Se encuentra en la carpeta del plugin (el directorio de trabajo que Zoraxy le da). Se crea con permisos `600`.

Valores por defecto:

```yaml
blocklist_urls:
  - "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt"
refresh_minutes: 120
min_valid_entries: 1000
trusted_proxies: []
allowlist: []
allowlist_file: ""
manual_blocklist: []
manual_blocklist_file: ""
block_page_file: ""
block_page_url: ""
alert_banner: true
```

Todas las claves son opcionales: la que falte toma su valor por defecto.

Reglas del archivo:

- **Sin claves repetidas:** YAML no las admite. Si pegas un ejemplo encima del archivo generado, el plugin informa `mapping key ... already defined`.
- **Claves desconocidas o sintaxis rota:** el plugin arranca con la configuración por defecto, **no sobrescribe tu archivo** y muestra el error en la interfaz y en el log.
- **Entradas inválidas sueltas:** (una URL mal escrita, un CIDR demasiado amplio) se ignoran y se listan como avisos; el resto de la configuración sí se aplica.
- **Comentarios:** se escriben con `#`.

## 4. Referencia de cada opción

| Clave | Tipo | Por defecto | Descripción |
|-------|------|-------------|-------------|
| `blocklist_urls` | lista de URLs | lista Data-Shield | Listas a descargar (http/https). Máximo 20. Vacía = la lista por defecto. |
| `refresh_minutes` | número | `120` | Cada cuántos minutos se descargan. Entre 15 y 10080 (7 días); fuera de ese rango se ajusta. |
| `min_valid_entries` | número | `1000` | Una descarga con menos entradas válidas que esto no reemplaza los datos activos. |
| `trusted_proxies` | lista de IP/CIDR | `[]` | Proxies que pueden indicar la IP real del cliente. |
| `allowlist` | lista de IP/CIDR/nombres | `[]` | Nunca se bloquean. Admite nombres DDNS. |
| `manual_blocklist` | lista de IP/CIDR | `[]` | Siempre se bloquean. |
| `manual_blocklist_file` | ruta | `""` | Archivo de texto con más IPs/CIDR bloqueadas (se suman a `manual_blocklist`). |
| `allowlist_file` | ruta | `""` | Archivo de texto con más entradas de la allowlist (se suman a `allowlist`). |
| `block_page_file` | ruta | `""` | Página HTML propia (relativa a la carpeta del plugin o absoluta). |
| `block_page_url` | URL | `""` | Redirige a los bloqueados a esta URL (302). |
| `alert_banner` | `true`/`false` | `true` | Aviso en la interfaz y en el log cuando una lista queda desactualizada. |

Variable de entorno (se lee del entorno de Zoraxy):

| Variable | Descripción |
|----------|-------------|
| `DATASHIELD_BLOCK_PAGE` | Ruta de una página HTML de bloqueo. Tiene prioridad sobre `block_page_file`. |

## 5. Listas de bloqueo

**Formato:** texto plano, una IP o CIDR por línea. Se aceptan comentarios con `#`. Se admiten IPv4, IPv6 y rangos CIDR.

**Varias listas:** se combinan. Una IP en cualquiera de ellas se bloquea.

```yaml
blocklist_urls:
  - "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt"
  - "https://lists.example.com/extra.txt"
```

**Protecciones:**

- **Aislamiento por lista:** cada URL conserva su última copia buena, su ETag y su error. Que una falle no afecta a las demás.
- **Tamaño mínimo:** una descarga con menos de `min_valid_entries` entradas válidas se descarta y se mantiene la copia anterior. Así una página de error HTML o un archivo vacío no pueden borrar tu protección.
- **Tope de descarga:** 32 MiB por lista.
- **Descargas condicionales:** se usa ETag, así que si la lista no cambió no se vuelve a transferir. El botón *Refresh Lists Now* ignora los ETag y descarga todo.
- **Mirrors:** la lista Data-Shield por defecto tiene espejos oficiales (GitLab, Codeberg y Bitbucket) que se prueban en orden si falla la URL principal.
- **Privacidad:** en logs y errores las URLs se muestran sin parámetros ni credenciales.
- **Rangos peligrosos:** los CIDR más amplios que /8 (IPv4) o /16 (IPv6) se ignoran en cualquier lista, para que una línea como `0.0.0.0/0` no bloquee a todos.

## 6. Detrás de un CDN o proxy (`trusted_proxies`)

Si Zoraxy no ve la IP real del visitante porque hay un proxy delante (CDN, balanceador, túnel), añade las direcciones de ese proxy:

```yaml
trusted_proxies:
  - "198.51.100.0/24"
  - "2001:db8::/32"
```

Solo las peticiones que llegan **desde** esos proxies pueden indicar la IP real. El plugin la toma, por orden, de:

1. `CF-Connecting-IP`
2. `X-Forwarded-For`, recorrido de derecha a izquierda saltando los proxies de confianza
3. `X-Real-IP`

Una petición que llega desde cualquier otra dirección no puede falsificar estas cabeceras. Si los clientes se conectan directamente a Zoraxy, déjalo vacío.

## 7. Allowlist y bloqueo manual

**`allowlist`:** nunca se bloquea, diga lo que diga cualquier lista. Úsala para tu IP, monitores y socios.

```yaml
allowlist:
  - "203.0.113.7"            # una IP
  - "192.0.2.0/24"           # un rango
  - "home.example.com"       # nombre DDNS
```

Los nombres se resuelven al arrancar, al cambiar la configuración y cada 5 minutos. Si una resolución falla, se conservan las direcciones anteriores. La interfaz muestra a qué IPs resuelve cada nombre y si hay errores.

**`manual_blocklist`:** siempre se bloquea, además de las listas.

```yaml
manual_blocklist:
  - "198.51.100.7"
  - "203.0.113.0/24"
```

- Solo IP o CIDR; los nombres no se aceptan aquí.
- La allowlist gana siempre sobre el bloqueo manual y sobre las listas.
- El motivo registrado es `manual` (frente a `list` para las listas descargadas).
- Máximo 10 000 entradas por lista en `config.yaml`.

### Listas en archivos aparte (para listas largas)

Con muchas entradas conviene sacarlas de `config.yaml`:

```yaml
manual_blocklist_file: "manual_blocklist.txt"
allowlist_file: "allowlist.txt"
```

Ejemplo de `manual_blocklist.txt`:

```
# Una IP o CIDR por línea; lo que sigue a # es un comentario
198.51.100.7            # scanner
203.0.113.0/24          # rango abusivo
2001:db8:bad::/48
```

El archivo de la allowlist funciona igual y además admite nombres de host (`home.example.com`).

- **Ruta:** relativa a la carpeta del plugin o absoluta.
- **Se suman a la lista de `config.yaml`:** puedes usar las dos a la vez; las repetidas se ignoran.
- **Recarga automática:** el plugin detecta los cambios en pocos segundos, sin reiniciar. Cambiar la *ruta* en `config.yaml` sí requiere reiniciar.
- **Respaldo:** basta con copiar el archivo.
- **Añadir una IP desde la terminal:**

```bash
echo "198.51.100.9   # scanner" >> manual_blocklist.txt
```

- **Si el archivo no existe:** se crea con un comentario de ayuda (la carpeta debe existir; no se crea).
- **Si desaparece o no se puede leer:** se conservan las últimas entradas válidas (nunca se vacía la lista) y la interfaz muestra el error.
- **Líneas inválidas:** se ignoran y la interfaz indica cuántas y las primeras con su número de línea. Los CIDR demasiado amplios (más que /8 en IPv4 o /16 en IPv6) también se ignoran.
- **Límites:** 8 MiB y 200 000 entradas por archivo.
- **Interfaz:** bajo cada lista aparece la ruta del archivo, el número de entradas, la fecha de carga y los avisos. Las entradas del archivo se muestran en la misma caja que las de `config.yaml` (hasta las primeras 500; para el resto usa *Check an IP*).

## 8. Página de bloqueo

Por defecto, los bloqueados ven una página 403 integrada. Para sustituirla, el orden de prioridad es:

1. `block_page_url` (redirección; ver sección 9)
2. variable de entorno `DATASHIELD_BLOCK_PAGE`
3. `block_page_file` del `config.yaml`
4. un archivo `block.html` junto al binario
5. la página integrada

Requisitos del archivo:

- Extensión `.html` o `.htm`, de como máximo 1 MiB.
- Autocontenido: CSS en línea e imágenes como `data:` URI. Los visitantes bloqueados no pueden cargar otros archivos del plugin.
- Los cambios en el archivo se detectan en pocos segundos, sin reiniciar.
- Si el archivo configurado falta, está vacío, es demasiado grande o no se puede leer, se sirve la página integrada (nunca una respuesta vacía) y el problema aparece en la interfaz y en el log.
- El estado HTTP es siempre `403 Forbidden`.

Marcadores que se sustituyen (con escape HTML):

| Marcador | Contenido |
|----------|-----------|
| `{{IP}}` | IP del visitante bloqueado (`-` si no hay) |
| `{{HOST}}` | Host que intentó visitar |
| `{{TIME}}` | Momento del bloqueo |

En `examples/block.html` hay una página lista para usar (fondo de partículas, escudo animado y los tres marcadores).

## 9. Redirección a una página externa (`block_page_url`)

En lugar de servir la página, el plugin puede enviar al visitante (302) a una página que alojas tú, por ejemplo en PHP:

```yaml
block_page_url: "https://blocked.example.com/datashield_locked/"
```

Parámetros que se añaden a la URL (los que ya tenga se conservan):

| Parámetro | Contenido |
|-----------|-----------|
| `ip` | IP bloqueada |
| `host` | Host que intentó visitar |
| `reason` | `list` (lista descargada) o `manual` (bloqueo manual) |
| `time` | Momento del bloqueo, RFC 3339 en UTC |

Ejemplo de redirección resultante:

```
https://blocked.example.com/datashield_locked/?host=app.example.com&ip=203.0.113.7&reason=list&time=2026-12-24T03%3A28%3A34Z
```

Condiciones de la URL: absoluta, `http` o `https`, con host, sin usuario/contraseña, sin fragmento (`#`) y de hasta 2048 caracteres. Si no cumple, se ignora y se avisa.

Puntos importantes:

- **Los parámetros viajan en la URL y el visitante puede editarlos.** La página debe tratarlos como texto no confiable: validarlos y escaparlos. Si necesita una IP fiable, debe tomarla de la propia petición.
- **Sin bucles:** si la petición ya llega al host de `block_page_url`, el plugin sirve su propia página 403 en vez de redirigir.
- **Sin caché:** la redirección lleva `Cache-Control: no-store`.

La página PHP de ejemplo está en `examples/datashield_locked/index.php`: toma la IP del último `X-Forwarded-For` (ignora el parámetro `ip`), valida `host` y `reason`, muestra una referencia aleatoria y escribe un registro JSON con rotación a 5 MB en el directorio definido por la variable de entorno `DATOS_DIR` (por defecto `/var/data`).

## 10. Alertas de listas desactualizadas

Una lista se considera **desactualizada** cuando no se ha actualizado con éxito durante 24 horas (o tres intervalos de refresco, si es más), o cuando no se ha cargado nunca 30 minutos después del arranque.

Con `alert_banner: true` (por defecto) el plugin muestra un banner en su página y escribe una línea en el log de Zoraxy. Avisa solo cuando cambia el estado: al quedar desactualizada y de nuevo al recuperarse. Con `alert_banner: false` se desactivan ambos.

## 11. La interfaz web

Se abre desde la sección *Plugins* de Zoraxy. Es de solo lectura: para cambiar la configuración se edita `config.yaml`.

| Sección | Qué muestra |
|---------|-------------|
| Tarjetas superiores | Estado, IPs cargadas, bloqueos totales, última actualización |
| *Refresh Lists Now* | Fuerza una descarga completa de todas las listas |
| Banner | Aviso de listas desactualizadas |
| Configuration | Valores activos y los errores o avisos del archivo |
| Blocklists | Cada lista con entradas, fecha, estado y mirror usado |
| Block page | Origen de la página en uso, vista previa y plantilla descargable |
| Alerts | Estado de `alert_banner` |
| Allowlist / Manual blocklist | Entradas de `config.yaml`, resolución de los nombres DDNS y estado de los archivos de listas |
| Check an IP | Consulta sin bloquear nada |
| Recent blocks | Los últimos 100 bloqueos (hora, IP, host, ruta, motivo) |
| Top IPs | IPs más bloqueadas |

**Check an IP:** escribe una dirección y te dice si es privada, si está en la allowlist, en la lista manual o en qué lista descargada, y si sería bloqueada.

**Vista previa de la página:** se abre en un marco aislado con valores de muestra. El botón de plantilla muestra la página integrada para que la copies como `block.html` y la edites.

## 12. Archivos que crea el plugin

Todos junto al binario:

| Archivo | Contenido |
|---------|-----------|
| `config.yaml` | Configuración (permisos 600) |
| `manual_blocklist.txt`, `allowlist.txt` | Listas en archivo (opcionales; el nombre y la ruta los eliges tú) |
| `cache/` | Última copia buena de cada lista descargada |
| `stats.json` | Total de bloqueos, últimos 100 eventos y top 500 de IPs (se guarda como máximo una vez por minuto y al cerrar) |
| `block.html` | Página de bloqueo propia (la creas tú, opcional) |

## 13. Migración desde `config.json`

La versión 1.11 sustituye `config.json` por `config.yaml`.

- Si al arrancar no existe `config.yaml` pero sí `config.json`, los valores se copian una sola vez al nuevo archivo.
- `config.json` no se modifica y no se vuelve a leer. Editarlo después no tiene efecto, y la interfaz sugiere borrarlo.
- Las claves de ntfy (`ntfy_url`, `ntfy_token`, `alert_ntfy`, `alert_title`, `alert_text`, `recover_title`, `recover_text`) se ignoran: el soporte de ntfy se eliminó.
- La clave antigua `blocklist_url` (una sola lista) se convierte en `blocklist_urls`.

## 14. API de la interfaz

Rutas bajo `/ui/api/`. Zoraxy las protege con su autenticación. La única que modifica algo es POST; ninguna cambia la configuración.

| Método y ruta | Función |
|---------------|---------|
| `GET status` | Listas, configuración, estado de los archivos de listas, errores, contadores, bloqueos recientes y top de IPs |
| `POST refresh` | Descarga forzada de todas las listas |
| `GET check-ip?ip=` | Consulta de una IP, sin efectos |
| `GET block-page` | Vista previa de la página en uso; `?default=1` descarga la plantilla integrada |

`status` nunca incluye credenciales.

## 15. Qué nunca se bloquea y límites de seguridad

**Nunca se bloquea:**

- Rangos privados `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` e IPv6 `fc00::/7`
- Loopback, link-local, direcciones sin especificar y CGNAT `100.64.0.0/10`
- Cualquier cosa de tu `allowlist`

**Salvaguardas:**

- Los prefijos más amplios que /8 (IPv4) o /16 (IPv6) se rechazan en todas partes: listas, allowlist, bloqueo manual y proxies de confianza.
- Una lista con pocas entradas no reemplaza a la buena.
- Las cabeceras de IP real solo se aceptan de proxies de confianza.
- Un archivo de configuración roto nunca se sobrescribe.

## 16. Resolución de problemas

| Síntoma | Causa y solución |
|---------|------------------|
| Recuadro rojo "config.yaml cannot be used" | Error de sintaxis, clave desconocida o clave repetida. El mensaje indica la línea. Corrige el archivo y reinicia el plugin. |
| `mapping key "x" already defined` | La clave aparece dos veces. Deja una sola copia de cada. |
| Aviso "Some entries were ignored" | Una entrada es inválida (URL no http/https, CIDR demasiado amplio, nombre en `manual_blocklist`…). El resto sí se aplicó. |
| La interfaz sigue mostrando ntfy o campos editables | Estás ejecutando una versión anterior a la 1.11. Actualiza el binario. |
| Error 404 al actualizar desde Zoraxy | La release aún no tiene binarios. Espera ~2 min tras publicarla. |
| El redirect lleva a un 404 | La URL de `block_page_url` no coincide con la carpeta de tu página (revisa erratas). |
| La página externa no muestra los datos | Debe leer `host` y `reason` (los nombres de parámetro del plugin). Mira el ejemplo PHP. |
| Una IP legítima está bloqueada | Añádela a `allowlist` y reinicia. Con *Check an IP* ves qué lista la incluye. |
| Una lista aparece con error y conserva datos | Es normal: se usa la última copia buena hasta que la descarga vuelva a funcionar. |
| Los cambios en `config.yaml` no se aplican | Hay que reiniciar el plugin (desactivar y activar en Zoraxy). La página de bloqueo propia y los archivos de listas sí se recargan solos. |
| Un archivo de lista muestra `file not found` | La ruta es incorrecta o la carpeta no existe (el plugin crea el archivo, no la carpeta). |
| Un archivo de lista muestra líneas ignoradas | Hay entradas que no son IP/CIDR válidas; la interfaz muestra las primeras con su línea. |
| Todos los bloqueos muestran la IP del proxy | Configura `trusted_proxies` con las direcciones del proxy. |

Dónde mirar: el log del plugin aparece en la salida de Zoraxy, y la interfaz muestra los errores de configuración, de página de bloqueo y de cada lista.

## 17. Compilar y publicar versiones

```bash
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build -o datashield-blocklist .
./datashield-blocklist -introspect     # metadatos del plugin en JSON
```

Para publicar una versión:

1. Sube `VersionMajor/Minor/Patch` en `pluginSpec` (`main.go`).
2. Regenera los archivos de la tienda: `go test -run TestStoreFiles -update-store .` (actualiza `.introspect` e `index.json`).
3. Haz commit y push a `main`.
4. Crea la release en GitHub con un tag nuevo que apunte a ese commit. Un tag ya publicado no se reutiliza.
5. Espera a que la Action adjunte los binarios antes de actualizar en Zoraxy.
