# DVWA SQLi Scanner

Script en Python que automatiza el envío de payloads de SQL Injection
contra DVWA (niveles Low y Medium), analiza las respuestas con una
heurística simple y genera un log con los resultados.

No pretende sustituir herramientas profesionales como **sqlmap**; es una
implementación propia y didáctica para demostrar cómo se automatiza la
detección de inyección SQL: login con manejo de token CSRF, cambio
programático de nivel de seguridad, envío de payloads y análisis de
respuesta.

## Requisitos

- Python 3.10+
- DVWA corriendo localmente (ver instrucciones en el README principal del
  proyecto de auditoría)

## Instalación

```bash
pip install -r requirements.txt
```

## Uso

```bash
python3 dvwa_sqli_scanner.py --url http://localhost --user admin --password password
```

### Opciones

| Opción       | Descripción                                      | Por defecto              |
|--------------|---------------------------------------------------|----------------------------|
| `--url`      | URL base de la instancia de DVWA                  | `http://localhost`        |
| `--user`     | Usuario de DVWA                                    | `admin`                   |
| `--password` | Contraseña de DVWA                                 | `password`                |
| `--levels`   | Niveles a probar (`low`, `medium`, `high`)         | `low medium`               |
| `--output`   | Ruta del log de salida                             | `logs/sqli_scan_log.txt`  |

## Detalle técnico: GET vs POST según el nivel

DVWA no es consistente entre niveles de seguridad en cómo envía el
parámetro `id`: en **Low** y **High** el formulario usa `method="GET"`
(por eso el payload aparece en la URL del navegador), pero en **Medium**
el mismo formulario usa `method="POST"` (la URL se queda limpia con un
`#` al final). El script ya tiene esto en cuenta y elige automáticamente
el verbo HTTP correcto según el nivel que se esté probando.

## Cómo decide si un payload "funcionó"

La función `detectar_exito()` clasifica cada respuesta en tres categorías,
no en un simple sí/no:

1. **VULNERABLE (extracción real de datos)**: aparecen múltiples filas
   cuando se esperaba solo una, o se detecta un hash MD5 en la respuesta
   (filtración de la columna `password`). Esto demuestra que la inyección
   alteró la lógica de la consulta y extrajo información real.
2. **Fuga parcial (sin extracción)**: el servidor devuelve un error de
   sintaxis SQL visible, pero sin que se filtren datos adicionales. Esto es
   un hallazgo real (fuga de información de error: revela el motor de base
   de datos y confirma que el dato llega sin sanear a una query), pero NO
   equivale a una inyección exitosa con impacto de extracción.
3. **Bloqueado**: no hay ninguna señal de lo anterior.

Esta distinción es importante: una primera versión de este script
clasificaba cualquier error de sintaxis como "éxito", lo cual sobreestimaba
el impacto real (por ejemplo, marcaba `1; DROP TABLE users` como vulnerable
solo porque rompía la sintaxis, cuando en realidad esa instrucción nunca
llegó a ejecutarse). Separar ambas categorías da un resultado más honesto y
es coherente con cómo se reportan estos hallazgos en un pentest real.

Esta heurística sigue siendo deliberadamente simple y tiene limitaciones
conocidas (por ejemplo, no detecta inyecciones ciegas/blind sin diferencia
visible en la respuesta). Esa limitación se documenta aquí a propósito,
porque entender los límites de una herramienta es tan importante como
construirla.

## Uso responsable

Únicamente contra instancias de DVWA propias y desplegadas localmente con
fines educativos.
