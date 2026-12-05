# SVP — Sistema Virtual de Puertos

Herramienta web de **escaneo de puertos, extracción de banners y auditoría básica de red** desarrollada en **Python + Flask**, con persistencia local en **SQLite** y exportación de reportes en **PDF**.

---

## Características

- **Escaneo de puertos TCP** sobre IPs individuales o rangos de red.
- **Banner Grabbing** para identificar servicios expuestos en puertos abiertos.
- **Detección básica de vulnerabilidades conocidas** asociadas a puertos críticos (FTP, Telnet, SMB, RDP).
- **Historial persistente en SQLite** (`database.db` se genera automáticamente en el primer arranque).
- **Exportación de reportes en PDF** con ReportLab.

---

## Instalación y Uso

```bash
git clone https://github.com/A-Graterol/SVP.git
cd SVP
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Luego abre `http://localhost:5001` en tu navegador.

---

## Stack Tecnológico

- **Backend:** Python 3, Flask, `socket`, `threading`, `ipaddress`
- **Base de datos:** SQLite (`sqlite3`, auto-inicializada en `init_db()`)
- **Reportes:** ReportLab (`PDF`)
- **Frontend:** HTML5, CSS3, JavaScript (`templates/`, `static/`)

---

## Roadmap de Mejoras

- [ ] Migrar el escaneo de puertos a `asyncio` para mayor velocidad y menor uso de hilos.
- [ ] Exportación adicional de resultados en formato JSON y CSV.
- [ ] Validación estricta de rangos CIDR y límite de concurrencia configurable por `.env`.
- [ ] Contenerización con `Dockerfile` y `docker-compose.yml`.

---

## Licencia

MIT
