import csv
import io
import ipaddress
import os
import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from flask import Flask, Response, jsonify, render_template, request, send_from_directory
from reportlab.pdfgen import canvas
from werkzeug.utils import secure_filename

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

COMMON_PORTS = {
    20: "FTP - Transferencia de archivos (Datos)",
    21: "FTP - Transferencia de archivos (Control)",
    22: "SSH - Acceso remoto seguro",
    23: "Telnet - Acceso remoto no seguro",
    25: "SMTP - Correo electrónico",
    53: "DNS - Resolución de nombres",
    80: "HTTP - Navegación web",
    110: "POP3 - Recuperación de correo",
    143: "IMAP - Acceso a correo",
    443: "HTTPS - Navegación web segura",
    445: "SMB - Compartición de archivos Windows",
    3306: "MySQL - Base de datos",
    3389: "RDP - Escritorio remoto Windows",
    5432: "PostgreSQL - Base de datos",
    5900: "VNC - Escritorio remoto",
    6379: "Redis - Caché en memoria",
    8080: "HTTP Alt - Servidor web alternativo",
    8291: "MikroTik Winbox - Administración RouterOS",
    8728: "MikroTik API - API RouterOS",
    27017: "MongoDB - Base de datos NoSQL",
}

VULNERABILITIES = {
    21: ["FTP en texto plano", "Revisar acceso anónimo / fuerza bruta"],
    23: ["Telnet sin cifrado", "Credenciales expuestas en red"],
    445: ["MS17-010 / SMBv1", "Riesgo de propagación lateral (EternalBlue)"],
    3389: ["CVE-2019-0708 (BlueKeep)", "Exposición directa de RDP a fuerza bruta"],
    5900: ["VNC expuesto", "Verificar cifrado y contraseña robusta"],
    6379: ["Redis sin autenticación", "Posible ejecución remota si no está protegido"],
    8291: ["Winbox expuesto", "Limitar acceso por lista de IPs confiables en firewall"],
    27017: ["MongoDB expuesto", "Confirmar autenticación habilitada y bind local"],
}

SCAN_PROFILES = {
    "critical": [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8291, 27017],
    "mikrotik": [21, 22, 23, 53, 80, 443, 1723, 8291, 8728, 8729],
    "web": [80, 443, 3000, 5000, 5001, 8000, 8080, 8443, 9000],
    "databases": [1433, 3306, 5432, 6379, 9200, 27017],
}

last_scan_data = {}


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        """CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            port INTEGER,
            banner TEXT,
            description TEXT,
            vulnerabilities TEXT,
            timestamp TEXT
        )"""
    )
    conn.commit()
    conn.close()


def save_scan_to_db(ip, open_ports, banners, descriptions, vulns):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for port in open_ports:
        banner = banners.get(port, "")
        desc = descriptions.get(port, "Desconocido")
        vuln_list = vulns.get(str(port), [])
        vuln_str = ", ".join(vuln_list) if vuln_list else "Ninguna"
        c.execute(
            "INSERT INTO scans (ip, port, banner, description, vulnerabilities, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
            (ip, port, banner, desc, vuln_str, timestamp),
        )
    conn.commit()
    conn.close()


def get_all_scans():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM scans ORDER BY id DESC")
    rows = c.fetchall()
    conn.close()
    return rows


def delete_scan(scan_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()


def is_valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def grab_banner(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.0)
            sock.connect((ip, port))
            if port in (80, 8080):
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner[:160] if banner else "Sin banner"
    except Exception:
        return "No disponible"


def scan_single_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.8)
            if sock.connect_ex((ip, port)) == 0:
                return port, grab_banner(ip, port)
    except Exception:
        pass
    return None


def run_port_scan(ip, ports):
    found_ports = []
    banners = {}
    workers = min(100, max(1, len(ports)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(scan_single_port, ip, port) for port in ports]
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                port, banner = res
                found_ports.append(port)
                banners[port] = banner
    found_ports.sort()
    return found_ports, banners


def calculate_risk(open_ports):
    vuln_hits = sum(1 for p in open_ports if p in VULNERABILITIES)
    if vuln_hits >= 3 or 445 in open_ports or 23 in open_ports:
        return {"level": "Crítico" if vuln_hits >= 3 else "Alto", "vuln_hits": vuln_hits}
    if vuln_hits >= 1 or len(open_ports) >= 8:
        return {"level": "Medio", "vuln_hits": vuln_hits}
    return {"level": "Bajo", "vuln_hits": vuln_hits}


def generate_pdf(data):
    safe_ip = str(data.get("ip", "scan")).replace(".", "_").replace(":", "_")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = secure_filename(f"svp_report_{safe_ip}_{stamp}.pdf")
    filepath = os.path.join(REPORTS_DIR, filename)

    c = canvas.Canvas(filepath)
    logo_path = os.path.join(BASE_DIR, "logo.png")
    if os.path.exists(logo_path):
        try:
            c.drawImage(logo_path, 50, 775, width=48, height=48)
        except Exception:
            pass

    c.setFont("Helvetica-Bold", 16)
    c.drawString(110, 800, "SVP - Reporte de Auditoría de Puertos")
    c.setFont("Helvetica", 11)
    c.drawString(110, 780, f"Host analizado: {data.get('ip', '-')}")
    c.drawString(50, 752, f"Puertos abiertos: {data.get('total_open', 0)}  |  Riesgo: {data.get('risk', {}).get('level', 'Bajo')}  |  Duración: {data.get('duration', '-')}")

    y = 718
    for port in data.get("open_ports", []):
        banner = data.get("banners", {}).get(str(port)) or data.get("banners", {}).get(port, "")
        desc = data.get("port_descriptions", {}).get(str(port)) or data.get("port_descriptions", {}).get(port, "Servicio desconocido")
        vulns = data.get("vulnerabilities", {}).get(str(port), [])
        c.setFont("Helvetica-Bold", 11)
        c.drawString(50, y, f"Puerto {port} — {desc}")
        c.setFont("Helvetica", 9.5)
        c.drawString(58, y - 14, f"Banner: {banner}")
        if vulns:
            c.drawString(58, y - 28, f"Alertas: {', '.join(vulns)}")
            y -= 48
        else:
            y -= 36
        if y < 60:
            c.showPage()
            y = 760

    c.save()
    return filename


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    data = request.json or {}
    ip = (data.get("ip") or "").strip()
    profile = data.get("profile", "custom")

    if not is_valid_ip(ip):
        return jsonify({"error": "Dirección IP inválida."}), 400

    if profile in SCAN_PROFILES:
        ports = SCAN_PROFILES[profile]
    else:
        try:
            start_port = int(data.get("start_port"))
            end_port = int(data.get("end_port"))
        except (TypeError, ValueError):
            return jsonify({"error": "Rango de puertos inválido."}), 400

        if not (1 <= start_port <= 65535 and start_port <= end_port <= 65535):
            return jsonify({"error": "Rango de puertos inválido (1-65535)."}), 400
        if (end_port - start_port) > 10000:
            return jsonify({"error": "Por estabilidad, el rango personalizado máximo por escaneo es de 10,000 puertos."}), 400
        ports = list(range(start_port, end_port + 1))

    start_time = datetime.now()
    open_ports, banner_data = run_port_scan(ip, ports)
    duration = str(datetime.now() - start_time).split(".")[0]

    vulns_map = {str(p): VULNERABILITIES.get(p, []) for p in open_ports}
    risk = calculate_risk(open_ports)

    results = {
        "ip": ip,
        "profile": profile,
        "scanned_count": len(ports),
        "open_ports": open_ports,
        "banners": banner_data,
        "duration": duration,
        "total_open": len(open_ports),
        "risk": risk,
        "port_descriptions": {str(p): COMMON_PORTS.get(p, "Servicio no catalogado") for p in open_ports},
        "vulnerabilities": vulns_map,
    }

    save_scan_to_db(ip, open_ports, banner_data, COMMON_PORTS, vulns_map)

    global last_scan_data
    last_scan_data = results
    return jsonify(results)


@app.route("/results", methods=["GET"])
def get_results():
    if not last_scan_data:
        return jsonify({"error": "No hay resultados disponibles. Realiza un escaneo primero."}), 400
    return jsonify(last_scan_data)


@app.route("/export/pdf", methods=["POST"])
def export_pdf():
    data = request.json or last_scan_data
    if not data:
        return jsonify({"error": "No hay datos para exportar."}), 400
    filename = generate_pdf(data)
    return jsonify({"file": filename})


@app.route("/export/json", methods=["GET"])
def export_json():
    if not last_scan_data:
        return jsonify({"error": "No hay resultados disponibles."}), 400
    return Response(
        jsonify(last_scan_data).get_data(as_text=True),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=svp_scan.json"},
    )


@app.route("/export/csv", methods=["GET"])
def export_csv():
    if not last_scan_data:
        return jsonify({"error": "No hay resultados disponibles."}), 400
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["IP", "Puerto", "Servicio", "Banner", "Alertas"])
    for p in last_scan_data.get("open_ports", []):
        writer.writerow([
            last_scan_data.get("ip", ""),
            p,
            last_scan_data.get("port_descriptions", {}).get(str(p), ""),
            last_scan_data.get("banners", {}).get(p) or last_scan_data.get("banners", {}).get(str(p), ""),
            " | ".join(last_scan_data.get("vulnerabilities", {}).get(str(p), [])) or "Ninguna",
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=svp_scan.csv"},
    )


@app.route("/download_pdf/<path:filename>", methods=["GET"])
def download_pdf(filename):
    safe_name = secure_filename(os.path.basename(filename))
    if not safe_name:
        return jsonify({"error": "Nombre de archivo inválido."}), 400
    return send_from_directory(REPORTS_DIR, safe_name, as_attachment=True)


@app.route("/historial")
def historial():
    scans = get_all_scans()
    return render_template("historial.html", scans=scans)


@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete(scan_id):
    delete_scan(scan_id)
    return jsonify({"message": "Registro eliminado correctamente."})


if __name__ == "__main__":
    init_db()
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode, port=int(os.getenv("PORT", "5001")))
