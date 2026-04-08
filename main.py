import os
import threading
from datetime import datetime
from flask import Flask, render_template, request, jsonify, Response
from scanner import run_full_scan, get_local_network

app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "iot-scanner-secret-key")

scan_status = {
    "running": False,
    "progress": 0,
    "message": "",
    "result": None,
    "error": None
}


def do_scan(network_range, scan_ports_flag):
    global scan_status
    scan_status["running"] = True
    scan_status["progress"] = 5
    scan_status["message"] = "Discovering devices on network..."
    scan_status["error"] = None
    scan_status["result"] = None

    try:
        scan_status["progress"] = 20
        scan_status["message"] = "Scanning network for IoT devices..."
        result = run_full_scan(network_range, scan_ports_flag)
        scan_status["progress"] = 90
        scan_status["message"] = "Generating report..."
        scan_status["result"] = result
        scan_status["progress"] = 100
        scan_status["message"] = "Scan complete!"
    except Exception as e:
        scan_status["error"] = str(e)
        scan_status["message"] = f"Error: {str(e)}"
    finally:
        scan_status["running"] = False


@app.route("/")
def index():
    default_network, local_ip = get_local_network()
    return render_template("index.html", default_network=default_network, local_ip=local_ip)


@app.route("/docs")
def docs():
    return render_template("docs.html")


@app.route("/scan", methods=["POST"])
def start_scan():
    global scan_status
    if scan_status["running"]:
        return jsonify({"error": "A scan is already running"}), 409

    data = request.get_json()
    network_range = data.get("network_range", "").strip() or None
    scan_ports_flag = data.get("scan_ports", True)

    scan_status = {
        "running": True,
        "progress": 0,
        "message": "Starting scan...",
        "result": None,
        "error": None
    }

    t = threading.Thread(target=do_scan, args=(network_range, scan_ports_flag))
    t.daemon = True
    t.start()

    return jsonify({"status": "started"})


@app.route("/status")
def get_status():
    return jsonify({
        "running": scan_status["running"],
        "progress": scan_status["progress"],
        "message": scan_status["message"],
        "has_result": scan_status["result"] is not None,
        "error": scan_status["error"]
    })


@app.route("/results")
def get_results():
    if scan_status["result"] is None:
        return jsonify({"error": "No results available"}), 404
    return jsonify(scan_status["result"])


@app.route("/report")
def download_report():
    if scan_status["result"] is None:
        return "No scan results available", 404

    result = scan_status["result"]
    lines = []
    lines.append("# IoT Device Vulnerability Scan Report")
    lines.append(f"\n**Scan Time:** {result['scan_time']}")
    lines.append(f"**Network:** {result['network']}")
    lines.append(f"**Local IP:** {result['local_ip']}")
    lines.append("\n## Summary")
    s = result["summary"]
    lines.append(f"- Total Devices Found: {s['total_devices']}")
    lines.append(f"- Devices with Vulnerabilities: {s['vulnerable_devices']}")
    lines.append(f"- High/Critical CVEs: {s['high_risk_cves']}")
    lines.append(f"- Clean Devices: {s['clean_devices']}")

    lines.append("\n## Devices")
    for i, device in enumerate(result["devices"], 1):
        lines.append(f"\n### {i}. {device['ip']} — {device['vendor']}")
        if device.get("hostname"):
            lines.append(f"- Hostname: {device['hostname']}")
        lines.append(f"- MAC: {device['mac'] or 'N/A'}")
        lines.append(f"- Status: {device['status']}")

        if device.get("open_ports"):
            lines.append("\n**Open Ports:**")
            for p in device["open_ports"]:
                lines.append(f"  - {p['port']}/{p['protocol']} — {p['service']} {p.get('product', '')} {p.get('version', '')}")

        if device.get("vulnerabilities"):
            lines.append("\n**CVEs Found:**")
            for v in device["vulnerabilities"]:
                lines.append(f"  - [{v['id']}] ({v['severity']}, Score: {v.get('score', 'N/A')}) — {v['description']}")
        else:
            lines.append("\n**CVEs:** None found")

        if device.get("recommendations"):
            lines.append("\n**Recommendations:**")
            for r in device["recommendations"]:
                lines.append(f"  - {r}")

    report_text = "\n".join(lines)
    return Response(
        report_text,
        mimetype="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=iot-scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}.md"}
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
