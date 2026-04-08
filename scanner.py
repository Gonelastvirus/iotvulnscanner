import nmap
import requests
import socket
import re
import time
from datetime import datetime


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def get_local_network():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24", ip
    except Exception:
        return "192.168.1.0/24", "unknown"


def scan_network(network_range):
    nm = nmap.PortScanner()
    nm.scan(hosts=network_range, arguments="-sn -T4 --host-timeout 10s")
    devices = []
    for host in nm.all_hosts():
        info = nm[host]
        mac = ""
        vendor = "Unknown"
        if "addresses" in info:
            mac = info["addresses"].get("mac", "")
        if "vendor" in info and mac:
            vendor = info["vendor"].get(mac, "Unknown")
        hostname = ""
        if "hostnames" in info and info["hostnames"]:
            hostname = info["hostnames"][0].get("name", "")
        devices.append({
            "ip": host,
            "mac": mac,
            "vendor": vendor,
            "hostname": hostname,
            "status": info.state(),
            "open_ports": [],
            "vulnerabilities": []
        })
    return devices


def scan_ports(ip):
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=ip, arguments="-sV -T4 --top-ports 100 --host-timeout 15s")
        ports = []
        if ip in nm.all_hosts():
            host_info = nm[ip]
            for proto in host_info.all_protocols():
                port_list = host_info[proto].keys()
                for port in port_list:
                    port_info = host_info[proto][port]
                    if port_info["state"] == "open":
                        ports.append({
                            "port": port,
                            "protocol": proto,
                            "service": port_info.get("name", "unknown"),
                            "version": port_info.get("version", ""),
                            "product": port_info.get("product", "")
                        })
        return ports
    except Exception:
        return []


def lookup_vendor_cves(vendor, max_results=5):
    if not vendor or vendor == "Unknown":
        return []
    try:
        clean_vendor = re.sub(r"[^\w\s]", "", vendor).strip().split()[0] if vendor.strip() else ""
        if not clean_vendor or len(clean_vendor) < 3:
            return []
        params = {
            "keywordSearch": clean_vendor,
            "resultsPerPage": max_results,
            "startIndex": 0
        }
        resp = requests.get(NVD_API_URL, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            cves = []
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                descriptions = cve.get("descriptions", [])
                desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description available")
                metrics = cve.get("metrics", {})
                severity = "UNKNOWN"
                score = None
                if "cvssMetricV31" in metrics:
                    cvss = metrics["cvssMetricV31"][0]
                    severity = cvss.get("cvssData", {}).get("baseSeverity", "UNKNOWN")
                    score = cvss.get("cvssData", {}).get("baseScore")
                elif "cvssMetricV2" in metrics:
                    cvss = metrics["cvssMetricV2"][0]
                    severity = cvss.get("baseSeverity", "UNKNOWN")
                    score = cvss.get("cvssData", {}).get("baseScore")
                published = cve.get("published", "")[:10]
                cves.append({
                    "id": cve_id,
                    "description": desc[:300] + ("..." if len(desc) > 300 else ""),
                    "severity": severity,
                    "score": score,
                    "published": published
                })
            time.sleep(0.6)
            return cves
        return []
    except Exception:
        return []


def get_recommendations(device):
    recs = []
    vendor = device.get("vendor", "Unknown")
    ports = device.get("open_ports", [])
    vulns = device.get("vulnerabilities", [])

    port_numbers = [p["port"] for p in ports]

    if 23 in port_numbers:
        recs.append("Disable Telnet (port 23) — it transmits data in plaintext. Use SSH instead.")
    if 21 in port_numbers:
        recs.append("Disable FTP (port 21) if not needed — use SFTP for secure file transfers.")
    if 80 in port_numbers and 443 not in port_numbers:
        recs.append("Enable HTTPS — the device web interface is only accessible over HTTP (unencrypted).")
    if not device.get("mac"):
        recs.append("MAC address could not be detected — ensure the device is on the same subnet.")
    if vendor == "Unknown":
        recs.append("Device vendor could not be identified. Consider checking the device manually.")
    if vulns:
        high_sev = [v for v in vulns if v.get("severity") in ("HIGH", "CRITICAL")]
        if high_sev:
            recs.append(f"Found {len(high_sev)} HIGH/CRITICAL CVE(s) — update the device firmware immediately.")
        recs.append("Check for firmware updates from the manufacturer and apply them.")
        recs.append("Change default credentials if you haven't already.")
    if not recs:
        recs.append("No immediate issues found. Keep firmware up to date and change default passwords.")

    return recs


def run_full_scan(network_range=None, scan_ports_flag=True):
    if not network_range:
        network_range, local_ip = get_local_network()
    else:
        _, local_ip = get_local_network()

    result = {
        "network": network_range,
        "local_ip": local_ip,
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "devices": [],
        "summary": {}
    }

    devices = scan_network(network_range)

    for device in devices:
        if scan_ports_flag:
            device["open_ports"] = scan_ports(device["ip"])
        device["vulnerabilities"] = lookup_vendor_cves(device["vendor"])
        device["recommendations"] = get_recommendations(device)

    result["devices"] = devices
    total = len(devices)
    vuln_count = sum(1 for d in devices if d["vulnerabilities"])
    high_risk = sum(1 for d in devices for v in d.get("vulnerabilities", []) if v.get("severity") in ("HIGH", "CRITICAL"))

    result["summary"] = {
        "total_devices": total,
        "vulnerable_devices": vuln_count,
        "high_risk_cves": high_risk,
        "clean_devices": total - vuln_count
    }
    return result
