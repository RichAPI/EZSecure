"""
EZSecure local network scanner.

Run this on a computer that is connected to the Wi-Fi you want to check:
    python3 local_scanner.py

It looks at YOUR network (the one this computer is on), not a remote server.
Only scan networks you own or have permission to scan.
"""
import ipaddress
import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

from flask import Flask, jsonify
from flask_cors import CORS

from network_monitor import RISKY_PORTS, monitor_network

PORT = 5001
TIMEOUT = 0.4  # seconds per connection attempt

app = Flask(__name__)
CORS(app)


def get_local_ip():
    """This computer's address on the local network (no data is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


def get_network(local_ip):
    """This computer's network, using the real subnet mask (never wider than /22 = 1022 hosts)."""
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.address == local_ip and a.netmask:
                    net = ipaddress.ip_network(f"{local_ip}/{a.netmask}", strict=False)
                    if net.prefixlen >= 22:
                        return net
    except Exception:
        pass
    return ipaddress.ip_network(f"{local_ip}/24", strict=False)


def get_gateway():
    """The router's address, or None if it can't be found."""
    try:
        system = platform.system()
        if system == "Darwin":
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3).stdout
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
        elif system == "Linux":
            out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=3).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        else:
            out = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=3).stdout
            m = re.search(r"Default Gateway[ .]*:\s*(\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except Exception:
        return None


def port_open(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT):
            return True
    except Exception:
        return False


def parse_arp(text):
    """Turn `arp -a` output into {ip: mac}, skipping incomplete and multicast rows."""
    devices = {}
    pattern = r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})"
    for line in text.splitlines():
        m = re.search(pattern, line)
        if not m:
            continue
        # macOS prints short pieces like "1:0:5e"; pad each piece to two digits.
        mac = ":".join(part.zfill(2) for part in re.split(r"[:-]", m.group(2).lower()))
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e"):
            continue
        devices[m.group(1)] = mac
    return devices


def discover_devices(local_ip, network, gateway=None):
    """Find devices on this computer's network."""
    hosts = [str(h) for h in network.hosts() if str(h) != local_ip]
    if gateway and gateway not in hosts and gateway != local_ip and ipaddress.ip_address(gateway).is_private:
        hosts.append(gateway)  # always try the router, even if it is outside the subnet
    # A quick connection attempt makes each live device show up in the ARP table.
    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(lambda ip: port_open(ip, 80), hosts))
    try:
        arp_text = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        arp_text = ""
    found = parse_arp(arp_text)
    return {ip: mac for ip, mac in found.items() if ip in set(hosts)}


def scan_risky_ports(ips):
    """Return {ip: [risky ports that are open]} for the given devices."""
    jobs = [(ip, p) for ip in ips for p in RISKY_PORTS]
    with ThreadPoolExecutor(max_workers=64) as pool:
        results = list(pool.map(lambda j: port_open(*j), jobs))
    open_ports = {}
    for (ip, port), is_open in zip(jobs, results):
        if is_open:
            open_ports.setdefault(ip, []).append(port)
    return open_ports


def build_report(local_ip, gateway, devices, open_ports, own_issues, network=None):
    issues = list(own_issues)
    for ip in sorted(open_ports, key=lambda x: tuple(int(p) for p in x.split("."))):
        who = "router" if ip == gateway else "device"
        for port in sorted(open_ports[ip]):
            issues.append(f"Possible risk: {who} {ip} has port {port} open ({RISKY_PORTS[port]})")

    device_list = [
        {"ip": ip, "mac": mac, "gateway": ip == gateway, "risky_ports": sorted(open_ports.get(ip, []))}
        for ip, mac in sorted(devices.items(), key=lambda kv: tuple(int(p) for p in kv[0].split(".")))
    ]
    status = "warning" if issues else "safe"
    message = f"{len(issues)} possible risk(s) found" if issues else "No risky connections or open ports found"
    return {
        "status": status,
        "message": message,
        "issues": issues,
        "total": len(issues),
        "devices": device_list,
        "network": str(network or ipaddress.ip_network(f"{local_ip}/24", strict=False)),
        "scanned_from": socket.gethostname(),
    }


@app.route("/health")
def health():
    return jsonify({"ok": True})


@app.route("/network-scan")
def network_scan():
    try:
        local_ip = get_local_ip()
        if not local_ip or not ipaddress.ip_address(local_ip).is_private:
            return jsonify({"status": "error", "message": "This computer is not on a private Wi-Fi or home network.", "issues": [], "total": 0, "devices": []})
        gateway = get_gateway()
        network = get_network(local_ip)
        devices = discover_devices(local_ip, network, gateway)
        open_ports = scan_risky_ports(list(devices))
        return jsonify(build_report(local_ip, gateway, devices, open_ports, monitor_network(), network))
    except Exception as e:
        return jsonify({"status": "error", "message": str(e), "issues": [], "total": 0, "devices": []})


if __name__ == "__main__":
    ip = get_local_ip() or "your-computer-ip"
    print("\nEZSecure local scanner is running.")
    print(f"  On this computer, use:  http://localhost:{PORT}")
    print(f"  On your phone, use:     http://{ip}:{PORT}")
    print("Only scan networks you own or have permission to scan.\n")
    app.run(host="0.0.0.0", port=PORT, debug=False)
