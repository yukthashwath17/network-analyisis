"""Flask entry point and JSON APIs for NetAssist."""

import threading
import time
from collections import Counter, deque
from datetime import datetime
from typing import Any, Dict

from flask import Flask, jsonify, render_template, request

import network_utils
from network_utils import DiagnosticError


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024

_activity = deque(maxlen=50)
_activity_lock = threading.Lock()
_module_counts = Counter()
_success_count = 0


def _record_activity(module: str, target: str, ok: bool, message: str, duration_ms: Any) -> Dict[str, Any]:
    """Record a short summary of a completed diagnostic in process memory."""
    global _success_count
    entry = {
        "module": module,
        "target": target,
        "status": "Success" if ok else "No response",
        "ok": bool(ok),
        "message": message[:180],
        "duration_ms": duration_ms,
        "timestamp": datetime.now().astimezone().strftime("%H:%M:%S"),
    }
    with _activity_lock:
        _activity.appendleft(entry)
        _module_counts[module] += 1
        if ok:
            _success_count += 1
    return entry


def _json_body() -> Dict[str, Any]:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise DiagnosticError("Send the form data as a JSON object.")
    return body


def _required_string(body: Dict[str, Any], key: str, label: str) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value.strip():
        raise DiagnosticError(f"{label} is required.")
    if len(value) > 1024:
        raise DiagnosticError(f"{label} is too long.")
    return value.strip()


def _json_error(error: Exception, status: int = 400):
    return jsonify({"ok": False, "error": str(error)}), status


def _response(module: str, target: str, data: Dict[str, Any], ok: bool, message: str, duration_ms: Any = None):
    activity = _record_activity(module, target, ok, message, duration_ms)
    return jsonify({"ok": ok, "data": data, "activity": activity})


@app.get("/")
def index():
    return render_template("index.html", page_title="Overview", active_page="overview")


@app.get("/ip-analyzer")
def ip_analyzer_page():
    return render_template("ip_analyzer.html", page_title="IP Address Analyzer", active_page="ip")


@app.get("/ping")
def ping_page():
    return render_template("ping.html", page_title="Ping Test", active_page="ping")


@app.get("/traceroute")
def traceroute_page():
    return render_template("traceroute.html", page_title="Traceroute", active_page="traceroute")


@app.get("/dns")
def dns_page():
    return render_template("dns.html", page_title="DNS Lookup", active_page="dns")


@app.get("/subnet")
def subnet_page():
    return render_template("subnet.html", page_title="Subnet Calculator", active_page="subnet")


@app.get("/tcp-tester")
def tcp_tester_page():
    return render_template("tcp_tester.html", page_title="TCP Connection Tester", active_page="tcp")


@app.get("/api/overview")
def overview_api():
    info = network_utils.local_network_info()
    with _activity_lock:
        activity = list(_activity)
        module_counts = dict(_module_counts)
        total_checks = sum(_module_counts.values())
        successful_checks = _success_count
    return jsonify(
        {
            "ok": True,
            "network": info,
            "stats": {
                "total_checks": total_checks,
                "successful_checks": successful_checks,
                "modules_used": len(module_counts),
                "module_counts": module_counts,
            },
            "activity": activity,
        }
    )


@app.post("/api/ip-analyzer")
def ip_analyzer_api():
    try:
        body = _json_body()
        target = _required_string(body, "target", "IP address or hostname")
        data = network_utils.analyze_ip(target)
        return _response("IP Analyzer", target, data, True, "Address analysis completed.")
    except DiagnosticError as exc:
        return _json_error(exc)


@app.post("/api/ping")
def ping_api():
    try:
        body = _json_body()
        target = _required_string(body, "target", "Destination")
        data = network_utils.ping_host(target)
        return _response(
            "Ping Test", target, data, data["reachable"], data["status"], data["elapsed_ms"]
        )
    except DiagnosticError as exc:
        return _json_error(exc)


@app.post("/api/traceroute")
def traceroute_api():
    try:
        body = _json_body()
        target = _required_string(body, "target", "Destination")
        data = network_utils.traceroute_host(target)
        success = data["hop_count"] > 0
        return _response(
            "Traceroute", target, data, success, f"{data['hop_count']} hops reported.", data["elapsed_ms"]
        )
    except DiagnosticError as exc:
        return _json_error(exc)


@app.post("/api/dns")
def dns_api():
    try:
        body = _json_body()
        target = _required_string(body, "target", "Domain or IP address")
        data = network_utils.resolve_host(target)
        return _response("DNS Lookup", target, data, True, "Name resolution completed.")
    except DiagnosticError as exc:
        return _json_error(exc)


@app.post("/api/subnet")
def subnet_api():
    try:
        body = _json_body()
        address = _required_string(body, "address", "IPv4 address")
        mask = body.get("mask")
        if mask is not None and not isinstance(mask, str):
            raise DiagnosticError("Subnet mask must be text.")
        data = network_utils.subnet_calculation(address, mask)
        return _response("Subnet Calculator", address, data, True, "Subnet calculation completed.")
    except DiagnosticError as exc:
        return _json_error(exc)


@app.post("/api/tcp-test")
def tcp_test_api():
    try:
        body = _json_body()
        target = _required_string(body, "target", "Hostname or IP address")
        data = network_utils.tcp_connection_test(target, body.get("port"))
        return _response(
            "TCP Test",
            f"{target}:{data['port']}",
            data,
            data["connected"],
            data["status"],
            data["response_time_ms"],
        )
    except DiagnosticError as exc:
        return _json_error(exc)


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"ok": False, "error": "Request is too large."}), 413


if __name__ == "__main__":
    print("NetAssist is running at http://127.0.0.1:5000", flush=True)
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
