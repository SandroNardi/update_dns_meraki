"""Local loopback page that calls meraki_api.py.

UI, HTTP, and bind logic live here. Dashboard calls live in meraki_api.py.
Listens on 127.0.0.1 only.
"""

from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import secrets
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import meraki

import meraki_api

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
PORT_SPAN = 50
MIN_PORT = 1024
MAX_PORT = 65535
MAX_BODY = 65536
APP_DIR = Path(__file__).resolve().parent
LOG_FILE = APP_DIR / "application.log"
FLOWCHART_FILE = APP_DIR / "HOW-IT-WORKS.html"
BUSY_MESSAGE = "A scan or update is already running."

log = logging.getLogger("update_dns")
state_lock = threading.Lock()
progress = {
    "state": "idle",
    "kind": "",
    "done": 0,
    "total": 0,
    "label": "",
    "error": "",
    "results": [],
}
# One scan or apply at a time. Held by the background worker until it finishes.
apply_lock = threading.Lock()


def setup_logging():
    """Configure application logging to both console and application.log."""
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(fmt)
    stream = logging.StreamHandler()
    stream.setFormatter(fmt)
    log.handlers.clear()
    log.addHandler(file_handler)
    log.addHandler(stream)
    log.propagate = False


class LocalServer(ThreadingHTTPServer):
    """Local multi-threaded HTTP server with exclusive loopback binding."""
    allow_reuse_address = False
    allow_reuse_port = False
    daemon_threads = True

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def handler_for():
    """Create the HTTP request handler class for serving the UI and API."""
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            # Route HTTP server log lines to standard logging at DEBUG level
            log.debug("HTTP " + (fmt % args))

        def do_GET(self):
            """Handle GET requests."""
            self._dispatch("GET")

        def do_POST(self):
            """Handle POST requests."""
            self._dispatch("POST")

        def _dispatch(self, method):
            """Validate host/origin security and route requests to the matching endpoint."""
            if not self._host_allowed() or not self._origin_allowed(method):
                self._json(403, {"error": "This service accepts requests from this loopback page only."})
                return
            path = unquote(urlparse(self.path).path)
            try:
                if method == "GET" and path == "/":
                    self._page()
                elif method == "GET" and path == "/how-it-works.html":
                    self._flowchart()
                elif method == "GET" and path == "/api/session":
                    self._session()
                elif method == "GET" and path == "/api/progress":
                    self._progress()
                elif method == "GET" and path == "/api/organizations":
                    self._organizations()
                elif method == "GET" and path == "/api/tags":
                    self._tags()
                elif method == "POST" and path == "/api/key":
                    self._accept_key()
                elif method == "POST" and path == "/api/inventory":
                    self._inventory()
                elif method == "POST" and path == "/api/apply":
                    self._apply()
                else:
                    self._json(404, {"error": "Not found."})
            except meraki_api.MissingKeyError as exc:
                self._json(401, {"error": str(exc)})
            except meraki.APIError as exc:
                log.warning("Dashboard API error HTTP %s", getattr(exc, "status", "?"))
                self._json(502, {"error": meraki_api.api_error_message(exc)})
            except (ValueError, RuntimeError) as exc:
                self._json(400, {"error": str(exc)})
            except OSError as exc:
                log.warning("Network error: %s", type(exc).__name__)
                self._json(502, {"error": f"Could not reach Dashboard ({type(exc).__name__})."})
            except Exception:
                log.exception("Request failed")
                self._json(500, {"error": "The request failed."})

        def _host_allowed(self):
            """Block DNS rebinding attacks by allowing only local loopback Host headers."""
            host = (self.headers.get("Host") or "").split(",")[0].strip().lower()
            port = self.server.server_address[1]
            return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

        def _origin_allowed(self, method):
            """Block CSRF by verifying POST requests originate only from this loopback app."""
            if (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
                return False
            origin = self.headers.get("Origin")
            port = self.server.server_address[1]
            if not origin:
                return method == "GET"
            return origin in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

        def _headers(self, cache_control, nonce=None):
            """Set standard security headers (Content-Security-Policy, nosniff, cache control)."""
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", cache_control)
            csp = (
                "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'"
            )
            if nonce:
                csp += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
            else:
                csp += "; script-src 'none'; style-src 'none'"
            self.send_header("Content-Security-Policy", csp)
            self.send_header("Connection", "close")

        def _send(self, status, raw, content_type, nonce=None):
            """Send a raw HTTP response with headers."""
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self._headers("no-store", nonce)
            self.end_headers()
            self.wfile.write(raw)

        def _json(self, status, payload):
            """Serialize and send a JSON response."""
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

        def _read_json(self):
            """Read and parse the JSON request body up to MAX_BODY bytes."""
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise ValueError("Request body is missing or too large.")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Request body must be a JSON object.")
            return data

        def _page(self):
            """Render and return the single-file HTML user interface with a CSP nonce."""
            nonce = secrets.token_urlsafe(16)
            html = PAGE.replace("__NONCE__", nonce)
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", nonce=nonce)

        def _flowchart(self):
            """Serve the decision flowchart HTML in a new tab, with a CSP nonce for inline CSS."""
            try:
                html = FLOWCHART_FILE.read_text(encoding="utf-8")
            except OSError:
                self._json(404, {"error": "Flowchart file is missing."})
                return
            nonce = secrets.token_urlsafe(16)
            html = html.replace("__NONCE__", nonce)
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", nonce=nonce)

        def _session(self):
            """Return current API key readiness and source (env vs paste) to the UI."""
            self._json(
                200,
                {
                    "has_key": meraki_api.has_key(),
                    "source": meraki_api.key_source(),
                    "env_name": meraki_api.ENV_NAME,
                    "env_invalid": meraki_api.env_key_invalid(),
                },
            )

        def _progress(self):
            """Return the current progress status of the running DNS apply operation."""
            with state_lock:
                self._json(200, dict(progress))

        def _organizations(self):
            """Return the list of organizations accessible by the active API key."""
            if not meraki_api.has_key():
                self._json(401, {"error": f"Paste an API key or set {meraki_api.ENV_NAME}."})
                return
            orgs = meraki_api.list_organizations()
            log.info("Loaded %s organizations", len(orgs))
            self._json(200, {"organizations": orgs})

        def _tags(self):
            """Return the network tags used in one organization, for the scan filter."""
            if not meraki_api.has_key():
                self._json(401, {"error": f"Paste an API key or set {meraki_api.ENV_NAME}."})
                return
            query = parse_qs(urlparse(self.path).query)
            org_id = meraki_api.parse_org_id((query.get("organization_id") or [""])[0])
            tags = meraki_api.list_network_tags(org_id)
            log.info("Loaded %s network tags for organization %s", len(tags), org_id)
            self._json(200, {"tags": tags})

        def _accept_key(self):
            """Accept an API key pasted into the UI and store it in memory for this session."""
            data = self._read_json()
            key = data.pop("api_key", None)
            data.clear()
            try:
                meraki_api.set_pasted_key(key)
            finally:
                key = None
            log.info("Dashboard API key accepted for this process only")
            self._json(200, {"ok": True})

        def _apply(self):
            """Validate request inputs and launch the background DNS apply task."""
            if not meraki_api.has_key():
                self._json(401, {"error": f"Paste an API key or set {meraki_api.ENV_NAME}."})
                return
            if not acquire_job_lock():
                self._json(409, {"error": BUSY_MESSAGE})
                return
            started = False
            try:
                data = self._read_json()
                network_ids = meraki_api.parse_network_ids(data.get("network_ids"))
                vlan_id = meraki_api.parse_vlan_id(data.get("vlan_id"))
                dns_servers = meraki_api.parse_dns_servers(data.get("dns"))
                target = meraki_api.parse_target(data.get("target"))
                organization_id = meraki_api.parse_org_id(data.get("organization_id"))
                with state_lock:
                    progress.clear()
                    progress.update(
                        {
                            "state": "running",
                            "kind": "apply",
                            "done": 0,
                            "total": len(network_ids),
                            "label": "Starting",
                            "error": "",
                            "results": [],
                        }
                    )
                thread = threading.Thread(
                    target=run_apply,
                    args=(network_ids, vlan_id, dns_servers, target, organization_id),
                    daemon=True,
                )
                thread.start()
                started = True
            finally:
                if not started:
                    apply_lock.release()
            self._json(200, {"ok": True})

        def _inventory(self):
            """Load appliance/switch networks and their live VLAN DHCP DNS."""
            if not meraki_api.has_key():
                self._json(401, {"error": f"Paste an API key or set {meraki_api.ENV_NAME}."})
                return
            if not acquire_job_lock():
                self._json(409, {"error": BUSY_MESSAGE})
                return
            started = False
            try:
                data = self._read_json()
                org_id = meraki_api.parse_org_id(data.get("organization_id"))
                vlan_id = meraki_api.parse_vlan_id(data.get("vlan_id"))
                network_ids = data.get("network_ids")
                tags = meraki_api.parse_tags(data.get("tags"))
                tag_match = meraki_api.parse_tag_match(data.get("tag_match"))
                if network_ids:
                    # A refresh of chosen networks ignores the tag filter.
                    network_ids = meraki_api.parse_network_ids(network_ids)
                    tags = []
                else:
                    network_ids = None
                label = f"Reading VLAN {vlan_id}"
                if tags:
                    label += f" for networks with {tag_match} of {len(tags)} selected tag(s)"
                with state_lock:
                    progress.clear()
                    progress.update(
                        {
                            "state": "running",
                            "kind": "inventory",
                            "done": 0,
                            "total": 0,
                            "label": label,
                            "error": "",
                            "results": [],
                        }
                    )
                thread = threading.Thread(
                    target=run_inventory,
                    args=(org_id, vlan_id, network_ids, tags, tag_match),
                    daemon=True,
                )
                thread.start()
                started = True
            finally:
                if not started:
                    apply_lock.release()
            self._json(200, {"ok": True})

    return Handler


def run_inventory(organization_id, vlan_id, network_ids=None, tags=None, tag_match="any"):
    """Background worker: GET DHCP for one VLAN. Table rows are published when finished."""
    started = time.monotonic()
    if tags and not network_ids:
        log.info(
            "Reading VLAN %s DHCP for organization %s, networks with %s of tags: %s",
            vlan_id, organization_id, tag_match, ", ".join(tags),
        )
    else:
        log.info("Reading VLAN %s DHCP for organization %s", vlan_id, organization_id)
    rows = []
    try:

        def on_item(index, total, row):
            name = row.get("name") or row.get("network_id")
            log.info("[%s/%s] %s · MX %s · MS %s", index, total, name, row.get("mx_status"), row.get("ms_status"))
            rows.append(row)
            with state_lock:
                progress["done"] = index
                progress["total"] = total
                progress["kind"] = "inventory"
                progress["label"] = f"Network {index}/{total}: {name}"

        meraki_api.inventory_networks(
            organization_id,
            vlan_id,
            network_ids=network_ids,
            on_item=on_item,
            tags=tags,
            tag_match=tag_match,
        )
        elapsed = int(time.monotonic() - started)
        with state_lock:
            progress["state"] = "done"
            progress["kind"] = "inventory"
            progress["results"] = rows
            progress["label"] = f"VLAN {vlan_id}: {len(rows)} networks in {elapsed}s"
        log.info(progress["label"])
    except Exception as exc:
        log.exception("Inventory failed")
        with state_lock:
            progress["state"] = "error"
            progress["kind"] = "inventory"
            progress["error"] = "Could not read networks: " + job_error_message(exc)
            progress["label"] = "Failed"
    finally:
        apply_lock.release()


def acquire_job_lock():
    """Take the one-job lock. Waits briefly so a job that just finished can release it."""
    return apply_lock.acquire(timeout=2)


def job_error_message(exc):
    """Short, key-free reason for a failed background job."""
    if isinstance(exc, meraki.APIError):
        return meraki_api.api_error_message(exc)
    if isinstance(exc, (meraki_api.MissingKeyError, ValueError)):
        return str(exc)
    return type(exc).__name__


def run_apply(network_ids, vlan_id, dns_servers, target, organization_id):
    """Background worker: applies DNS updates across networks and updates progress."""
    started = time.monotonic()
    kind = "MX" if target == "mx" else "MS"
    log.info("Updating %s DNS on VLAN %s for %s networks", kind, vlan_id, len(network_ids))
    try:

        def on_item(index, total, result):
            """Callback invoked after each network update to record progress and logs."""
            name = result.get("name") or result.get("network_id")
            detail = result.get("detail") or ""
            status = result.get("status") or "fail"
            line = f"[{index}/{total}] {status.upper()} {name} · {detail}"
            if status == meraki_api.OK:
                log.info(line)
            else:
                log.warning(line)
            with state_lock:
                progress["done"] = index
                progress["total"] = total
                progress["label"] = f"Network {index}/{total}: {name}"
                progress["results"] = progress["results"] + [result]

        meraki_api.apply_dns(
            network_ids,
            vlan_id,
            ",".join(dns_servers),
            target,
            organization_id=organization_id,
            on_item=on_item,
        )
        elapsed = int(time.monotonic() - started)
        with state_lock:
            progress["state"] = "done"
            progress["label"] = f"{kind} VLAN {vlan_id}: {apply_summary(progress['results'])} in {elapsed}s"
        log.info(progress["label"])
    except Exception as exc:
        log.exception("Update failed")
        with state_lock:
            progress["state"] = "error"
            progress["error"] = "The update failed: " + job_error_message(exc)
            progress["label"] = "Failed"
    finally:
        apply_lock.release()


def apply_summary(results):
    """Count outcomes, e.g. '3 ok, 1 skipped, 1 failed'."""
    counts = {meraki_api.OK: 0, meraki_api.SKIP: 0, meraki_api.FAIL: 0}
    for row in results:
        status = row.get("status")
        counts[status if status in counts else meraki_api.FAIL] += 1
    return (
        f"{counts[meraki_api.OK]} ok, {counts[meraki_api.SKIP]} skipped, "
        f"{counts[meraki_api.FAIL]} failed"
    )


def port_band(start=DEFAULT_PORT):
    """Return the sequential list of ports in the automatic search band."""
    return list(range(start, start + PORT_SPAN))


def ports_to_try(requested):
    """Return ordered list of ports to try based on user request and automatic band."""
    if requested is None:
        return port_band()
    if not isinstance(requested, int) or not MIN_PORT <= requested <= MAX_PORT:
        raise ValueError(f"Choose a port from {MIN_PORT} to {MAX_PORT}.")
    band = port_band()
    if requested in band:
        return [requested] + [port for port in band if port != requested]
    return [requested]


def address_in_use(exc):
    """Check whether an OSError corresponds to EADDRINUSE on Windows or POSIX."""
    if getattr(exc, "winerror", None) == 10048:
        return True
    return getattr(exc, "errno", None) == errno.EADDRINUSE


def bind_loopback(ports, bind):
    """Attempt binding to candidate ports in order, skipping busy ones."""
    skipped = []
    for port in ports:
        try:
            server = bind(port)
        except OSError as exc:
            if not address_in_use(exc):
                raise
            server = None
        if server is not None:
            return server, port, skipped
        skipped.append(port)
    return None, None, skipped


def startup_message(port, skipped):
    """Build the startup announcement line, noting any busy ports that were skipped."""
    url = f"http://127.0.0.1:{port}/"
    lines = [f"Update DNS at {url}"]
    if skipped:
        busy = ", ".join(str(item) for item in skipped)
        verb = "Port {} was" if len(skipped) == 1 else "Ports {} were"
        lines.append(f"{verb.format(busy)} busy. This server is using {port}.")
    return url, "\n".join(lines)


def band_busy_message(skipped):
    """Build a helpful message if all tested ports are occupied."""
    if skipped == port_band():
        span = f"{skipped[0]}-{skipped[-1]}"
    elif len(skipped) == 1:
        span = str(skipped[0])
    else:
        span = ", ".join(str(port) for port in skipped)
    subject = f"Port {span} is" if len(skipped) == 1 else f"Ports {span} are"
    return (
        f"{subject} in use.\n"
        "Start on another port with:\n"
        "python server.py --port 8900"
    )


def parse_args(argv=None):
    """Parse CLI options for initial port and browser opening preference."""
    parser = argparse.ArgumentParser(description="Update Meraki DHCP DNS")
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"Port to try first. Default band is {DEFAULT_PORT}-{DEFAULT_PORT + PORT_SPAN - 1}.",
    )
    parser.add_argument("--no-browser", action="store_true", help="Do not open the page after bind.")
    return parser.parse_args(argv)


def open_browser(url):
    """Open the local web UI in the default browser after a short delay."""
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()


def main(argv=None):
    """Application entry point: setup logging, bind local port, and start web server."""
    setup_logging()
    args = parse_args(argv)
    try:
        ports = ports_to_try(args.port)
    except ValueError as exc:
        print(exc)
        return 2

    def bind(port):
        return LocalServer((HOST, port), handler_for())

    try:
        httpd, port, skipped = bind_loopback(ports, bind)
    except OSError as exc:
        print(f"Could not bind 127.0.0.1: {exc}")
        return 1
    if httpd is None:
        print(band_busy_message(skipped))
        return 1
    url, message = startup_message(port, skipped)
    if meraki_api.env_key_invalid():
        log.warning(
            "%s is set but is not a 40-character hexadecimal key. The page will ask for a key.",
            meraki_api.ENV_NAME,
        )
    elif not meraki_api.has_key():
        log.warning(
            "No %s. The page will ask for a key and keep it in memory until you stop the server.",
            meraki_api.ENV_NAME,
        )
    log.info(message.replace("\n", " | "))
    print(message, flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        open_browser(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        wait_for_running_job()
    finally:
        httpd.server_close()
    return 0


def wait_for_running_job():
    """On Ctrl+C, let a running scan or apply finish so no write is cut off mid-way."""
    if not apply_lock.locked():
        return
    print("A scan or update is still running. Waiting for it to finish. Press Ctrl+C again to quit now.", flush=True)
    try:
        while not apply_lock.acquire(timeout=0.5):
            pass
        apply_lock.release()
    except KeyboardInterrupt:
        log.warning("Stopped while a job was running. Check dhcp_changes.log and Dashboard.")


# The whole page is this one HTML document (style + script included).
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Update DHCP DNS</title>
<style nonce="__NONCE__">
:root {
  color-scheme: dark;
  --bg: #0b0f17;
  --panel: #121826;
  --panel-2: #172033;
  --line: #243049;
  --text: #e6ebf5;
  --muted: #8b97ad;
  --accent: #4f8cff;
  --accent-2: #7c5cff;
  --ok: #34d399;
  --warn: #fbbf24;
  --bad: #f87171;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font: 14px "Segoe UI", system-ui, sans-serif;
  color: var(--text);
  background: var(--bg);
  min-height: 100vh;
}
body::before {
  content: "";
  position: fixed;
  inset: 0;
  z-index: -1;
  background:
    radial-gradient(900px 400px at 0% 0%, #4f8cff22, transparent 60%),
    radial-gradient(900px 400px at 100% 0%, #7c5cff22, transparent 60%);
}
header {
  position: sticky;
  top: 0;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 12px 20px;
  border-bottom: 1px solid var(--line);
  background: #0b0f17cc;
}
h1 { font-size: 16px; margin: 0; }
.sub { color: var(--muted); margin: 2px 0 0; }
.pill {
  border: 1px solid var(--line);
  border-radius: 999px;
  padding: 4px 10px;
  color: var(--muted);
}
.header-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.doc-link {
  color: var(--accent);
  text-decoration: none;
  border: 1px solid var(--line);
  border-radius: 999px;
  padding: 4px 10px;
  white-space: nowrap;
}
.doc-link:hover { text-decoration: underline; }
main { max-width: 880px; margin: 0 auto; padding: 16px; }
.card {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px;
  margin-bottom: 12px;
}
label { display: block; color: var(--muted); margin: 8px 0 4px; }
input, select, button, textarea {
  font: inherit;
  color: var(--text);
  background: var(--panel-2);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 8px 10px;
}
input, select { width: 100%; }
input[type="radio"], input[type="checkbox"] {
  width: auto;
  padding: 0;
  margin: 0 6px 0 0;
  accent-color: var(--accent);
  cursor: pointer;
}
.radio-group {
  display: flex;
  flex-wrap: wrap;
  gap: 20px;
  margin: 6px 0 12px;
}
.radio-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--text);
  cursor: pointer;
  margin: 0;
}
.row { display: flex; flex-wrap: wrap; gap: 12px; }
.row > * { flex: 1 1 180px; }
button { cursor: pointer; }
.primary {
  background: linear-gradient(90deg, var(--accent), var(--accent-2));
  border: 0;
  color: #fff;
  margin-top: 12px;
}
button:disabled { opacity: 0.5; cursor: not-allowed; }
.table-wrap {
  max-height: 420px;
  overflow: auto;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: var(--panel);
  margin-top: 8px;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
th, td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--line);
  text-align: left;
  vertical-align: top;
}
th {
  position: sticky;
  top: 0;
  background: var(--panel-2);
  color: var(--muted);
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}
th.check { cursor: default; width: 32px; }
td.mono, th.mono { font-family: ui-monospace, Consolas, monospace; }
.ghost {
  background: var(--panel-2);
  border: 1px solid var(--line);
  color: var(--text);
  margin: 0;
}
#start-over { margin-top: 16px; }
.nets-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin: 6px 0 8px;
}
.nets-toolbar .sub { margin: 0; }
.disclaimer {
  color: var(--warn);
  margin: 12px 0;
  line-height: 1.4;
}
.mono { font-family: ui-monospace, Consolas, monospace; }
#bar {
  height: 8px;
  background: var(--panel-2);
  border-radius: 99px;
  overflow: hidden;
  margin: 8px 0;
}
#bar > span {
  display: block;
  height: 100%;
  width: 0;
  background: linear-gradient(90deg, var(--accent), var(--accent-2));
}
#status { color: var(--muted); }
.notice {
  border: 1px solid var(--accent);
  border-radius: 8px;
  padding: 10px 12px;
  margin: 8px 0;
  line-height: 1.4;
}
.tag-box {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 10px;
  max-height: 150px;
  overflow: auto;
  padding: 8px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: var(--panel-2);
}
.tag-chip {
  display: inline-flex;
  align-items: center;
  margin: 0;
  color: var(--text);
  cursor: pointer;
}
.tag-chip small { color: var(--muted); margin-left: 4px; }
/* While a job runs, the table, DNS field and radios cannot be clicked. */
.locked { pointer-events: none; opacity: 0.55; }
tbody tr { cursor: pointer; }
tbody tr.selected td { background: #4f8cff1a; }
tbody tr.ineligible { cursor: not-allowed; }
tbody tr.ineligible td { opacity: 0.5; }
#apply-block { color: var(--bad); margin: 8px 0; line-height: 1.4; }
.ok { color: var(--ok); }
.skip { color: var(--warn); }
.bad { color: var(--bad); }
.hidden { display: none; }
#error { color: var(--bad); min-height: 1.2em; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Update DHCP DNS</h1>
    <p class="sub">Set VLAN DNS on MX or MS for selected networks</p>
  </div>
  <div class="header-actions">
    <a class="doc-link" href="/how-it-works.html" target="_blank" rel="noopener noreferrer">How it works</a>
    <div class="pill" id="pill">Starting</div>
  </div>
</header>
<main>
  <section class="card" id="key-card">
    <p id="key-help">Paste a Dashboard API key for this run. It stays in this process until you stop the server.</p>
    <label for="api-key">API key</label>
    <input id="api-key" type="password" autocomplete="off" spellcheck="false">
    <button class="primary" id="save-key" type="button">Use key</button>
  </section>
  <section class="card hidden" id="form-card">
    <label for="org">Organization</label>
    <select id="org"></select>
    <div class="hidden" id="tag-block">
      <label id="tag-label">Network tags (optional): scan only networks with these tags</label>
      <div class="tag-box" id="tag-box" role="group" aria-labelledby="tag-label"></div>
      <div class="radio-group">
        <label class="radio-label">
          <input type="radio" name="tagmatch" id="tag-any" value="any" checked>
          <span>Has any selected tag</span>
        </label>
        <label class="radio-label">
          <input type="radio" name="tagmatch" id="tag-all" value="all">
          <span>Has all selected tags</span>
        </label>
      </div>
      <p class="sub" id="tag-status"></p>
    </div>
    <label for="vlan">VLAN ID to scan</label>
    <input id="vlan" class="mono" inputmode="numeric" placeholder="1">
    <button class="primary" id="scan" type="button">Scan VLAN</button>
    <button class="ghost hidden" id="start-over" type="button">Start over</button>
    <div class="nets-toolbar hidden" id="table-toolbar">
      <button class="ghost" id="clear-nets" type="button">Unselect all</button>
      <button class="ghost" id="refresh-nets" type="button">Refresh selected</button>
      <span class="sub" id="selected-count">0 selected</span>
    </div>
    <p class="sub hidden" id="scope-note"></p>
    <p class="sub hidden" id="select-hint">Tip: tick a checkbox or click anywhere on a row to select that network. Select as many as you need. Selections stay when you sort or refresh. Greyed-out rows cannot be selected: their current DHCP setup is not editable by this tool for either MX or MS.</p>
    <div class="table-wrap hidden" id="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="check"></th>
            <th data-sort="name">Network</th>
            <th data-sort="tags">Tags</th>
            <th data-sort="mx_status">MX DHCP</th>
            <th class="mono" data-sort="mx_dns">MX DNS</th>
            <th data-sort="ms_status">MS DHCP</th>
            <th class="mono" data-sort="ms_dns">MS DNS</th>
          </tr>
        </thead>
        <tbody id="table-body"></tbody>
      </table>
    </div>
    <div class="hidden" id="after-scan">
      <label for="dns">DNS servers to apply (comma separated)</label>
      <input id="dns" class="mono" placeholder="8.8.8.8, 1.1.1.1">
      <label>Apply to</label>
      <div class="radio-group">
        <label class="radio-label">
          <input type="radio" name="target" value="mx" checked>
          <span>MX security appliance</span>
        </label>
        <label class="radio-label">
          <input type="radio" name="target" value="ms">
          <span>MS switch</span>
        </label>
      </div>
      <p class="disclaimer" id="disclaimer">
        After you apply, open the VLAN DHCP settings in Dashboard and confirm that reserved IP ranges,
        fixed IP assignments, DHCP options, boot options, and any other DHCP fields were not changed.
        This tool updates DNS servers only. It is a demonstration: you are responsible for validating
        it in a lab and checking every result in Dashboard before relying on it.
      </p>
      <p class="hidden" id="apply-block" role="alert"></p>
      <button class="primary" id="apply" type="button">Apply DNS</button>
    </div>
    <p id="error"></p>
  </section>
  <section class="card hidden" id="progress-card">
    <p class="notice hidden" id="refresh-note" role="status"></p>
    <div id="bar"><span id="bar-fill"></span></div>
    <p id="status">Idle</p>
    <div id="results"></div>
  </section>
</main>
<script nonce="__NONCE__">
const $ = (id) => document.getElementById(id);
const errorBox = $("error");
const resultsBox = $("results");
let pollTimer = null;
let tableData = [];
// Selection is kept by network id, so sorting or refreshing never changes it.
const selectedIds = new Set();
let sortKey = "name";
let sortDir = 1;
let pendingRefresh = false;
let scanned = false;
let lastApplyIds = [];
let applySummary = "";
// True from the end of an Apply until the table has been re-read.
let refreshingAfterApply = false;
// Tag filter. Tags are chosen after the organization and before the scan, then locked.
const selectedTags = new Set();
let tagInputs = [];
let tagsReady = true;
let tagsToken = 0;
let scanTags = [];
let scanTagMatch = "any";
// True while a scan, update, or refresh runs. The Apply button also depends on the selection.
let busy = false;

function isEligible(row) {
  return !!(row.mx_eligible || row.ms_eligible);
}

function eligibleFor(row, target) {
  return target === "ms" ? !!row.ms_eligible : !!row.mx_eligible;
}

// Apply stays off while busy, or while any selected network cannot be fully updated as the chosen type.
function updateApplyState() {
  const target = selectedTarget();
  const label = target === "ms" ? "MS" : "MX";
  const blocked = tableData.filter((row) => selectedIds.has(row.network_id) && !eligibleFor(row, target));
  const note = $("apply-block");
  if (blocked.length) {
    const names = blocked.slice(0, 5).map((row) => row.name || row.network_id).join(", ");
    const more = blocked.length > 5 ? " and " + (blocked.length - 5) + " more" : "";
    note.textContent = blocked.length + " selected network(s) cannot be updated as " + label + " with their current DHCP setup: "
      + names + more + ". Unselect them or choose the other type to enable Apply DNS.";
  } else {
    note.textContent = "";
  }
  note.classList.toggle("hidden", !blocked.length);
  $("apply").disabled = busy || blocked.length > 0;
}

function setBusy(on) {
  busy = on;
  $("org").disabled = on || scanned;
  $("vlan").disabled = on || scanned;
  // Scan stays off until the organization's tags have loaded, so a filter is never skipped by accident.
  $("scan").disabled = on || !tagsReady;
  for (const input of tagInputs) input.disabled = on || scanned;
  $("tag-any").disabled = on || scanned;
  $("tag-all").disabled = on || scanned;
  $("start-over").disabled = on;
  updateApplyState();
  $("refresh-nets").disabled = on;
  $("clear-nets").disabled = on;
  $("dns").disabled = on;
  for (const radio of document.querySelectorAll("input[name=target]")) radio.disabled = on;
  // Blocks row clicks, checkboxes, and column sorting while a job runs.
  $("table-wrap").classList.toggle("locked", on);
}

function showRefreshNote(text) {
  const note = $("refresh-note");
  note.textContent = text || "";
  note.classList.toggle("hidden", !text);
}

function setError(text) {
  errorBox.textContent = text || "";
}

function setPill(text) {
  $("pill").textContent = text;
}

async function readJson(response) {
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || "Request failed.");
  }
  return data;
}

async function loadSession() {
  const data = await readJson(await fetch("/api/session"));
  if (data.has_key) {
    $("key-card").classList.add("hidden");
    $("form-card").classList.remove("hidden");
    setPill(data.source === "env" ? "Key from MK_CSM_KEY" : "Key pasted for this run");
    await loadOrgs();
  } else {
    $("form-card").classList.add("hidden");
    if (data.env_invalid) {
      $("key-help").textContent = data.env_name + " is set but is not a 40-character hexadecimal key. Paste a key for this run. It stays in this process until you stop the server.";
      setPill(data.env_name + " invalid");
    } else {
      setPill("No API key");
    }
  }
}

$("save-key").onclick = async () => {
  setError("");
  const field = $("api-key");
  const api_key = field.value;
  field.value = "";
  try {
    await readJson(await fetch("/api/key", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ api_key }),
    }));
    $("key-card").classList.add("hidden");
    $("form-card").classList.remove("hidden");
    setPill("Key pasted for this run");
    await loadOrgs();
  } catch (err) {
    setError(err.message);
  }
};

async function loadOrgs() {
  setError("");
  const data = await readJson(await fetch("/api/organizations"));
  const select = $("org");
  while (select.firstChild) select.removeChild(select.firstChild);
  const blank = document.createElement("option");
  blank.value = "";
  blank.textContent = "Select an organization";
  select.appendChild(blank);
  for (const org of data.organizations || []) {
    const option = document.createElement("option");
    option.value = org.id;
    option.textContent = org.name;
    select.appendChild(option);
  }
}

function resetProcess() {
  tableData = [];
  selectedIds.clear();
  pendingRefresh = false;
  scanned = false;
  lastApplyIds = [];
  applySummary = "";
  refreshingAfterApply = false;
  scanTags = [];
  showRefreshNote("");
  resetSort();
  setBusy(false);
  $("scan").classList.remove("hidden");
  $("start-over").classList.add("hidden");
  $("after-scan").classList.add("hidden");
  $("table-wrap").classList.add("hidden");
  $("table-toolbar").classList.add("hidden");
  $("select-hint").classList.add("hidden");
  $("scope-note").classList.add("hidden");
  const body = $("table-body");
  while (body.firstChild) body.removeChild(body.firstChild);
  updateSelectedCount();
}

function updateTagStatus() {
  const count = selectedTags.size;
  const mode = $("tag-all").checked ? "ALL" : "ANY";
  $("tag-status").textContent = count
    ? count + " tag(s) selected. The scan covers networks that have " + mode + " of them."
    : "No tag selected: every appliance and switch network is scanned.";
}

function clearTagBox() {
  const box = $("tag-box");
  while (box.firstChild) box.removeChild(box.firstChild);
  tagInputs = [];
  selectedTags.clear();
}

// Load the tags used by the chosen organization and show them as tick boxes.
async function loadTags(orgId) {
  const token = ++tagsToken;
  clearTagBox();
  $("tag-block").classList.add("hidden");
  if (!orgId) {
    tagsReady = true;
    setBusy(false);
    return;
  }
  tagsReady = false;
  $("tag-block").classList.remove("hidden");
  $("tag-status").textContent = "Loading tags...";
  setBusy(false);
  try {
    const data = await readJson(await fetch("/api/tags?organization_id=" + encodeURIComponent(orgId)));
    if (token !== tagsToken) return;
    const tags = data.tags || [];
    for (const item of tags) {
      const label = document.createElement("label");
      label.className = "tag-chip";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.value = item.tag;
      input.addEventListener("change", () => {
        if (input.checked) {
          selectedTags.add(item.tag);
        } else {
          selectedTags.delete(item.tag);
        }
        updateTagStatus();
      });
      const text = document.createElement("span");
      text.textContent = item.tag;
      const count = document.createElement("small");
      count.textContent = "(" + item.count + ")";
      label.appendChild(input);
      label.appendChild(text);
      label.appendChild(count);
      $("tag-box").appendChild(label);
      tagInputs.push(input);
    }
    if (!tags.length) {
      $("tag-box").classList.add("hidden");
      $("tag-status").textContent = "This organization has no network tags: every appliance and switch network is scanned.";
    } else {
      $("tag-box").classList.remove("hidden");
      updateTagStatus();
    }
    tagsReady = true;
  } catch (err) {
    if (token !== tagsToken) return;
    $("tag-status").textContent = "Could not load tags. Select the organization again.";
    setError("Could not load tags: " + err.message);
  }
  setBusy(false);
}

$("tag-any").addEventListener("change", updateTagStatus);
$("tag-all").addEventListener("change", updateTagStatus);

$("org").onchange = () => {
  tagsReady = false;
  resetProcess();
  loadTags($("org").value);
};

$("start-over").onclick = () => {
  resetProcess();
};

async function startInventory(networkIds) {
  setError("");
  const orgId = $("org").value;
  const vlan = $("vlan").value;
  if (!orgId) {
    setError("Select an organization.");
    return;
  }
  pendingRefresh = !!(networkIds && networkIds.length);
  $("progress-card").classList.remove("hidden");
  if (!pendingRefresh) {
    resetSort();
    $("table-wrap").classList.add("hidden");
    $("table-toolbar").classList.add("hidden");
    $("select-hint").classList.add("hidden");
    $("scope-note").classList.add("hidden");
    $("after-scan").classList.add("hidden");
  }
  setBusy(true);
  const body = { organization_id: orgId, vlan_id: vlan };
  if (networkIds && networkIds.length) {
    // A refresh re-reads the chosen networks only. The tag filter belongs to the first scan.
    body.network_ids = networkIds;
  } else {
    scanTags = Array.from(selectedTags);
    scanTagMatch = $("tag-all").checked ? "all" : "any";
    body.tags = scanTags;
    body.tag_match = scanTagMatch;
  }
  try {
    await readJson(await fetch("/api/inventory", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }));
    pollProgress();
  } catch (err) {
    setError(err.message);
    pendingRefresh = false;
    if (refreshingAfterApply) {
      refreshingAfterApply = false;
      showRefreshNote("The update finished, but the table could not be refreshed. Select Refresh selected, or check Dashboard.");
    }
    setBusy(false);
  }
}

$("scan").onclick = () => startInventory(null);

$("refresh-nets").onclick = () => {
  const ids = selectedNetworks();
  if (!ids.length) {
    setError("Select at least one network to refresh.");
    return;
  }
  startInventory(ids);
};

function updateSelectedCount() {
  const el = $("selected-count");
  if (!el) return;
  el.textContent = selectedNetworks().length + " selected";
  updateApplyState();
}

for (const radio of document.querySelectorAll("input[name=target]")) {
  radio.addEventListener("change", updateApplyState);
}

$("clear-nets").onclick = () => {
  selectedIds.clear();
  renderTable();
};

function compareText(a, b) {
  return String(a || "").toLowerCase().localeCompare(String(b || "").toLowerCase());
}

function renderTable() {
  const body = $("table-body");
  while (body.firstChild) body.removeChild(body.firstChild);
  const rows = tableData.slice().sort((a, b) => compareText(a[sortKey], b[sortKey]) * sortDir);
  updateSortArrows();
  for (const net of rows) {
    const tr = document.createElement("tr");
    const tdCheck = document.createElement("td");
    const check = document.createElement("input");
    check.type = "checkbox";
    check.value = net.network_id;
    const eligible = isEligible(net);
    check.checked = eligible && selectedIds.has(net.network_id);
    check.disabled = !eligible;
    check.setAttribute("aria-label", "Select " + (net.name || net.network_id));
    tr.classList.toggle("selected", check.checked);
    if (!eligible) {
      tr.classList.add("ineligible");
      tr.title = "Not selectable: the current DHCP setup cannot be edited by this tool as MX or as MS.";
    }
    tr.addEventListener("click", (event) => {
      if (!eligible) {
        event.preventDefault();
        return;
      }
      if (event.target !== check) check.checked = !check.checked;
      setSelected(net.network_id, check.checked);
      tr.classList.toggle("selected", check.checked);
    });
    tdCheck.appendChild(check);
    tr.appendChild(tdCheck);
    const cells = [
      [net.name, false],
      [net.tags, false],
      [net.mx_status, false],
      [net.mx_dns, true],
      [net.ms_status, false],
      [net.ms_dns, true],
    ];
    for (const [value, mono] of cells) {
      const td = document.createElement("td");
      if (mono) td.className = "mono";
      td.textContent = value || "";
      tr.appendChild(td);
    }
    body.appendChild(tr);
  }
  updateSelectedCount();
}

function setSelected(networkId, on) {
  if (on) {
    selectedIds.add(networkId);
  } else {
    selectedIds.delete(networkId);
  }
  updateSelectedCount();
}

function showTable(rows) {
  tableData = rows || [];
  scanned = true;
  // A refresh can make a selected network ineligible. Drop it so it is never applied by accident.
  for (const row of tableData) {
    if (!isEligible(row)) selectedIds.delete(row.network_id);
  }
  const scope = $("scope-note");
  if (scanTags.length) {
    scope.textContent = "Scope: only networks that have " + (scanTagMatch === "all" ? "ALL" : "ANY")
      + " of these tags: " + scanTags.join(", ") + ".";
    scope.classList.remove("hidden");
  } else {
    scope.classList.add("hidden");
  }
  $("scan").classList.add("hidden");
  $("start-over").classList.remove("hidden");
  $("table-wrap").classList.remove("hidden");
  $("table-toolbar").classList.remove("hidden");
  $("select-hint").classList.remove("hidden");
  $("after-scan").classList.remove("hidden");
  renderTable();
}

function resetSort() {
  sortKey = "name";
  sortDir = 1;
}

function updateSortArrows() {
  for (const th of document.querySelectorAll("th[data-sort]")) {
    const key = th.getAttribute("data-sort");
    const base = th.getAttribute("data-label") || th.textContent.replace(/ [▲▼]$/, "");
    th.setAttribute("data-label", base);
    if (key === sortKey) {
      th.textContent = base + (sortDir === 1 ? " ▲" : " ▼");
    } else {
      th.textContent = base;
    }
  }
}

for (const th of document.querySelectorAll("th[data-sort]")) {
  th.addEventListener("click", () => {
    const key = th.getAttribute("data-sort");
    if (sortKey === key) {
      sortDir *= -1;
    } else {
      sortKey = key;
      sortDir = 1;
    }
    renderTable();
  });
}

function selectedNetworks() {
  return tableData
    .filter((row) => isEligible(row) && selectedIds.has(row.network_id))
    .map((row) => row.network_id);
}

function selectedTarget() {
  const el = document.querySelector("input[name=target]:checked");
  return el ? el.value : "";
}

$("apply").onclick = async () => {
  setError("");
  const ids = selectedNetworks();
  if ($("apply").disabled) return;
  setBusy(true);
  $("progress-card").classList.remove("hidden");
  while (resultsBox.firstChild) resultsBox.removeChild(resultsBox.firstChild);
  try {
    await readJson(await fetch("/api/apply", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        organization_id: $("org").value,
        network_ids: ids,
        vlan_id: $("vlan").value,
        dns: $("dns").value,
        target: selectedTarget(),
      }),
    }));
    lastApplyIds = ids;
    pollProgress();
  } catch (err) {
    setError(err.message);
    setBusy(false);
  }
};

function pollProgress() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    try {
      const data = await readJson(await fetch("/api/progress"));
      const label = data.label || data.state;
      $("status").textContent = refreshingAfterApply && data.kind === "inventory"
        ? "Refreshing table: " + label
        : label;
      const total = data.total || 0;
      const done = data.done || 0;
      $("bar-fill").style.width = total ? ((100 * done) / total) + "%" : "30%";
      if (data.kind !== "inventory") {
        drawResults(data.results || []);
      }
      if (data.state === "done" || data.state === "error") {
        clearInterval(pollTimer);
        $("bar-fill").style.width = "100%";
        if (data.error) setError(data.error);
        if (data.kind === "apply") {
          const ids = lastApplyIds;
          lastApplyIds = [];
          if (data.state === "done" && ids.length) {
            applySummary = data.label || "";
            // Re-read the networks just written so the table never shows stale DNS.
            // Everything stays locked until that read finishes.
            refreshingAfterApply = true;
            showRefreshNote(
              "Update finished (" + applySummary + "). Now reading the updated networks again to refresh the table. "
              + "Please wait: all buttons and the table are locked until this finishes."
            );
            startInventory(ids);
            return;
          }
        }
        if (data.kind === "inventory" && data.state === "done") {
          const incoming = data.results || [];
          if (pendingRefresh) {
            const map = new Map(tableData.map((row) => [row.network_id, row]));
            for (const row of incoming) map.set(row.network_id, row);
            showTable(Array.from(map.values()));
          } else {
            showTable(incoming);
          }
          if (applySummary) {
            $("status").textContent = applySummary + " · table refreshed";
            applySummary = "";
          }
        }
        if (refreshingAfterApply) {
          refreshingAfterApply = false;
          showRefreshNote(
            data.state === "done"
              ? ""
              : "The update finished, but the table could not be refreshed. Select Refresh selected, or check Dashboard."
          );
        }
        pendingRefresh = false;
        setBusy(false);
      }
    } catch (err) {
      clearInterval(pollTimer);
      pendingRefresh = false;
      if (refreshingAfterApply) {
        refreshingAfterApply = false;
        showRefreshNote("The update finished, but the table could not be refreshed. Select Refresh selected, or check Dashboard.");
      }
      setBusy(false);
      setError(err.message);
    }
  }, 500);
}

const STATUS_LABEL = { ok: "OK", skip: "SKIPPED", fail: "FAILED" };
const STATUS_CLASS = { ok: "ok", skip: "skip", fail: "bad" };

function drawResults(rows) {
  while (resultsBox.firstChild) resultsBox.removeChild(resultsBox.firstChild);
  for (const row of rows) {
    const status = STATUS_LABEL[row.status] ? row.status : "fail";
    const p = document.createElement("p");
    p.className = STATUS_CLASS[status];
    p.textContent = STATUS_LABEL[status] + " · " + (row.name || row.network_id) + " — " + (row.detail || "");
    resultsBox.appendChild(p);
  }
}

loadSession().catch((err) => setError(err.message));
</script>
</body>
</html>
"""


if __name__ == "__main__":
    raise SystemExit(main())
