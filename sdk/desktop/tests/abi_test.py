#!/usr/bin/env python3
"""Real foreign-function and loopback HTTP proxy smoke (no remote traffic/TUN)."""
import ctypes as c
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

path = pathlib.Path(sys.argv[1]).resolve()
if len(sys.argv) == 2:
    # Persistent core cache has process lifetime. Run the FFI fixture in a
    # child so Windows can remove the directory after all DLL handles close.
    with tempfile.TemporaryDirectory(prefix="citrus-ffi-") as home:
        subprocess.run([sys.executable, __file__, str(path), home], check=True)
    raise SystemExit(0)

home = sys.argv[2]
name = {"linux": "libcitrus.so", "win32": "citrus.dll", "darwin": "libcitrus.dylib"}[sys.platform]
lib = c.CDLL(str(path / name))
p = c.c_void_p
out = c.POINTER(p)
text = c.c_char_p
i32 = c.c_int32
lib.citrus_abi_version.argtypes = []
lib.citrus_abi_version.restype = i32
lib.citrus_free_string.argtypes = [p]
lib.citrus_free_string.restype = None
lib.citrus_control.argtypes = [text, text, text, out, out]
lib.citrus_control.restype = i32
stream_id = c.c_uint64
lib.citrus_control_stream_open.argtypes = [text, c.POINTER(stream_id), out]
lib.citrus_control_stream_open.restype = i32
lib.citrus_control_stream_next.argtypes = [stream_id, out, out]
lib.citrus_control_stream_next.restype = i32
lib.citrus_control_stream_close.argtypes = [stream_id]
lib.citrus_control_stream_close.restype = None
queries = ["version", "state", "proxies", "rules", "connections", "traffic", "logs"]
for key in queries:
    fn = getattr(lib, "citrus_" + key)
    fn.argtypes = [out, out]
    fn.restype = i32
ops = {
    "initialize": [text], "validate_config": [text],
    "start": [text, i32], "restart": [text, i32],
    "update_config": [text], "stop": [],
    "reset_network": [], "select_proxy": [text, text],
    "set_mode": [text], "close_connection": [text],
}
for key, args in ops.items():
    fn = getattr(lib, "citrus_" + key)
    fn.argtypes = args + [out]
    fn.restype = i32


def take(pointer):
    try:
        return c.string_at(pointer).decode("utf-8") if pointer.value else None
    finally:
        lib.citrus_free_string(pointer)


def call(key, *args, fail=False):
    error = p()
    result = getattr(lib, "citrus_" + key)(*args, c.byref(error))
    detail = take(error)
    if fail:
        assert result != 0 and detail, f"expected error for {key}"
    else:
        assert result == 0 and detail is None, (key, result, detail)


def query(key):
    error = p()
    result = p()
    rc = getattr(lib, "citrus_" + key)(c.byref(result), c.byref(error))
    value, detail = take(result), take(error)
    assert rc == 0 and detail is None and value is not None, (key, rc, detail)
    return value


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        blob = b"citrus-ffi-smoke"
        self.send_response(200)
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)

    def log_message(self, *_):
        pass


def config(port, rule="Example"):
    return f"""mixed-port: {port}
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: false
dns:
  enable: false
tun:
  enable: false
proxy-groups:
  - name: Example
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - MATCH,{rule}
""".encode()


def request(port, server_port):
    last_error = None
    for _ in range(20):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                sock.settimeout(3)
                sock.sendall(f"GET http://127.0.0.1:{server_port}/probe HTTP/1.1\r\nHost: 127.0.0.1:{server_port}\r\nConnection: close\r\n\r\n".encode())
                response = bytearray()
                while not response.endswith(b"citrus-ffi-smoke"):
                    block = sock.recv(16384)
                    if not block:
                        break
                    response.extend(block)
                    if len(response) > 65536:
                        raise AssertionError("unexpected oversized loopback response")
                assert b" 200 " in response and response.endswith(b"citrus-ffi-smoke"), response
                return
        except (ConnectionRefusedError, TimeoutError) as err:
            last_error = err
            time.sleep(0.1)
    raise AssertionError(f"proxy listener unavailable: {last_error}")


assert lib.citrus_abi_version() == 1
assert query("version")
assert query("state") == "uninitialized"
call("initialize", None, fail=True)
with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    serving.start()
    try:
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        cfg = config(port)
        call("initialize", home.encode())
        assert query("state") == "stopped"
        call("validate_config", b"[unclosed", fail=True)
        call("validate_config", cfg)
        call("start", cfg, -1)
        assert query("state") == "running"
        call("select_proxy", b"Example", b"DIRECT")
        request(port, server.server_port)
        for key in ["proxies", "rules", "connections", "traffic", "logs"]:
            json.loads(query(key))
        assert "Example" in query("proxies")
        result, error = p(), p()
        rc = lib.citrus_control(b"GET", b"/proxies", None, c.byref(result), c.byref(error))
        data, detail = take(result), take(error)
        assert rc == 0 and detail is None and "Example" in json.loads(data)["proxies"]
        handle = stream_id()
        call("control_stream_open", b"/traffic", c.byref(handle))
        try:
            rc = lib.citrus_control_stream_next(handle, c.byref(result), c.byref(error))
            data, detail = take(result), take(error)
            assert rc == 0 and detail is None and "upTotal" in json.loads(data)
        finally:
            lib.citrus_control_stream_close(handle)
        with ThreadPoolExecutor(max_workers=4) as threads:
            results = list(threads.map(lambda _: json.loads(query("proxies")), range(16)))
        assert all(results)
        call("update_config", b"[unclosed", fail=True)
        request(port, server.server_port)
        call("update_config", config(port, "DIRECT"))
        assert "DIRECT" in query("rules")
        call("restart", cfg, -1)
        call("select_proxy", b"Example", b"DIRECT")
        request(port, server.server_port)
    finally:
        call("stop")
        server.shutdown()
        serving.join(timeout=3)
    assert query("state") == "stopped"
    with socket.socket() as sock:
        sock.settimeout(1)
        assert sock.connect_ex(("127.0.0.1", port)) != 0, "listener survived Stop"
print("PASS: C ABI, JSON, null/error ownership, loopback HTTP, update/restart/stop")
