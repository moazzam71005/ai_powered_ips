"""The lab's web server: a small website, a big file to download, and a login form.

    python3 -m lab.services.web [--host 0.0.0.0] [--port 80]

Pages and downloads are what the normal user does; the login form is what the
brute-force attack hits; the front page is what the HTTP flood hits.
"""
import argparse
import html
import sys
import threading
from collections import deque
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import Service, run_until_terminated
from ..config import CREDENTIALS, HTTP_PORT

PAGES = 20
IMAGES = 5
MAX_DOWNLOAD_MB = 200
MIB = 1024 * 1024
BLOCK = 64 * 1024
ASSET_SIZES = {"/static/style.css": 4000, "/static/app.js": 12000}
IMAGE_SIZE = 30000


@lru_cache(maxsize=None)
def filler(size):
    """Bytes that always come out the same, so file sizes are exact."""
    return bytes(i % 251 for i in range(size))


def page(title, body):
    return (f"<!doctype html><html><head><title>{title}</title>"
            f'<link rel="stylesheet" href="/static/style.css"></head>'
            f"<body><h1>{title}</h1>{body}</body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"   # keep-alive, like a real browser connection
    timeout = 30                    # drop idle connections

    def log_message(self, *args):   # a flood would otherwise fill the terminal
        pass

    def end_headers(self):
        # An HTTP/1.0 client (ab -k, old tools) that asked for keep-alive waits for the server to
        # confirm it, as Apache does; without the confirmation it waits for a close that never comes.
        if self.request_version == "HTTP/1.0" and not self.close_connection:
            self.send_header("Connection", "keep-alive")
        super().end_headers()

    def reply(self, code, body, content_type="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.requests.append(self.path)
        url = urlsplit(self.path)
        path = url.path
        if path == "/":
            self.index()
        elif path.startswith("/page/"):
            self.numbered_page(path[len("/page/"):])
        elif path in ASSET_SIZES:
            kind = "text/css" if path.endswith(".css") else "application/javascript"
            self.reply(200, filler(ASSET_SIZES[path]), kind)
        elif path.startswith("/static/img/") and path.endswith(".png"):
            number = path[len("/static/img/"):-len(".png")]
            if number.isdigit() and 1 <= int(number) <= IMAGES:
                self.reply(200, filler(IMAGE_SIZE), "image/png")
            else:
                self.reply(404, page("Not found", ""))
        elif path.startswith("/download/") and path.endswith("mb.bin"):
            self.download(path[len("/download/"):-len("mb.bin")])
        elif path == "/search":
            text = html.escape(parse_qs(url.query).get("q", [""])[0])
            self.reply(200, page("Search", f"<p>Results for: {text}</p>"))
        elif path == "/login":
            self.reply(200, page("Login", '<form method="post" action="/login">'
                                 '<input name="username"><input name="password" type="password">'
                                 "<button>Log in</button></form>"))
        else:
            self.reply(404, page("Not found", ""))

    def do_POST(self):
        self.server.requests.append(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != "/login":
            self.reply(404, page("Not found", ""))
        elif (form.get("username", [""])[0], form.get("password", [""])[0]) == CREDENTIALS:
            self.reply(200, page("Welcome", "<p>Welcome back.</p>"))
        else:
            self.reply(401, page("Login", "<p>Invalid credentials</p>"))

    def index(self):
        links = "".join(f'<li><a href="/page/{n}">Page {n}</a></li>' for n in range(1, PAGES + 1))
        self.reply(200, page("Lab web server",
                             f'<ul>{links}</ul><p><a href="/search?q=test">Search</a> '
                             '<a href="/login">Login</a> <a href="/download/10mb.bin">Download 10 MB</a></p>'))

    def numbered_page(self, number):
        if not (number.isdigit() and 1 <= int(number) <= PAGES):
            return self.reply(404, page("Not found", ""))
        n = int(number)
        images = "".join(f'<img src="/static/img/{(n + k) % IMAGES + 1}.png">' for k in range(3))
        self.reply(200, page(f"Page {n}", f'{images}<script src="/static/app.js"></script>'))

    def download(self, megabytes):
        if not (megabytes.isdigit() and 1 <= int(megabytes) <= MAX_DOWNLOAD_MB):
            return self.reply(404, page("Not found", ""))
        size = int(megabytes) * MIB
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        block = filler(BLOCK)
        try:
            for sent in range(0, size, BLOCK):
                self.wfile.write(block[:min(BLOCK, size - sent)])
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True   # the client gave up halfway


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256   # a flood of new connections must queue, not be refused

    def __init__(self, address):
        super().__init__(address, Handler)
        self.requests = deque(maxlen=10000)   # paths served, for tests

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], ConnectionError):
            return   # the client hung up: normal under a flood, not worth a traceback
        super().handle_error(request, client_address)


def start(host="0.0.0.0", port=HTTP_PORT):
    server = Server((host, port))
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    def stop():
        server.shutdown()
        server.server_close()

    service = Service(server.server_address[1], stop)
    service.requests = server.requests
    return service


def main():
    parser = argparse.ArgumentParser(description="The lab's web server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=HTTP_PORT)
    args = parser.parse_args()
    run_until_terminated(start(args.host, args.port), "web")


if __name__ == "__main__":
    main()
