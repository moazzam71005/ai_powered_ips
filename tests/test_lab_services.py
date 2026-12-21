"""The lab's servers (web, UDP, SSH), started in-process on 127.0.0.1. No root needed."""
import http.client
import logging
import socket
import threading
import time

import paramiko
import pytest

from lab.services import ssh as ssh_service
from lab.services import udp as udp_service
from lab.services import web as web_service


@pytest.fixture
def web():
    service = web_service.start("127.0.0.1", 0)
    yield service
    service.stop()


@pytest.fixture
def udp():
    service = udp_service.start("127.0.0.1", 0)
    yield service
    service.stop()


@pytest.fixture
def ssh():
    service = ssh_service.start("127.0.0.1", 0, fail_delay=0.0)
    yield service
    service.stop()


def fetch(service, path, method="GET", body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", service.port, timeout=10)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def get(service, path):
    return fetch(service, path)[1].decode()


def status(service, path):
    return fetch(service, path)[0]


def post(service, path, form):
    code, body = fetch(service, path, "POST", form,
                       {"Content-Type": "application/x-www-form-urlencoded"})
    return code, body.decode()


# ---- web -------------------------------------------------------------------

def test_index_links_to_pages_and_assets(web):
    body = get(web, "/")
    assert "/page/1" in body and "/download/10mb.bin" in body


def test_page_has_assets_and_bounds(web):
    assert get(web, "/page/7").count("/static/") >= 3
    assert status(web, "/page/0") == 404 and status(web, "/page/21") == 404


def test_asset_sizes(web):
    sizes = [len(fetch(web, path)[1])
             for path in ("/static/img/1.png", "/static/style.css", "/static/app.js")]
    assert sizes == [30000, 4000, 12000]


def test_download_exact_size_and_limits(web):
    assert len(fetch(web, "/download/3mb.bin")[1]) == 3 * 1024 * 1024
    assert status(web, "/download/0mb.bin") == 404
    assert status(web, "/download/201mb.bin") == 404


def test_login(web):
    code, body = post(web, "/login", "username=labuser&password=labpass")
    assert code == 200 and "Welcome" in body
    code, body = post(web, "/login", "username=labuser&password=wrong")
    assert code == 401 and "Invalid credentials" in body


def test_search_escapes_html(web):
    body = get(web, "/search?q=<script>")
    assert "<script>" not in body and "&lt;script&gt;" in body


def test_keepalive_two_requests_one_connection(web):
    connection = http.client.HTTPConnection("127.0.0.1", web.port, timeout=10)
    for _ in range(2):
        connection.request("GET", "/page/1")
        response = connection.getresponse()
        response.read()
        assert response.status == 200
        assert connection.sock is not None   # the server did not close the connection
    connection.close()


def test_survives_200_parallel_requests(web):
    codes = []

    def one():
        codes.append(status(web, "/"))

    threads = [threading.Thread(target=one) for _ in range(200)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert codes == [200] * 200


def test_requests_are_recorded(web):
    get(web, "/page/2")
    assert "/page/2" in web.requests


# ---- udp -------------------------------------------------------------------

def test_udp_reply_echoes_transaction_id_and_is_100_bytes(udp):
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(5)
    client.sendto(b"\x12\x34" + b"x" * 20, ("127.0.0.1", udp.port))
    reply, _ = client.recvfrom(2048)
    client.close()
    assert len(reply) == 100 and reply[:2] == b"\x12\x34"


# ---- ssh -------------------------------------------------------------------

def login(service, password="labpass", username="labuser"):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect("127.0.0.1", service.port, username=username, password=password,
                   allow_agent=False, look_for_keys=False,
                   timeout=10, banner_timeout=10, auth_timeout=10)
    return client


def open_transport(service):
    transport = paramiko.Transport(("127.0.0.1", service.port))
    transport.start_client(timeout=10)
    return transport


def test_correct_password_logs_in(ssh):
    login(ssh).close()


def test_wrong_password_rejected(ssh):
    with pytest.raises(paramiko.AuthenticationException):
        login(ssh, password="wrong")


def test_login_works_but_no_shell(ssh):
    client = login(ssh)
    with pytest.raises(paramiko.ChannelException):
        client.get_transport().open_session()
    client.close()


def test_closed_after_six_failures(ssh):
    transport = open_transport(ssh)
    for attempt in range(ssh_service.MAX_AUTH_TRIES):
        with pytest.raises(paramiko.AuthenticationException):
            transport.auth_password("labuser", f"wrong{attempt}")
    end = time.time() + 3
    while transport.is_active() and time.time() < end:
        time.sleep(0.05)
    assert not transport.is_active()


def test_five_failures_then_success_still_works(ssh):
    transport = open_transport(ssh)
    for attempt in range(ssh_service.MAX_AUTH_TRIES - 1):
        with pytest.raises(paramiko.AuthenticationException):
            transport.auth_password("labuser", f"wrong{attempt}")
    transport.auth_password("labuser", "labpass")
    assert transport.is_authenticated()
    transport.close()


def test_failure_is_delayed():
    service = ssh_service.start("127.0.0.1", 0, fail_delay=0.3)
    try:
        transport = open_transport(service)
        started = time.time()
        with pytest.raises(paramiko.AuthenticationException):
            transport.auth_password("labuser", "wrong")
        assert time.time() - started >= 0.3
        transport.close()
    finally:
        service.stop()


def test_banner_looks_like_openssh(ssh):
    with socket.create_connection(("127.0.0.1", ssh.port), timeout=5) as sock:
        assert sock.recv(100).startswith(b"SSH-2.0-OpenSSH")


def test_failures_are_logged(ssh, caplog):
    caplog.set_level(logging.INFO)
    with pytest.raises(paramiko.AuthenticationException):
        login(ssh, password="wrong")
    assert "AUTH_FAIL 127.0.0.1 labuser" in caplog.text


def test_clients_that_hang_up_do_not_fill_the_log_but_real_errors_still_do(capsys):
    """ab and hydra cut connections mid-answer; thousands of 'Broken pipe' tracebacks would bury the server log."""
    server = web_service.Server(("127.0.0.1", 0))
    try:
        for error in (BrokenPipeError(), ConnectionResetError()):
            try:
                raise error
            except ConnectionError:
                server.handle_error(None, ("127.0.0.1", 1))
        assert capsys.readouterr().err == ""
        try:
            raise ValueError("a real bug")
        except ValueError:
            server.handle_error(None, ("127.0.0.1", 1))
        assert "a real bug" in capsys.readouterr().err
    finally:
        server.server_close()


def _read_response(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        data += sock.recv(4096)
    head, _, body = data.partition(b"\r\n\r\n")
    length = int([line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")][0])
    while len(body) < length:
        body += sock.recv(4096)
    return head.decode().lower(), body


def test_http10_keepalive_request_is_confirmed_and_the_connection_stays_open(web):
    """ab -k and old clients ask for keep-alive with HTTP/1.0 and wait for the server to confirm it."""
    with socket.create_connection(("127.0.0.1", web.port), timeout=5) as sock:
        for _ in range(2):   # the second request proves the connection really stayed open
            sock.sendall(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
            head, body = _read_response(sock)
            assert head.startswith("http/1.1 200") and "connection: keep-alive" in head and body


def test_plain_http10_request_is_not_promised_keepalive(web):
    with socket.create_connection(("127.0.0.1", web.port), timeout=5) as sock:
        sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        head, _ = _read_response(sock)
        assert "connection: keep-alive" not in head
        assert sock.recv(10) == b""   # and the server closes, as the client expects
