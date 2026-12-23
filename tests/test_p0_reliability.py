"""Offline regression tests for the P0 reliability fixes."""

import copy
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest
import requests

from sherlock_project import sites as sites_module
from sherlock_project.notify import QueryNotify
from sherlock_project.result import QueryStatus
from sherlock_project.sherlock import (
    MAX_RESPONSE_TEXT_BYTES,
    evaluate_query_status,
    request_with_retries,
    sherlock,
)


class _MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _handle(self):
        path = urlparse(self.path).path
        self.server.requests.append((self.command, path))
        route = self.server.routes.get(path)
        if route is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        status, headers, body = route(self.command)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle


@pytest.fixture
def mock_server():
    servers = []

    def start(routes):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        httpd.routes = routes
        httpd.requests = []
        httpd.daemon_threads = True
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        servers.append(httpd)
        host, port = httpd.server_address
        return httpd, f"http://{host}:{port}"

    yield start

    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


class _RecordingNotify(QueryNotify):
    def __init__(self):
        super().__init__()
        self.started = []
        self.results = []
        self.times = []

    def start(self, message=None):
        self.started.append(message)

    def update(self, result):
        self.results.append(result)
        self.times.append(time.monotonic())


def _site(url, **overrides):
    site = {
        "url": url,
        "urlMain": url,
        "errorType": "status_code",
        "errorCode": [404],
        "username_claimed": "tester",
        "request_method": "GET",
    }
    site.update(overrides)
    return site


class _FakeResponse:
    def __init__(self, status_code, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self.closed = False

    def close(self):
        self.closed = True


@pytest.mark.parametrize(
    "status_code,text,error_type,error_msg,error_code,expected",
    [
        (429, "", ["status_code"], None, [404], QueryStatus.UNKNOWN),
        (500, "", ["status_code"], None, [404], QueryStatus.UNKNOWN),
        (503, "", ["response_url"], None, None, QueryStatus.UNKNOWN),
        (503, "not found", ["message"], "not found", None, QueryStatus.UNKNOWN),
        (429, "not found", ["message"], "not found", None, QueryStatus.UNKNOWN),
        (404, "generic error page", ["message"], "user not found", None, QueryStatus.UNKNOWN),
        (403, "generic error page", ["message"], "user not found", None, QueryStatus.UNKNOWN),
        (200, "user not found", ["message"], "user not found", None, QueryStatus.AVAILABLE),
        (200, "profile page", ["message"], "user not found", None, QueryStatus.CLAIMED),
        (204, "", ["status_code"], None, [404], QueryStatus.UNKNOWN),
        (204, "", ["status_code"], None, [204], QueryStatus.AVAILABLE),
        (200, "", ["status_code"], None, [404], QueryStatus.CLAIMED),
        (404, "", ["status_code"], None, [404], QueryStatus.AVAILABLE),
        (200, "", ["response_url"], None, None, QueryStatus.CLAIMED),
        (404, "", ["response_url"], None, None, QueryStatus.AVAILABLE),
        (200, '<span id="challenge-error-text">', ["status_code"], None, [404], QueryStatus.WAF),
        (200, "", ["unsupported"], None, None, QueryStatus.UNKNOWN),
    ],
)
def test_status_matrix(status_code, text, error_type, error_msg, error_code, expected):
    status, context = evaluate_query_status(
        status_code,
        text,
        error_type,
        error_msg=error_msg,
        error_code=error_code,
        social_network="MockSite",
    )
    assert status is expected
    if expected is QueryStatus.UNKNOWN:
        assert context is not None


def test_request_with_retries_honors_retry_after():
    calls = []
    responses = [
        _FakeResponse(429, {"Retry-After": "0.5"}),
        _FakeResponse(200),
    ]
    sleeps = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url))
        return responses.pop(0)

    response = request_with_retries(
        fake_request,
        "GET",
        "http://example.invalid",
        headers={},
        retries=1,
        sleep_fn=sleeps.append,
    )
    assert response.status_code == 200
    assert len(calls) == 2
    assert sleeps == [0.5]


@pytest.mark.parametrize(
    "method,outcome,expected_calls,expected_status",
    [
        ("GET", [_FakeResponse(503), _FakeResponse(200)], 2, 200),
        ("POST", [_FakeResponse(503), _FakeResponse(200)], 1, 503),
        ("POST", [_FakeResponse(429), _FakeResponse(200)], 2, 200),
        ("HEAD", [_FakeResponse(501), _FakeResponse(200)], 1, 501),
    ],
)
def test_retry_policy_matrix(method, outcome, expected_calls, expected_status):
    calls = []

    def fake_request(method_name, url, **kwargs):
        calls.append(method_name)
        return outcome[len(calls) - 1]

    response = request_with_retries(
        fake_request,
        method,
        "http://example.invalid",
        headers={},
        retries=2,
        sleep_fn=lambda delay: None,
    )
    assert len(calls) == expected_calls
    assert response.status_code == expected_status


def test_retry_connection_error_allowed_for_post():
    calls = []

    def fake_request(method_name, url, **kwargs):
        calls.append(method_name)
        if len(calls) == 1:
            raise requests.exceptions.ConnectionError("boom")
        return _FakeResponse(200)

    response = request_with_retries(
        fake_request,
        "POST",
        "http://example.invalid",
        headers={},
        retries=1,
        sleep_fn=lambda delay: None,
    )
    assert response.status_code == 200
    assert calls == ["POST", "POST"]


def test_retry_timeout_not_allowed_for_post():
    calls = []

    def fake_request(method_name, url, **kwargs):
        calls.append(method_name)
        raise requests.exceptions.ReadTimeout("slow")

    with pytest.raises(requests.exceptions.ReadTimeout):
        request_with_retries(
            fake_request,
            "POST",
            "http://example.invalid",
            headers={},
            retries=2,
            sleep_fn=lambda delay: None,
        )
    assert calls == ["POST"]


def test_retry_timeout_allowed_for_get():
    calls = []

    def fake_request(method_name, url, **kwargs):
        calls.append(method_name)
        if len(calls) == 1:
            raise requests.exceptions.ReadTimeout("slow")
        return _FakeResponse(200)

    response = request_with_retries(
        fake_request,
        "GET",
        "http://example.invalid",
        headers={},
        retries=1,
        sleep_fn=lambda delay: None,
    )
    assert response.status_code == 200
    assert calls == ["GET", "GET"]


@pytest.mark.parametrize("head_status", [405, 501])
def test_head_fallback_to_get_integration(mock_server, head_status):
    def route(method):
        if method == "HEAD":
            return head_status, {}, ""
        return 200, {}, "profile"

    httpd, base_url = mock_server({"/user": route})
    site_data = {
        "MockSite": {
            "url": f"{base_url}/user",
            "urlMain": base_url,
            "errorType": "status_code",
            "errorCode": [404],
            "username_claimed": "tester",
        }
    }
    notify = _RecordingNotify()
    results = sherlock("tester", site_data, notify, timeout=2, retries=2)
    assert results["MockSite"]["status"].status is QueryStatus.CLAIMED
    assert httpd.requests == [("HEAD", "/user"), ("GET", "/user")]


def test_429_retry_after_integration(mock_server):
    calls = {"count": 0}

    def route(method):
        calls["count"] += 1
        if calls["count"] == 1:
            return 429, {"Retry-After": "0.15"}, "slow down"
        return 200, {}, "profile"

    _, base_url = mock_server({"/user": route})
    site_data = {"MockSite": _site(f"{base_url}/user")}
    notify = _RecordingNotify()
    started = time.monotonic()
    results = sherlock("tester", site_data, notify, timeout=2, retries=1)
    elapsed = time.monotonic() - started
    assert results["MockSite"]["status"].status is QueryStatus.CLAIMED
    assert calls["count"] == 2
    assert elapsed >= 0.12


def test_5xx_get_retried_and_post_not_retried(mock_server):
    get_calls = {"count": 0}
    post_calls = {"count": 0}

    def get_route(method):
        get_calls["count"] += 1
        if get_calls["count"] == 1:
            return 503, {}, "unavailable"
        return 200, {}, "profile"

    def post_route(method):
        post_calls["count"] += 1
        return 503, {}, "unavailable"

    _, base_url = mock_server({"/get": get_route, "/post": post_route})
    notify = _RecordingNotify()

    get_results = sherlock(
        "tester",
        {"GetSite": _site(f"{base_url}/get")},
        notify,
        timeout=2,
        retries=1,
    )
    assert get_results["GetSite"]["status"].status is QueryStatus.CLAIMED
    assert get_calls["count"] == 2

    post_results = sherlock(
        "tester",
        {"PostSite": _site(f"{base_url}/post", request_method="POST")},
        notify,
        timeout=2,
        retries=2,
    )
    assert post_results["PostSite"]["status"].status is QueryStatus.UNKNOWN
    assert post_calls["count"] == 1


def test_completion_order_and_first_result_latency(mock_server):
    def slow_route(method):
        time.sleep(0.8)
        return 200, {}, "slow profile"

    def fast_route(method):
        return 200, {}, "fast profile"

    _, base_url = mock_server({"/slow": slow_route, "/fast": fast_route})
    site_data = {
        "SlowSite": _site(f"{base_url}/slow"),
        "FastSite": _site(f"{base_url}/fast"),
    }
    notify = _RecordingNotify()
    started = time.monotonic()
    results = sherlock("tester", site_data, notify, timeout=3, retries=0)
    first_latency = notify.times[0] - started

    assert [result.site_name for result in notify.results] == ["FastSite", "SlowSite"]
    assert first_latency < 0.5
    assert list(results.keys()) == ["SlowSite", "FastSite"]


def test_ordered_output_preserves_site_order(mock_server):
    def slow_route(method):
        time.sleep(0.5)
        return 200, {}, "slow profile"

    def fast_route(method):
        return 200, {}, "fast profile"

    _, base_url = mock_server({"/slow": slow_route, "/fast": fast_route})
    site_data = {
        "SlowSite": _site(f"{base_url}/slow"),
        "FastSite": _site(f"{base_url}/fast"),
    }
    notify = _RecordingNotify()
    sherlock("tester", site_data, notify, timeout=3, retries=0, ordered=True)
    assert [result.site_name for result in notify.results] == ["SlowSite", "FastSite"]


def test_site_data_unchanged_and_response_text_not_saved(mock_server):
    def route(method):
        return 200, {}, "profile page"

    _, base_url = mock_server({"/user": route})
    site_data = {"MockSite": _site(f"{base_url}/user")}
    original = copy.deepcopy(site_data)
    notify = _RecordingNotify()

    results = sherlock("tester", site_data, notify, timeout=2, retries=0)

    assert site_data == original
    assert "request_future" not in site_data["MockSite"]
    assert results["MockSite"]["status"].status is QueryStatus.CLAIMED
    assert results["MockSite"]["response_text"] == ""


def test_response_text_truncated_only_with_dump_response(mock_server, capsys):
    big_body = "A" * (MAX_RESPONSE_TEXT_BYTES + 4096)

    def route(method):
        return 200, {}, big_body

    _, base_url = mock_server({"/big": route})
    site_data = {"MockSite": _site(f"{base_url}/big")}
    notify = _RecordingNotify()

    results = sherlock(
        "tester",
        site_data,
        notify,
        dump_response=True,
        timeout=2,
        retries=0,
    )
    stdout = capsys.readouterr().out

    assert "BEGIN RESPONSE TEXT" in stdout
    assert "truncated" in stdout
    assert len(results["MockSite"]["response_text"]) == MAX_RESPONSE_TEXT_BYTES


def test_remote_manifest_failure_falls_back_to_bundled_data(monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise requests.exceptions.ConnectionError("offline")

    monkeypatch.setattr(sites_module.requests, "get", fail)
    sites = sites_module.SitesInformation(honor_exclusions=False)
    output = capsys.readouterr().out

    assert "Warning" in output
    assert "Falling back" in output
    assert "GitHub" in {site.name for site in sites}


def test_explicit_remote_manifest_failure_does_not_fall_back(monkeypatch):
    def fail(*args, **kwargs):
        raise requests.exceptions.ConnectionError("offline")

    monkeypatch.setattr(sites_module.requests, "get", fail)
    with pytest.raises(requests.exceptions.ConnectionError):
        sites_module.SitesInformation(
            data_file_path="https://example.invalid/data.json",
            honor_exclusions=False,
        )


def test_pandas_is_not_imported_with_sherlock_module():
    code = (
        "import sys\n"
        "import sherlock_project.sherlock\n"
        "assert 'pandas' not in sys.modules\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
