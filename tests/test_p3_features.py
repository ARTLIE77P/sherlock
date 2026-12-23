"""Offline tests for manifest caching, per-host rate limiting, and session reuse."""

import concurrent.futures
import json
import sys
import threading
import time
from typing import ClassVar

import pytest

from sherlock_project import sherlock as sherlock_module
from sherlock_project import sites as sites_module
from sherlock_project.notify import QueryNotify
from sherlock_project.result import QueryStatus


def _good_manifest(name="Good"):
    return {
        name: {
            "url": "https://example.com/{}",
            "urlMain": "https://example.com",
            "username_claimed": "taken",
            "errorType": "status_code",
        }
    }


class _FakeManifestResponse:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        self.text = json.dumps(payload) if payload is not None else ""

    def json(self):
        return self._payload


def test_remote_manifest_cache_fresh_hit_reports_age(monkeypatch, tmp_path, capsys):
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv(sites_module.CACHE_DIR_ENV, str(cache_dir))
    calls = []

    def fake_get(*args, **kwargs):
        calls.append(kwargs)
        return _FakeManifestResponse(
            200, _good_manifest(), headers={"ETag": '"v1"'}
        )

    monkeypatch.setattr(sites_module.requests, "get", fake_get)
    url = "https://example.com/sites.json"

    first = sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=3600)
    assert first.site_name_list() == ["Good"]
    assert len(calls) == 1
    assert any(cache_dir.glob("manifest-*.json"))

    capsys.readouterr()
    second = sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=3600)
    output = capsys.readouterr().out
    assert second.site_name_list() == ["Good"]
    assert len(calls) == 1
    assert "Using cached site list" in output
    assert "cache age:" in output


def test_remote_manifest_stale_revalidates_with_etag_304(monkeypatch, tmp_path, capsys):
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv(sites_module.CACHE_DIR_ENV, str(cache_dir))
    url = "https://example.com/sites.json"
    calls = []

    def first_get(*args, **kwargs):
        calls.append(kwargs)
        return _FakeManifestResponse(200, _good_manifest(), headers={"ETag": '"v1"'})

    monkeypatch.setattr(sites_module.requests, "get", first_get)
    sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=3600)

    cache_file = next(cache_dir.glob("manifest-*.json"))
    cached = json.loads(cache_file.read_text(encoding="utf-8"))
    cached["fetched_at"] = time.time() - 1000
    cache_file.write_text(json.dumps(cached), encoding="utf-8")

    def not_modified_get(*args, **kwargs):
        calls.append(kwargs)
        return _FakeManifestResponse(304, headers={})

    monkeypatch.setattr(sites_module.requests, "get", not_modified_get)
    capsys.readouterr()
    sites = sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=10)
    output = capsys.readouterr().out
    assert sites.site_name_list() == ["Good"]
    assert len(calls) == 2
    assert calls[-1]["headers"]["If-None-Match"] == '"v1"'
    assert "not modified" in output
    assert "cache age:" in output


def test_remote_manifest_stale_fallback_to_cache_on_failure(
    monkeypatch, tmp_path, capsys
):
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv(sites_module.CACHE_DIR_ENV, str(cache_dir))
    url = "https://example.com/sites.json"

    monkeypatch.setattr(
        sites_module.requests,
        "get",
        lambda *args, **kwargs: _FakeManifestResponse(
            200, _good_manifest(), headers={"ETag": '"v1"'}
        ),
    )
    sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=3600)

    cache_file = next(cache_dir.glob("manifest-*.json"))
    cached = json.loads(cache_file.read_text(encoding="utf-8"))
    cached["fetched_at"] = time.time() - 1000
    cache_file.write_text(json.dumps(cached), encoding="utf-8")

    def fail(*args, **kwargs):
        raise OSError("network down")

    monkeypatch.setattr(sites_module.requests, "get", fail)
    capsys.readouterr()
    sites = sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=10)
    output = capsys.readouterr().out
    assert sites.site_name_list() == ["Good"]
    assert "Using cached site list" in output
    assert "cache age:" in output


def test_remote_manifest_no_cache_forces_fetch(monkeypatch, tmp_path, capsys):
    cache_dir = tmp_path / "cache"
    monkeypatch.setenv(sites_module.CACHE_DIR_ENV, str(cache_dir))
    url = "https://example.com/sites.json"
    payloads = [_good_manifest("Old"), _good_manifest("New")]
    calls = []

    def fake_get(*args, **kwargs):
        calls.append(kwargs)
        return _FakeManifestResponse(200, payloads.pop(0), headers={"ETag": '"v1"'})

    monkeypatch.setattr(sites_module.requests, "get", fake_get)
    sites_module.SitesInformation(url, honor_exclusions=False, cache_ttl=3600)
    capsys.readouterr()

    sites = sites_module.SitesInformation(
        url, honor_exclusions=False, cache_ttl=3600, no_cache=True
    )
    output = capsys.readouterr().out
    assert sites.site_name_list() == ["New"]
    assert len(calls) == 2
    assert "If-None-Match" not in calls[-1]
    assert "Using cached site list" not in output


def test_host_limiter_concurrency_and_rate():
    limiter = sherlock_module.HostLimiter(max_concurrency=2, rate=1000.0)
    assert limiter.try_acquire("host", now=0.0) is True
    assert limiter.try_acquire("host", now=0.0) is True
    assert limiter.try_acquire("host", now=0.0) is False
    limiter.release("host")
    assert limiter.try_acquire("host", now=0.01) is True

    rate_limited = sherlock_module.HostLimiter(max_concurrency=1, rate=2.0)
    assert rate_limited.try_acquire("host", now=0.0) is True
    rate_limited.release("host")
    assert rate_limited.try_acquire("host", now=0.1) is False
    assert rate_limited.time_until_available("host", now=0.1) == pytest.approx(0.4)
    assert rate_limited.try_acquire("host", now=0.5) is True

    other_host = sherlock_module.HostLimiter(max_concurrency=1, rate=2.0)
    assert other_host.try_acquire("host-a", now=0.0) is True
    assert other_host.try_acquire("host-b", now=0.0) is True


def test_sherlock_enforces_per_host_concurrency(monkeypatch):
    active = {}
    peak = {}
    lock = threading.Lock()

    class FakeResponse:
        def __init__(self):
            self.status_code = 404
            self.text = ""
            self.encoding = "utf-8"
            self.headers = {}
            self.elapsed = 0.01
            self.url = "https://same.example/someone"

    def fake_probe(request_func, method, url, **kwargs):
        host = "same"
        with lock:
            active[host] = active.get(host, 0) + 1
            peak[host] = max(peak.get(host, 0), active[host])
        time.sleep(0.05)
        with lock:
            active[host] -= 1
        return FakeResponse()

    monkeypatch.setattr(sherlock_module, "perform_probe", fake_probe)
    site_data = {
        f"Site{i}": {
            "url": "https://same.example/{}",
            "urlMain": "https://same.example",
            "errorType": "status_code",
        }
        for i in range(6)
    }
    results = sherlock_module.sherlock(
        "someone",
        site_data,
        QueryNotify(),
        jobs=6,
        per_host_jobs=2,
        per_host_rate=10000.0,
        retries=0,
    )
    assert len(results) == 6
    assert peak["same"] <= 2


class _FakeExecutor:
    def __init__(self, response_factory):
        self.response_factory = response_factory

    def submit(self, function, *args, **kwargs):
        future = concurrent.futures.Future()
        future.set_result(self.response_factory())
        return future


class _FakeResponse:
    def __init__(self):
        self.status_code = 200
        self.text = "profile"
        self.encoding = "utf-8"
        self.headers = {}
        self.elapsed = 0.01
        self.url = "https://example.com/alice"


class _FakeUnderlying:
    def __init__(self):
        self.closed = False
        self.request = lambda *args, **kwargs: _FakeResponse()

    def close(self):
        self.closed = True


class _FakeFuturesSession:
    created: ClassVar[list] = []

    def __init__(self, max_workers, session=None):
        self.max_workers = max_workers
        self.session = session or _FakeUnderlying()
        self.executor = _FakeExecutor(_FakeResponse)
        self.closed = False
        _FakeFuturesSession.created.append(self)

    def close(self):
        self.closed = True


def test_sherlock_does_not_close_caller_owned_session(monkeypatch):
    underlying = _FakeUnderlying()
    session = _FakeFuturesSession(max_workers=2, session=underlying)
    monkeypatch.setattr(
        sherlock_module.requests,
        "session",
        lambda: (_ for _ in ()).throw(AssertionError("should not create session")),
    )
    site_data = {
        "Example": {
            "url": "https://example.com/{}",
            "urlMain": "https://example.com",
            "errorType": "status_code",
            "errorCode": [404],
        }
    }

    results = sherlock_module.sherlock(
        "alice",
        site_data,
        QueryNotify(),
        futures_session=session,
        per_host_rate=10000.0,
    )
    assert results["Example"]["status"].status is QueryStatus.CLAIMED
    assert session.closed is False
    assert underlying.closed is False


def test_main_reuses_and_closes_one_session(monkeypatch, tmp_path):
    _FakeFuturesSession.created = []
    underlying = _FakeUnderlying()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sherlock_module.requests, "session", lambda: underlying)
    monkeypatch.setattr(sherlock_module, "SherlockFuturesSession", _FakeFuturesSession)
    monkeypatch.setattr(sherlock_module.signal, "signal", lambda *args: None)
    seen = []

    def fake_sherlock(username, site_data, query_notify, **kwargs):
        seen.append(kwargs.get("futures_session"))
        return {}

    monkeypatch.setattr(sherlock_module, "sherlock", fake_sherlock)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sherlock",
            "--local",
            "--no-version-check",
            "--site",
            "GitHub",
            "alice",
            "bob",
        ],
    )
    sherlock_module.main()

    assert len(_FakeFuturesSession.created) == 1
    shared = _FakeFuturesSession.created[0]
    assert seen == [shared, shared]
    assert shared.closed is True
    assert underlying.closed is True


def test_main_closes_session_when_sherlock_raises(monkeypatch, tmp_path):
    _FakeFuturesSession.created = []
    underlying = _FakeUnderlying()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sherlock_module.requests, "session", lambda: underlying)
    monkeypatch.setattr(sherlock_module, "SherlockFuturesSession", _FakeFuturesSession)
    monkeypatch.setattr(sherlock_module.signal, "signal", lambda *args: None)

    def fail(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(sherlock_module, "sherlock", fail)
    monkeypatch.setattr(
        sys,
        "argv",
        ["sherlock", "--local", "--no-version-check", "--site", "GitHub", "alice"],
    )
    with pytest.raises(RuntimeError, match="boom"):
        sherlock_module.main()

    assert _FakeFuturesSession.created[0].closed is True
    assert underlying.closed is True
