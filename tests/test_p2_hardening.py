"""Offline regression tests for remaining hardening fixes."""

import csv
import json
import os
import sys
import threading
import time
from argparse import ArgumentTypeError

import pytest
from openpyxl import load_workbook

from sherlock_project import sherlock as sherlock_module
from sherlock_project import sites as sites_module
from sherlock_project.notify import QueryNotify, QueryNotifyPrint
from sherlock_project.result import QueryResult, QueryStatus
from sherlock_project.sherlock import (
    XLSX_ILLEGAL_CHARACTERS_RE,
    evaluate_query_status,
    handler,
    jobs_check,
    normalize_error_types,
    pull_request_manifest_url,
    report_path,
    safe_result_filename,
    sherlock,
    spreadsheet_safe,
    timeout_check,
    url_host_is_valid,
    write_csv_report,
    write_xlsx_report,
    xlsx_cell,
    xlsx_hyperlink,
    xlsx_safe,
)
from sherlock_project.sites import SiteInformation, SitesInformation


def test_timeout_check_rejects_invalid_values():
    for value in ("abc", "inf", "-inf", "nan", "0", "-1", "1e300"):
        with pytest.raises(ArgumentTypeError):
            timeout_check(value)


def test_timeout_check_accepts_valid_values():
    assert timeout_check("1") == 1.0
    assert timeout_check("0.5") == 0.5
    assert timeout_check("60") == 60.0


def test_normalize_error_types_and_status_code_response_url_combination(monkeypatch):
    assert normalize_error_types("message") == {"message"}
    assert normalize_error_types(["status_code", "response_url"]) == {
        "status_code",
        "response_url",
    }

    captured = {}

    class FakeResponse:
        def __init__(self, status_code):
            self.status_code = status_code
            self.text = ""
            self.encoding = "utf-8"
            self.headers = {}
            self.elapsed = 0.01
            self.url = "https://example.test/someone"

    def fake_probe(request_func, method, url, **kwargs):
        captured["method"] = method
        captured["allow_redirects"] = kwargs["allow_redirects"]
        return FakeResponse(200)

    monkeypatch.setattr(sherlock_module, "perform_probe", fake_probe)
    site_data = {
        "Example": {
            "urlMain": "https://example.test",
            "url": "https://example.test/{}",
            "errorType": ["status_code", "response_url"],
            "errorUrl": "https://example.test/missing",
        }
    }
    results = sherlock("someone", site_data, QueryNotify())
    assert captured == {"method": "GET", "allow_redirects": False}
    assert results["Example"]["status"].status is QueryStatus.CLAIMED

    # Combined status_code + response_url logic also handles a missing profile.
    monkeypatch.setattr(
        sherlock_module,
        "perform_probe",
        lambda *args, **kwargs: FakeResponse(404),
    )
    results = sherlock("someone", site_data, QueryNotify())
    assert results["Example"]["status"].status is QueryStatus.AVAILABLE


def test_response_url_uses_error_url_when_response_lands_on_error_page():
    status, _ = evaluate_query_status(
        200,
        "",
        ["response_url"],
        response_url="https://example.test/missing",
        error_url="https://example.test/missing",
    )
    assert status is QueryStatus.AVAILABLE
    status, _ = evaluate_query_status(
        200,
        "",
        ["response_url"],
        response_url="https://example.test/someone",
        error_url="https://example.test/missing",
    )
    assert status is QueryStatus.CLAIMED


def test_site_information_preserves_explicit_unclaimed_username():
    site = SiteInformation(
        "Example",
        "https://example.com",
        "https://example.com/{}",
        "claimed-user",
        {"urlMain": "https://example.com"},
        False,
        username_unclaimed="available-user",
    )
    assert site.username_unclaimed == "available-user"


def test_jobs_check_validation():
    assert jobs_check("1") == 1
    assert jobs_check("8") == 8
    for value in ("0", "-1", "abc"):
        with pytest.raises(ArgumentTypeError):
            jobs_check(value)


def test_jobs_limits_inflight_requests(monkeypatch):
    active = 0
    peak = 0
    lock = threading.Lock()

    class FakeResponse:
        def __init__(self):
            self.status_code = 404
            self.text = ""
            self.encoding = "utf-8"
            self.headers = {}
            self.elapsed = 0.01
            self.url = "https://example.test/someone"

    def fake_probe(request_func, method, url, **kwargs):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.03)
        with lock:
            active -= 1
        return FakeResponse()

    monkeypatch.setattr(sherlock_module, "perform_probe", fake_probe)
    site_data = {
        f"Site{i}": {
            "urlMain": "https://example.test",
            "url": "https://example.test/{}",
            "errorType": "status_code",
        }
        for i in range(4)
    }
    results = sherlock("someone", site_data, QueryNotify(), jobs=1, retries=0)
    assert len(results) == 4
    assert peak == 1


def test_build_and_dependency_cleanup():
    root = os.path.dirname(sherlock_module.__file__)
    with open(os.path.join(root, "..", "pyproject.toml"), encoding="utf-8") as file:
        pyproject = file.read()
    with open(os.path.join(root, "..", "Dockerfile"), encoding="utf-8") as file:
        dockerfile = file.read()
    assert "certifi" not in pyproject
    assert "stem =" not in pyproject
    assert 'python = "<3.11"' in pyproject
    assert "AS build" not in dockerfile
    assert "SHERLOCK_ENV" not in dockerfile


def test_url_host_is_valid():
    assert url_host_is_valid("https://blue.example.com") is True
    assert url_host_is_valid("https://example.com/blue.") is True
    assert url_host_is_valid("https://blue..example.com") is False
    assert url_host_is_valid("https://.example.com") is False
    assert url_host_is_valid("https://" + "a" * 64 + ".example.com") is False


@pytest.mark.parametrize("username", ["alice.", ".alice", "a" * 70])
def test_invalid_host_username_is_illegal_without_request(username):
    site_data = {
        "SubdomainExample": {
            "url": "https://{}.example.invalid",
            "urlMain": "https://example.invalid",
            "errorType": "status_code",
            "username_claimed": "blue",
        }
    }
    results = sherlock(username, site_data, QueryNotify(), timeout=1)
    assert results["SubdomainExample"]["status"].status is QueryStatus.ILLEGAL


def test_bundled_manifest_hosts_are_valid_for_claimed_usernames():
    with open(sites_module.PACKAGED_DATA_PATH, encoding="utf-8") as data_file:
        manifest = json.load(data_file)
    manifest.pop("$schema", None)
    for name, info in manifest.items():
        claimed = info["username_claimed"]
        url = info["url"].replace("{}", claimed)
        assert url_host_is_valid(url), name


@pytest.mark.parametrize(
    "username,expected",
    [("blue", "blue"), ("../poc", "poc"), ("/tmp/x", "x"), ("a\\b", "b"), ("D:evil", "D_evil")],
)
def test_safe_result_filename(username, expected):
    assert safe_result_filename(username) == expected


@pytest.mark.parametrize("username", ["..", ".", "a/", "", "a\x00b"])
def test_safe_result_filename_rejects_unusable(username):
    with pytest.raises(ValueError):
        safe_result_filename(username)


def test_report_path_sanitizes_and_prefixes():
    assert report_path("blue", "csv") == "blue.csv"
    assert report_path("../blue", "xlsx", folderoutput="out") == os.path.join("out", "blue.xlsx")
    assert report_path("blue", "csv", output="custom.csv") == "custom.csv"
    assert report_path("blue", "txt", prefix="run1_") == "run1_blue.txt"
    assert report_path("blue", "txt", folderoutput="out", prefix="../x_") == os.path.join(
        "out", "x_blue.txt"
    )


def test_pull_request_manifest_url():
    with pytest.raises(LookupError):
        pull_request_manifest_url(404, {"message": "Not Found"})
    with pytest.raises(RuntimeError):
        pull_request_manifest_url(403, {"message": "API rate limit exceeded"})
    with pytest.raises(RuntimeError):
        pull_request_manifest_url(200, {"message": "no sha"})
    payload = {"message": "not an error", "head": {"sha": "abc123"}}
    assert pull_request_manifest_url(200, payload).endswith(
        "/abc123/sherlock_project/resources/data.json"
    )


def test_sigint_handler_exits_immediately(monkeypatch):
    calls = []
    monkeypatch.setattr(sherlock_module.os, "_exit", lambda code: calls.append(code))
    handler(2, None)
    assert calls == [130]


def test_xlsx_helpers_strip_control_chars_and_neutralize_formulas():
    assert xlsx_safe("ab\x08cd") == "abcd"
    assert xlsx_safe("ab\x00\x0b\x1fcd") == "abcd"
    assert xlsx_safe("café-user_123") == "café-user_123"
    assert XLSX_ILLEGAL_CHARACTERS_RE.search("café") is None
    assert spreadsheet_safe("=1+1") == "'=1+1"
    assert spreadsheet_safe("+1") == "'+1"
    assert spreadsheet_safe("-1") == "'-1"
    assert spreadsheet_safe("@x") == "'@x"
    assert spreadsheet_safe("a=b") == "a=b"
    assert spreadsheet_safe("") == ""
    assert xlsx_cell("=\x081+1") == "'=1+1"
    assert xlsx_hyperlink('https://example.com/user/a"b') == (
        '=HYPERLINK("https://example.com/user/a""b")'
    )
    assert xlsx_hyperlink("https://example.com/a\x08b") == (
        '=HYPERLINK("https://example.com/ab")'
    )


def test_csv_and_xlsx_reports_neutralize_formula_values(tmp_path):
    results = {
        "Site": {
            "url_main": "https://example.com/",
            "url_user": "=HYPERLINK(\"https://evil.example/\")",
            "status": QueryResult(
                "=1+1",
                "Site",
                "https://example.com/",
                QueryStatus.CLAIMED,
                query_time=0.1,
            ),
            "http_status": 200,
            "response_text": "",
        }
    }
    csv_file = tmp_path / "report.csv"
    write_csv_report(str(csv_file), "=1+1", results)
    with open(csv_file, newline="", encoding="utf-8") as report:
        rows = list(csv.reader(report))
    assert rows[1][0] == "'=1+1"
    assert rows[1][3] == "'=HYPERLINK(\"https://evil.example/\")"

    xlsx_file = tmp_path / "report.xlsx"
    write_xlsx_report(str(xlsx_file), "=1+1", results)
    sheet = load_workbook(xlsx_file).active
    username_cell = sheet.cell(row=2, column=1)
    assert username_cell.data_type == "s"
    assert username_cell.value == "'=1+1"
    assert sheet.cell(row=2, column=4).data_type == "f"


def test_notify_count_is_per_instance_and_resets(capsys):
    def make_result(username, site):
        return QueryResult(
            username,
            site,
            f"https://example.com/{username}",
            QueryStatus.CLAIMED,
        )

    first = QueryNotifyPrint()
    second = QueryNotifyPrint()
    first.update(make_result("u1", "site1"))
    first.update(make_result("u1", "site2"))
    second.update(make_result("u2", "site1"))
    first.finish()
    assert "completed with" in capsys.readouterr().out
    second.finish()
    assert "completed with" in capsys.readouterr().out
    first.update(make_result("u2", "site1"))
    first.finish()
    assert "completed with" in capsys.readouterr().out


def test_username_is_encoded_in_urls(monkeypatch):
    requested = []

    class FakeResponse:
        def __init__(self):
            self.status_code = 404
            self.text = ""
            self.encoding = "utf-8"
            self.headers = {}
            self.elapsed = 0.01

    def fake_probe(request_func, method, url, **kwargs):
        requested.append(url)
        return FakeResponse()

    monkeypatch.setattr(sherlock_module, "perform_probe", fake_probe)
    site_data = {
        "Example": {
            "urlMain": "https://example.com",
            "url": "https://example.com/{}",
            "errorType": "status_code",
        }
    }
    results = sherlock("a/b?c#d e", site_data, QueryNotify())
    assert results["Example"]["url_user"] == "https://example.com/a%2Fb%3Fc%23d%20e"
    assert requested == ["https://example.com/a%2Fb%3Fc%23d%20e"]


def test_exclusions_are_case_insensitive_and_warn_on_non_200(monkeypatch, tmp_path, capsys):
    manifest = {
        "Reddit": {
            "url": "https://reddit.com/{}",
            "urlMain": "https://reddit.com",
            "username_claimed": "reddit",
            "errorType": "status_code",
        },
        "Twitter": {
            "url": "https://twitter.com/{}",
            "urlMain": "https://twitter.com",
            "username_claimed": "twitter",
            "errorType": "status_code",
        },
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    class FakeResponse:
        def __init__(self, status_code, text=""):
            self.status_code = status_code
            self.text = text

    monkeypatch.setattr(
        sites_module.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(200, "Reddit\nTwitter\n"),
    )
    sites = SitesInformation(
        data_file_path=str(manifest_path),
        do_not_exclude=["reddit"],
    )
    assert "Reddit" in sites.sites
    assert "Twitter" not in sites.sites

    monkeypatch.setattr(
        sites_module.requests,
        "get",
        lambda *args, **kwargs: FakeResponse(403),
    )
    sites = SitesInformation(data_file_path=str(manifest_path))
    output = capsys.readouterr().out
    assert "Warning: Could not load exclusions" in output
    assert "Reddit" in sites.sites


class _ManifestResponse:
    def __init__(self, payload, status_code=200):
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


def test_remote_manifest_skips_unknown_entries(monkeypatch, capsys):
    good = {
        "url": "https://example.com/{}",
        "urlMain": "https://example.com",
        "username_claimed": "taken",
        "errorType": "status_code",
    }
    payload = {"$schema": "x", "Good": good, "Newer": {**good, "errorType": "json_path"}}
    monkeypatch.setattr(
        sites_module.requests,
        "get",
        lambda *args, **kwargs: _ManifestResponse(payload),
    )
    loaded = SitesInformation("https://example.com/sites.json", honor_exclusions=False)
    output = capsys.readouterr().out
    assert loaded.site_name_list() == ["Good"]
    assert "Skipping 1 site(s)" in output
    assert "Newer" in output and "unknown errorType 'json_path'" in output


def test_remote_manifest_without_usable_entries_is_an_error(monkeypatch):
    payload = {
        "Newer": {
            "url": "https://example.com/{}",
            "urlMain": "https://example.com",
            "username_claimed": "taken",
            "errorType": "json_path",
        }
    }
    monkeypatch.setattr(
        sites_module.requests,
        "get",
        lambda *args, **kwargs: _ManifestResponse(payload),
    )
    with pytest.raises(ValueError, match="no entries"):
        SitesInformation("https://example.com/sites.json", honor_exclusions=False)


def _p2_results(status=QueryStatus.CLAIMED):
    return {
        "Site": {
            "url_main": "https://example.com/",
            "url_user": "https://example.com/tester",
            "status": QueryResult(
                "tester", "Site", "https://example.com/tester", status, query_time=0.1
            ),
            "http_status": 200,
            "response_text": "",
        }
    }


def _run_main_p2(monkeypatch, tmp_path, argv, fake_sherlock=None):
    monkeypatch.chdir(tmp_path)
    calls = []

    def default_fake(username, site_data, query_notify, **kwargs):
        calls.append(username)
        return _p2_results()

    monkeypatch.setattr(sherlock_module, "sherlock", fake_sherlock or default_fake)
    monkeypatch.setattr(sherlock_module.signal, "signal", lambda *a: None)
    monkeypatch.setattr(
        sys,
        "argv",
        ["sherlock", "--local", "--no-version-check", "--site", "GitHub", *argv],
    )
    return calls


def test_main_rejects_wildcard_with_output_before_search(monkeypatch, tmp_path, capsys):
    calls = _run_main_p2(monkeypatch, tmp_path, ["--output", "out.txt", "bl{?}ue"])
    with pytest.raises(SystemExit) as exc:
        sherlock_module.main()
    assert exc.value.code == 1
    assert "single username" in capsys.readouterr().out
    assert calls == []
    assert not (tmp_path / "out.txt").exists()


def test_main_path_traversal_username_stays_in_cwd(monkeypatch, tmp_path):
    _run_main_p2(monkeypatch, tmp_path, ["--txt", "../escaped"])
    sherlock_module.main()
    assert (tmp_path / "escaped.txt").is_file()
    assert not (tmp_path.parent / "escaped.txt").exists()


def test_main_refuses_usernames_sharing_report_file(monkeypatch, tmp_path, capsys):
    calls = _run_main_p2(monkeypatch, tmp_path, ["--csv", "team/bob", "bob"])
    with pytest.raises(SystemExit) as exc:
        sherlock_module.main()
    assert exc.value.code == 1
    assert "'team/bob' and 'bob'" in capsys.readouterr().out
    assert calls == []


def test_main_filename_prefix_and_short_folder_flag(monkeypatch, tmp_path):
    _run_main_p2(
        monkeypatch,
        tmp_path,
        ["--txt", "-f", "out", "--filename-prefix", "run1_", "blue"],
    )
    sherlock_module.main()
    assert (tmp_path / "out" / "run1_blue.txt").is_file()


def test_main_unwritable_output_fails_soft(monkeypatch, tmp_path, capsys):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    calls = []

    def fake_sherlock(username, site_data, query_notify, **kwargs):
        calls.append(username)
        query_notify.start(username)
        return _p2_results(status=QueryStatus.UNKNOWN)

    _run_main_p2(
        monkeypatch,
        tmp_path,
        ["--txt", "--folderoutput", str(blocker), "first", "second"],
        fake_sherlock=fake_sherlock,
    )
    with pytest.raises(SystemExit) as exc:
        sherlock_module.main()
    captured = capsys.readouterr()
    assert exc.value.code == 1
    assert "could not write txt report" in captured.err
    assert "Traceback" not in captured.err
    assert calls == ["first", "second"]


def test_main_warns_when_all_queries_failed(monkeypatch, tmp_path, capsys):
    results = _p2_results(status=QueryStatus.UNKNOWN)
    results["Illegal"] = {
        "url_main": "https://example.com/",
        "url_user": "",
        "status": QueryResult("tester", "Illegal", "", QueryStatus.ILLEGAL),
        "http_status": "",
        "response_text": "",
    }
    _run_main_p2(
        monkeypatch,
        tmp_path,
        ["blue"],
        fake_sherlock=lambda *args, **kwargs: results,
    )
    sherlock_module.main()
    assert "all 1 site queries failed" in capsys.readouterr().err
