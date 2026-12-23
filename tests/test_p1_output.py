"""Offline regression tests for P1 output, XLSX formula safety, and proxy redaction."""

import csv
import os
import sys

import pytest
from openpyxl import load_workbook

from sherlock_project import sherlock as sherlock_module
from sherlock_project.notify import QueryNotifyPrint
from sherlock_project.result import QueryResult, QueryStatus
from sherlock_project.sherlock import (
    excel_hyperlink,
    redact_proxy_url,
    report_path,
    write_xlsx_report,
)


def _result(site, status, query_time=0.25, url_user="https://example.com/tester"):
    return {
        "url_main": "https://example.com/",
        "url_user": url_user,
        "status": QueryResult(
            username="tester",
            site_name=site,
            site_url_user=url_user,
            status=status,
            query_time=query_time,
        ),
        "http_status": 200 if status is QueryStatus.CLAIMED else 404,
        "response_text": "",
    }


def _sample_results():
    return {
        "ClaimedSite": _result("ClaimedSite", QueryStatus.CLAIMED),
        "AvailableSite": _result(
            "AvailableSite",
            QueryStatus.AVAILABLE,
            query_time=None,
            url_user="https://example.com/available",
        ),
    }


def _run_main(monkeypatch, tmp_path, argv, results=None, capsys=None):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sherlock_module,
        "sherlock",
        lambda username, site_data, query_notify, **kwargs: (
            _sample_results() if results is None else results
        ),
    )
    monkeypatch.setattr(sherlock_module.signal, "signal", lambda *a: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sherlock",
            "--local",
            "--no-version-check",
            "--site",
            "GitHub",
            *argv,
        ],
    )
    sherlock_module.main()
    if capsys is not None:
        return capsys.readouterr().out
    return None


def test_report_path_resolution():
    assert report_path("blue", "txt") == "blue.txt"
    assert report_path("blue", "csv", folderoutput="out") == os.path.join("out", "blue.csv")
    assert report_path("blue", "xlsx", folderoutput="out") == os.path.join("out", "blue.xlsx")
    assert report_path("blue", "txt", output="custom.txt") == "custom.txt"
    assert report_path("blue", "csv", output="custom.csv") == "custom.csv"
    assert report_path("blue", "xlsx", output="custom.xlsx") == "custom.xlsx"


def test_output_without_format_writes_txt(monkeypatch, tmp_path):
    _run_main(monkeypatch, tmp_path, ["--output", "custom.txt", "blue"])

    assert (tmp_path / "custom.txt").is_file()
    content = (tmp_path / "custom.txt").read_text(encoding="utf-8")
    assert "https://example.com/tester" in content
    assert "https://example.com/available" not in content
    assert "Total Websites Username Detected On : 1" in content
    assert not (tmp_path / "blue.txt").exists()


def test_output_is_honored_by_csv_and_xlsx(monkeypatch, tmp_path):
    _run_main(monkeypatch, tmp_path, ["--csv", "--output", "custom.csv", "blue"])
    csv_path = tmp_path / "custom.csv"
    assert csv_path.is_file()
    with open(csv_path, newline="", encoding="utf-8") as csv_file:
        rows = list(csv.reader(csv_file))
    assert rows[0][0] == "username"
    assert {row[1] for row in rows[1:]} == {"ClaimedSite"}
    assert not (tmp_path / "blue.csv").exists()

    _run_main(monkeypatch, tmp_path, ["--xlsx", "--output", "custom.xlsx", "blue"])
    xlsx_path = tmp_path / "custom.xlsx"
    assert xlsx_path.is_file()
    assert not (tmp_path / "blue.xlsx").exists()


def test_folderoutput_is_honored_by_all_formats(monkeypatch, tmp_path):
    _run_main(
        monkeypatch,
        tmp_path,
        ["--txt", "--csv", "--xlsx", "--folderoutput", "results", "blue"],
    )

    for extension in ("txt", "csv", "xlsx"):
        assert (tmp_path / "results" / f"blue.{extension}").is_file()
        assert not (tmp_path / f"blue.{extension}").exists()


def _read_csv_sites(path):
    with open(path, newline="", encoding="utf-8") as csv_file:
        rows = list(csv.reader(csv_file))
    return {row[1] for row in rows[1:]}


def test_export_scope_controlled_only_by_export_all(monkeypatch, tmp_path):
    _run_main(
        monkeypatch,
        tmp_path,
        ["--csv", "--output", "default.csv", "blue"],
    )
    assert _read_csv_sites(tmp_path / "default.csv") == {"ClaimedSite"}

    _run_main(
        monkeypatch,
        tmp_path,
        ["--csv", "--print-all", "--output", "print_all.csv", "blue"],
    )
    assert _read_csv_sites(tmp_path / "print_all.csv") == {"ClaimedSite"}

    _run_main(
        monkeypatch,
        tmp_path,
        ["--csv", "--no-print-found", "--output", "no_found.csv", "blue"],
    )
    assert _read_csv_sites(tmp_path / "no_found.csv") == {"ClaimedSite"}

    _run_main(
        monkeypatch,
        tmp_path,
        ["--csv", "--export-all", "--output", "export_all.csv", "blue"],
    )
    assert _read_csv_sites(tmp_path / "export_all.csv") == {
        "ClaimedSite",
        "AvailableSite",
    }

    _run_main(
        monkeypatch,
        tmp_path,
        [
            "--csv",
            "--export-all",
            "--no-print-found",
            "--output",
            "export_all_hidden.csv",
            "blue",
        ],
    )
    assert _read_csv_sites(tmp_path / "export_all_hidden.csv") == {
        "ClaimedSite",
        "AvailableSite",
    }


def test_xlsx_export_scope_respects_export_all(monkeypatch, tmp_path):
    _run_main(monkeypatch, tmp_path, ["--xlsx", "--output", "default.xlsx", "blue"])
    workbook = load_workbook(tmp_path / "default.xlsx")
    default_sheet = workbook.active
    assert default_sheet.max_row == 2
    assert default_sheet.cell(row=2, column=2).value == "ClaimedSite"

    _run_main(
        monkeypatch,
        tmp_path,
        ["--xlsx", "--export-all", "--output", "all.xlsx", "blue"],
    )
    workbook = load_workbook(tmp_path / "all.xlsx")
    all_sheet = workbook.active
    assert all_sheet.max_row == 3
    assert {
        all_sheet.cell(row=2, column=2).value,
        all_sheet.cell(row=3, column=2).value,
    } == {"ClaimedSite", "AvailableSite"}


def test_default_invocation_prints_claimed_line(monkeypatch, tmp_path, capsys):
    results = _sample_results()

    def fake_sherlock(username, site_data, query_notify, **kwargs):
        query_notify.start(username)
        query_notify.update(results["ClaimedSite"]["status"])
        return results

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sherlock_module, "sherlock", fake_sherlock)
    monkeypatch.setattr(sherlock_module.signal, "signal", lambda *a: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "sherlock",
            "--local",
            "--no-version-check",
            "--no-color",
            "--site",
            "GitHub",
            "blue",
        ],
    )
    sherlock_module.main()
    output = capsys.readouterr().out
    assert "ClaimedSite" in output
    assert "https://example.com/tester" in output


def test_print_found_controls_terminal_found_output(capsys):
    claimed = QueryResult(
        "tester", "ClaimedSite", "https://example.com/tester", QueryStatus.CLAIMED
    )

    QueryNotifyPrint().update(claimed)
    assert "ClaimedSite" in capsys.readouterr().out

    QueryNotifyPrint(print_found=False, print_all=False).update(claimed)
    assert "ClaimedSite" not in capsys.readouterr().out

    QueryNotifyPrint(print_found=True, print_all=False).update(claimed)
    assert "ClaimedSite" in capsys.readouterr().out

    QueryNotifyPrint(print_found=False, print_all=True).update(claimed)
    assert "ClaimedSite" in capsys.readouterr().out


@pytest.mark.parametrize(
    "flags",
    [
        ["--txt", "--csv"],
        ["--csv", "--xlsx"],
        ["--txt", "--csv", "--xlsx"],
    ],
)
def test_output_rejects_multiple_formats(monkeypatch, tmp_path, capsys, flags):
    with pytest.raises(SystemExit) as exc:
        _run_main(monkeypatch, tmp_path, [*flags, "--output", "out", "blue"])
    assert exc.value.code == 1
    assert "single output format" in capsys.readouterr().out
    assert not (tmp_path / "out").exists()


def test_excel_hyperlink_escapes_quotes_and_handles_empty_url():
    assert excel_hyperlink("https://example.com/tester") == (
        '=HYPERLINK("https://example.com/tester")'
    )
    assert excel_hyperlink('https://example.com/"quoted"') == (
        '=HYPERLINK("https://example.com/""quoted""")'
    )
    assert excel_hyperlink("") == ""
    assert excel_hyperlink(None) == ""


def test_xlsx_report_escapes_formulas_and_handles_none_values(tmp_path):
    results = {
        "QuoteSite": {
            "url_main": 'https://example.com/"quoted"',
            "url_user": 'https://example.com/user/"quoted"',
            "status": QueryResult(
                "tester",
                "QuoteSite",
                'https://example.com/user/"quoted"',
                QueryStatus.CLAIMED,
                query_time=0.25,
            ),
            "http_status": 200,
            "response_text": "",
        },
        "EmptySite": {
            "url_main": "https://empty.example/",
            "url_user": "",
            "status": QueryResult(
                "tester",
                "EmptySite",
                "",
                QueryStatus.ILLEGAL,
                query_time=None,
            ),
            "http_status": "",
            "response_text": "",
        },
    }
    report_file = tmp_path / "report.xlsx"
    write_xlsx_report(str(report_file), "tester", results, export_all=True)

    workbook = load_workbook(report_file)
    sheet = workbook.active
    assert sheet.cell(row=2, column=3).value == (
        '=HYPERLINK("https://example.com/""quoted""")'
    )
    assert sheet.cell(row=2, column=4).value == (
        '=HYPERLINK("https://example.com/user/""quoted""")'
    )
    assert sheet.cell(row=2, column=7).value == 0.25
    assert sheet.cell(row=3, column=4).value in ("", None)
    assert sheet.cell(row=3, column=7).value in ("", None)


@pytest.mark.parametrize(
    "proxy_url,expected",
    [
        ("socks5://user:pass@host:1080", "socks5://host:1080"),
        ("http://user:pass@proxy.example:8080/path?x=1", "http://proxy.example:8080"),
        ("https://proxy.example:8443", "https://proxy.example:8443"),
        ("user:pass@host:1080", "host:1080"),
    ],
)
def test_redact_proxy_url(proxy_url, expected):
    assert redact_proxy_url(proxy_url) == expected


def test_proxy_prompt_hides_credentials(monkeypatch, tmp_path, capsys):
    output = _run_main(
        monkeypatch,
        tmp_path,
        [
            "--proxy",
            "socks5://alice:secret@proxy.example:1080",
            "blue",
        ],
        capsys=capsys,
    )

    assert "socks5://proxy.example:1080" in output
    assert "alice" not in output
    assert "secret" not in output
