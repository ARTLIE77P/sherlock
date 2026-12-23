#! /usr/bin/env python3

"""
Sherlock: Find Usernames Across Social Networks Module

This module contains the main logic to search for usernames at social
networks.
"""

import sys

try:
    from sherlock_project.__init__ import import_error_test_var  # noqa: F401
except ImportError:
    print("Did you run Sherlock with `python3 sherlock/sherlock.py ...`?")
    print("This is an outdated method. Please see https://sherlockproject.xyz/installation for up to date instructions.")
    sys.exit(1)

import concurrent.futures
import contextlib
import csv
import math
import os
import re
import signal
import threading
import time
from argparse import (
    ArgumentParser,
    ArgumentTypeError,
    BooleanOptionalAction,
    RawDescriptionHelpFormatter,
)
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from json import loads as json_loads
from time import monotonic
from urllib.parse import quote, urlparse, urlsplit

import requests
import urllib3
from colorama import init
from requests_futures.sessions import FuturesSession

from sherlock_project.__init__ import (
    __longname__,
    __shortname__,
    __version__,
    forge_api_latest_release,
)
from sherlock_project.notify import QueryNotify, QueryNotifyPrint
from sherlock_project.result import QueryResult, QueryStatus
from sherlock_project.sites import SitesInformation

# Only retain response bodies for debugging, and bound their size so a single
# huge response cannot blow up memory.
MAX_RESPONSE_TEXT_BYTES = 64 * 1024

DEFAULT_TIMEOUT = 10.0
DEFAULT_RETRIES = 2
DEFAULT_MAX_WORKERS = 20
DEFAULT_PER_HOST_JOBS = 4
DEFAULT_PER_HOST_RATE = 10.0
RETRY_BACKOFF_BASE = 0.25
MAX_RETRY_BACKOFF = 5.0
MAX_RETRY_AFTER = 10.0
UPDATE_CHECK_TIMEOUT = 2.5

SAFE_RETRY_METHODS = {"GET", "HEAD"}

# As WAFs advance and evolve, they will occasionally block Sherlock and
# lead to false positives and negatives. Fingerprints should be added
# here to filter results that fail to bypass WAFs. Fingerprints should
# be highly targetted. Comment at the end of each fingerprint to
# indicate target and date fingerprinted.
WAF_HIT_MSGS = [
    r'.loading-spinner{visibility:hidden}body.no-js .challenge-running{display:none}body.dark{background-color:#222;color:#d9d9d9}body.dark a{color:#fff}body.dark a:hover{color:#ee730a;text-decoration:underline}body.dark .lds-ring div{border-color:#999 transparent transparent}body.dark .font-red{color:#b20f03}body.dark', # 2024-05-13 Cloudflare
    r'<span id="challenge-error-text">', # 2024-11-11 Cloudflare error page
    r'AwsWafIntegration.forceRefreshToken', # 2024-11-11 Cloudfront (AWS)
    r'{return l.onPageView}}),Object.defineProperty(r,"perimeterxIdentifiers",{enumerable:' # 2024-04-09 PerimeterX / Human Security
]


def normalize_error_types(error_type) -> set[str]:
    """Normalize a string or array errorType field to a set."""
    if isinstance(error_type, str):
        return {error_type}
    return set(error_type)


def resolve_max_workers(site_count: int, jobs: int | None = None) -> int:
    """Resolve the overall worker count from --jobs and the number of sites."""
    worker_limit = DEFAULT_MAX_WORKERS if jobs is None else max(1, int(jobs))
    return min(worker_limit, max(1, site_count))


def site_host(url: str) -> str:
    """Return a normalized host key for per-domain scheduling."""
    try:
        host = urlparse(url).hostname
    except ValueError:
        host = None
    return (host or "__unknown__").lower()


class HostLimiter:
    """Per-host concurrency and token-bucket rate limiter."""

    def __init__(
        self,
        max_concurrency: int = DEFAULT_PER_HOST_JOBS,
        rate: float = DEFAULT_PER_HOST_RATE,
    ):
        self.max_concurrency = max(1, int(max_concurrency))
        self.rate = float(rate)
        self.burst = float(self.max_concurrency)
        self.active = {}
        self.tokens = {}
        self.updated = {}

    def _refill(self, host: str, now: float) -> float:
        if self.rate <= 0:
            tokens = self.burst
        else:
            tokens = min(
                self.burst,
                self.tokens.get(host, self.burst)
                + max(0.0, now - self.updated.get(host, now)) * self.rate,
            )
        self.tokens[host] = tokens
        self.updated[host] = now
        return tokens

    def try_acquire(self, host: str, now: float | None = None) -> bool:
        now = monotonic() if now is None else now
        if self.active.get(host, 0) >= self.max_concurrency:
            return False
        tokens = self._refill(host, now)
        if tokens < 1.0:
            return False
        self.tokens[host] = tokens - 1.0
        self.active[host] = self.active.get(host, 0) + 1
        return True

    def release(self, host: str) -> None:
        self.active[host] = max(0, self.active.get(host, 1) - 1)

    def time_until_available(self, host: str, now: float | None = None) -> float:
        now = monotonic() if now is None else now
        if self.active.get(host, 0) >= self.max_concurrency:
            return float("inf")
        tokens = self._refill(host, now)
        if tokens >= 1.0 or self.rate <= 0:
            return 0.0
        return (1.0 - tokens) / self.rate


def parse_retry_after(value) -> float | None:
    """Parse an HTTP Retry-After header value into delay seconds."""
    if value is None:
        return None
    value = str(value).strip()
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        retry_at = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if retry_at is None:
        return None
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)  # noqa: UP017
    return max(0.0, (retry_at - datetime.now(retry_at.tzinfo)).total_seconds())


def _backoff_delay(attempt: int) -> float:
    return min(MAX_RETRY_BACKOFF, RETRY_BACKOFF_BASE * (2 ** attempt))


def _is_retryable_response(method: str, status_code: int) -> bool:
    if method.upper() == "HEAD" and status_code in (405, 501):
        # Let the caller downgrade HEAD to GET immediately.
        return False
    if status_code == 429:
        return True
    if status_code >= 500:
        return method.upper() in SAFE_RETRY_METHODS
    return False


def request_with_retries(
    request_func,
    method: str,
    url: str,
    *,
    headers: dict,
    proxies: dict | None = None,
    allow_redirects: bool = True,
    timeout: float = DEFAULT_TIMEOUT,
    json_payload=None,
    retries: int = DEFAULT_RETRIES,
    sleep_fn=None,
) -> requests.Response:
    """Perform a request with bounded exponential backoff and Retry-After support.

    Connection errors, timeouts and 429 responses are retried for every method.
    5xx responses are only retried for safe methods (GET/HEAD); POST/PUT only
    retry connection errors and 429 responses.
    """
    method = method.upper()
    attempts = max(0, int(retries)) + 1
    start = monotonic()
    waiter = sleep_fn or time.sleep

    kwargs = {
        "headers": headers,
        "allow_redirects": allow_redirects,
        "timeout": timeout,
        "json": json_payload,
    }
    if proxies is not None:
        kwargs["proxies"] = proxies

    for attempt in range(attempts):
        try:
            response = request_func(method, url, **kwargs)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as error:
            retryable = isinstance(error, requests.exceptions.ConnectionError) or method in SAFE_RETRY_METHODS
            if not retryable or attempt + 1 >= attempts:
                raise
            waiter(_backoff_delay(attempt))
            continue
        except requests.exceptions.RequestException:
            raise

        if _is_retryable_response(method, response.status_code) and attempt + 1 < attempts:
            retry_after = parse_retry_after(response.headers.get("Retry-After"))
            if retry_after is not None and retry_after > MAX_RETRY_AFTER:
                # Server asked for longer than our retry budget; do not retry early.
                response.elapsed = monotonic() - start
                return response
            response.close()
            waiter(retry_after if retry_after is not None else _backoff_delay(attempt))
            continue

        response.elapsed = monotonic() - start
        return response

    raise RuntimeError("Request retry loop exited unexpectedly")


def perform_probe(request_func, method: str, url: str, **kwargs) -> requests.Response:
    """Run a probe request, downgrading HEAD to GET if HEAD is unsupported."""
    method = method.upper()
    start = monotonic()
    response = request_with_retries(request_func, method, url, **kwargs)
    if method == "HEAD" and response.status_code in (405, 501):
        response.close()
        response = request_with_retries(request_func, "GET", url, **kwargs)
    response.elapsed = monotonic() - start
    return response


def evaluate_query_status(
    status_code: int | None,
    response_text: str,
    error_type,
    error_msg=None,
    error_code=None,
    social_network: str = "",
    response_url: str | None = None,
    error_url: str | None = None,
) -> tuple[QueryStatus, str | None]:
    """Determine a query status from a completed HTTP response.

    Returns (status, context). Context is non-None when the result is
    UNKNOWN or an error needs to be surfaced to the caller.
    """
    error_types = normalize_error_types(error_type)
    text = response_text or ""

    if any(hit_msg in text for hit_msg in WAF_HIT_MSGS):
        return QueryStatus.WAF, None

    supported = {"message", "status_code", "response_url"}
    if any(errtype not in supported for errtype in error_types):
        return QueryStatus.UNKNOWN, f"Unknown error type '{sorted(error_types)}' for {social_network}"

    # 429 and 5xx are transient/blocked responses, never evidence that a
    # username is unavailable (or claimed).
    if status_code is not None and (status_code == 429 or status_code >= 500):
        return QueryStatus.UNKNOWN, f"HTTP {status_code}"

    query_status = QueryStatus.UNKNOWN
    context = None

    if "message" in error_types:
        error_flag = True
        if error_msg is not None:
            errors = [error_msg] if isinstance(error_msg, str) else error_msg
            for error in errors:
                if error in text:
                    error_flag = False
                    break
        if not error_flag:
            query_status = QueryStatus.AVAILABLE
        elif status_code is not None and 200 <= status_code < 300:
            query_status = QueryStatus.CLAIMED
        else:
            query_status = QueryStatus.UNKNOWN
            context = f"HTTP {status_code}" if status_code is not None else "Missing HTTP status"

    if "status_code" in error_types and query_status is not QueryStatus.AVAILABLE:
        error_codes = error_code
        if isinstance(error_codes, int):
            error_codes = [error_codes]

        if error_codes is not None and status_code in error_codes:
            query_status = QueryStatus.AVAILABLE
            context = None
        elif status_code is None:
            query_status = QueryStatus.UNKNOWN
            context = "Missing HTTP status"
        elif status_code == 204:
            query_status = QueryStatus.UNKNOWN
            context = "HTTP 204"
        elif status_code >= 300 or status_code < 200:
            query_status = QueryStatus.AVAILABLE
            context = None
        else:
            query_status = QueryStatus.CLAIMED
            context = None

    if "response_url" in error_types and query_status is not QueryStatus.AVAILABLE:
        if status_code is not None and 200 <= status_code < 300:
            if (
                error_url
                and response_url
                and str(response_url).rstrip("/") == str(error_url).rstrip("/")
            ):
                query_status = QueryStatus.AVAILABLE
            else:
                query_status = QueryStatus.CLAIMED
        else:
            query_status = QueryStatus.AVAILABLE
        context = None

    return query_status, context


class SherlockFuturesSession(FuturesSession):
    def request(self, method, url, hooks=None, *args, **kwargs):
        """Request URL.

        This extends the FuturesSession request method to calculate a response
        time metric to each request.

        It is taken (almost) directly from the following Stack Overflow answer:
        https://github.com/ross/requests-futures#working-in-the-background

        Keyword Arguments:
        self                   -- This object.
        method                 -- String containing method desired for request.
        url                    -- String containing URL for request.
        hooks                  -- Dictionary containing hooks to execute after
                                  request finishes.
        args                   -- Arguments.
        kwargs                 -- Keyword arguments.

        Return Value:
        Request object.
        """
        if hooks is None:
            hooks = {}
        total_elapsed = 0.0

        def response_time(resp, *args, **kwargs):
            """Response Time Hook.

            Keyword Arguments:
            resp                   -- Response object.
            args                   -- Arguments.
            kwargs                 -- Keyword arguments.

            Return Value:
            Nothing.
            """
            nonlocal total_elapsed
            elapsed = getattr(resp, "elapsed", 0) or 0
            if hasattr(elapsed, "total_seconds"):
                total_elapsed += elapsed.total_seconds()
            else:
                total_elapsed += float(elapsed)
            resp.elapsed = total_elapsed


        # Install hook to execute when response completes.
        # Make sure that the time measurement hook is first, so we will not
        # track any later hook's execution time.
        try:
            if isinstance(hooks["response"], list):
                hooks["response"].insert(0, response_time)
            elif isinstance(hooks["response"], tuple):
                # Convert tuple to list and insert time measurement hook first.
                hooks["response"] = list(hooks["response"])
                hooks["response"].insert(0, response_time)
            else:
                # Must have previously contained a single hook function,
                # so convert to list.
                hooks["response"] = [response_time, hooks["response"]]
        except KeyError:
            # No response hook was already defined, so install it ourselves.
            hooks["response"] = [response_time]

        return super(SherlockFuturesSession, self).request(
            method, url, hooks=hooks, *args, **kwargs
        )


def get_response(request_future, error_type=None, social_network=None):
    # error_type/social_network are retained as optional compatibility parameters.
    del error_type, social_network
    # Default for Response object if some failure occurs.
    response = None

    error_context = "General Unknown Error"
    exception_text = None
    try:
        response = request_future.result()
        if response.status_code:
            # Status code exists in response object
            error_context = None
    except requests.exceptions.ProxyError as errp:
        error_context = "Proxy Error"
        exception_text = str(errp)
    except requests.exceptions.ConnectionError as errc:
        error_context = "Error Connecting"
        exception_text = str(errc)
    except requests.exceptions.Timeout as errt:
        error_context = "Timeout Error"
        exception_text = str(errt)
    except requests.exceptions.RequestException as err:
        error_context = "Unknown Error"
        exception_text = str(err)
    except urllib3.exceptions.LocationParseError as err:
        error_context = "Invalid URL"
        exception_text = str(err)
    except UnicodeError as err:
        error_context = "Encoding Error"
        exception_text = str(err)

    return response, error_context, exception_text


def interpolate_string(input_object, username):
    if isinstance(input_object, str):
        return input_object.replace("{}", username)
    elif isinstance(input_object, dict):
        return {k: interpolate_string(v, username) for k, v in input_object.items()}
    elif isinstance(input_object, list):
        return [interpolate_string(i, username) for i in input_object]
    return input_object


def safe_result_filename(username: str) -> str:
    """Reduce a username to a single, safe filename component."""
    filename = username.replace("\\", "/").split("/")[-1].replace(":", "_")
    if filename in ("", ".", "..") or "\x00" in filename:
        raise ValueError(f"username {username!r} cannot be used to name a result file")
    return filename


def url_host_is_valid(url: str) -> bool:
    """Return False when the URL host cannot be a valid DNS name."""
    try:
        host = urlparse(url).hostname
    except ValueError:
        return False
    if not host or "%" in host:
        return False
    if len(host) > 253:
        return False
    return all(0 < len(label) <= 63 for label in host.split("."))


def merge_usernames(*groups):
    return list(dict.fromkeys(name for group in groups for name in group))


def check_for_parameter(username):
    """checks if {?} exists in the username
    if exist it means that sherlock is looking for more multiple username"""
    return "{?}" in username


checksymbols = ["_", "-", "."]


def multiple_usernames(username):
    """replace the parameter with with symbols and return a list of usernames"""
    allUsernames = []
    for i in checksymbols:
        allUsernames.append(username.replace("{?}", i))
    return allUsernames


def sherlock(
    username: str,
    site_data: dict[str, dict[str, str]],
    query_notify: QueryNotify,
    dump_response: bool = False,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    ordered: bool = False,
    jobs: int | None = None,
    per_host_jobs: int = DEFAULT_PER_HOST_JOBS,
    per_host_rate: float = DEFAULT_PER_HOST_RATE,
    futures_session: SherlockFuturesSession | None = None,
) -> dict[str, dict[str, str | QueryResult]]:
    """Run Sherlock Analysis.

    Checks for existence of username on various social media sites.

    Keyword Arguments:
    username               -- String indicating username that report
                              should be created against.
    site_data              -- Dictionary containing all of the site data.
    query_notify           -- Object with base type of QueryNotify().
                              This will be used to notify the caller about
                              query results.
    proxy                  -- String indicating the proxy URL
    timeout                -- Time in seconds to wait before timing out request.
                              Default is 10 seconds.
    retries                -- Number of retries for retryable failures.
                              Default is 2.
    ordered                -- If True, notify results in the original site order
                              instead of completion order. Default is False.
    jobs                   -- Maximum number of concurrent site requests.
                              Default is 20 (or the number of sites if smaller).
    per_host_jobs          -- Maximum concurrent requests to one host.
    per_host_rate          -- Maximum per-host request rate (requests/second).
    futures_session        -- Optional shared SherlockFuturesSession. When
                              provided, the caller owns closing it.

    Return Value:
    Dictionary containing results from report. Key of dictionary is the name
    of the social network site, and the value is another dictionary with
    the following keys:
        url_main:      URL of main site.
        url_user:      URL of user on site (if account exists).
        status:        QueryResult() object indicating results of test for
                       account existence.
        http_status:   HTTP status code of query which checked for existence on
                       site.
        response_text: Text that came back from request.  May be None if
                       there was an HTTP error when checking for existence.
    """

    # Notify caller that we are starting the query.
    query_notify.start(username)

    # Normal requests; reuse the caller-owned session when provided.
    owns_sessions = futures_session is None
    owns_underlying = False
    if owns_sessions:
        underlying_session = requests.session()
        max_workers = resolve_max_workers(len(site_data), jobs)
        try:
            futures_session = SherlockFuturesSession(
                max_workers=max_workers, session=underlying_session
            )
        except Exception:
            underlying_session.close()
            raise
    else:
        underlying_session = getattr(futures_session, "session", None)
        if underlying_session is None:
            underlying_session = requests.session()
            futures_session.session = underlying_session
            owns_underlying = True

    session = futures_session

    # Results from analysis of all sites, inserted in the original site order.
    results_total = {}

    # Per-site state kept locally; futures are never stored on the caller's site_data.
    entries = []

    # Site entries that still require an HTTP request.
    tasks = []

    def make_entry(social_network, net_info):
        results_site = {"url_main": net_info.get("urlMain")}
        results_total[social_network] = results_site
        entry = {
            "name": social_network,
            "net_info": net_info,
            "results_site": results_site,
            "result": None,
            "notified": False,
        }
        entries.append(entry)
        return entry

    # Prepare local state for all sites. Requests are submitted later in batches.
    for social_network, net_info in site_data.items():
        entry = make_entry(social_network, net_info)
        results_site = entry["results_site"]

        # A user agent is needed because some sites don't return the correct
        # information since they think that we are bots (Which we actually are...)
        headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0",
        }

        if "headers" in net_info:
            # Override/append any extra headers required by a given site.
            headers.update(net_info["headers"])

        # URL of user on site (if it exists)
        encoded_username = quote(username, safe="")
        url = interpolate_string(net_info["url"], encoded_username)
        raw_url_probe = net_info.get("urlProbe")
        if raw_url_probe is None:
            url_probe = url
        else:
            url_probe = interpolate_string(raw_url_probe, encoded_username)

        # Don't make request if username is invalid for the site
        regex_check = net_info.get("regexCheck")
        if (
            username == ""
            or (regex_check and re.search(regex_check, username) is None)
            or not url_host_is_valid(url)
            or (raw_url_probe is not None and not url_host_is_valid(url_probe))
        ):
            # No need to do the check at the site: this username is not allowed.
            result = QueryResult(username, social_network, url, QueryStatus.ILLEGAL)
            results_site["status"] = result
            results_site["url_user"] = ""
            results_site["http_status"] = ""
            results_site["response_text"] = ""
            entry["result"] = result
            continue

        # URL of user on site (if it exists)
        results_site["url_user"] = url
        request_method = net_info.get("request_method")
        request_payload = net_info.get("request_payload")
        error_types = normalize_error_types(net_info["errorType"])
        raw_error_url = net_info.get("errorUrl") or net_info.get("response_url")
        error_url = (
            interpolate_string(raw_error_url, encoded_username)
            if isinstance(raw_error_url, str)
            else None
        )

        if request_method is not None:
            if request_method not in ("GET", "HEAD", "POST", "PUT"):
                raise RuntimeError(f"Unsupported request_method for {url}")
            method = request_method
        elif error_types == {"status_code"}:
            # In most cases when we are detecting by status code,
            # it is not necessary to get the entire body:  we can
            # detect fine with just the HEAD response.
            method = "HEAD"
        else:
            # Either this detect method needs the content associated
            # with the GET response, or this specific website will
            # not respond properly unless we request the whole page.
            method = "GET"

        if request_payload is not None:
            request_payload = interpolate_string(request_payload, username)

        # Site forwards request to a different URL if username not found.
        # Disallow the redirect so we can capture the http status from the
        # original URL request.
        allow_redirects = "response_url" not in error_types

        entry.update(
            {
                "url": url,
                "url_probe": url_probe,
                "method": method,
                "headers": headers,
                "proxies": {"http": proxy, "https": proxy} if proxy is not None else None,
                "allow_redirects": allow_redirects,
                "error_type": error_types,
                "error_url": error_url,
                "request_payload": request_payload,
                "host": site_host(url_probe),
            }
        )
        tasks.append(entry)

    def notify_entry(entry):
        if not entry["notified"] and entry["result"] is not None:
            query_notify.update(entry["result"])
            entry["notified"] = True

    emit_index = 0

    def flush_ordered():
        nonlocal emit_index
        while emit_index < len(entries) and entries[emit_index]["result"] is not None:
            notify_entry(entries[emit_index])
            emit_index += 1

    def finish_entry(entry, future):
        social_network = entry["name"]
        net_info = entry["net_info"]
        results_site = entry["results_site"]
        url = entry["url"]
        error_type = entry["error_type"]

        r, error_text, _exception_text = get_response(request_future=future)

        # Get response time for response of our request.
        try:
            response_time = r.elapsed
        except AttributeError:
            response_time = None

        # Attempt to get request information
        try:
            http_status = r.status_code
        except Exception:
            http_status = "?"

        response_truncated = False
        if dump_response:
            try:
                encoded_text = r.text.encode(r.encoding or "UTF-8")
                response_truncated = len(encoded_text) > MAX_RESPONSE_TEXT_BYTES
                response_text = encoded_text[:MAX_RESPONSE_TEXT_BYTES]
            except Exception:
                response_text = ""
        else:
            response_text = ""

        query_status = QueryStatus.UNKNOWN
        error_context = None

        if error_text is not None:
            error_context = error_text
        else:
            response_body = getattr(r, "text", "")
            query_status, error_context = evaluate_query_status(
                http_status if isinstance(http_status, int) else None,
                response_body,
                error_type,
                error_msg=net_info.get("errorMsg"),
                error_code=net_info.get("errorCode"),
                social_network=social_network,
                response_url=getattr(r, "url", None),
                error_url=entry.get("error_url"),
            )

        if dump_response:
            print("+++++++++++++++++++++")
            print(f"TARGET NAME   : {social_network}")
            print(f"USERNAME      : {username}")
            print(f"TARGET URL    : {url}")
            print(f"TEST METHOD   : {error_type}")
            try:
                print(f"STATUS CODES  : {net_info['errorCode']}")
            except KeyError:
                pass
            print("Results...")
            try:
                print(f"RESPONSE CODE : {r.status_code}")
            except Exception:
                pass
            try:
                print(f"ERROR TEXT    : {net_info['errorMsg']}")
            except KeyError:
                pass
            print(">>>>> BEGIN RESPONSE TEXT")
            try:
                if isinstance(response_text, bytes):
                    printed_body = response_text.decode(
                        r.encoding or "UTF-8", errors="replace"
                    )
                else:
                    printed_body = str(response_text)
                print(printed_body)
                if response_truncated:
                    print("...[truncated]")
            except Exception:
                pass
            print("<<<<< END RESPONSE TEXT")
            print("VERDICT       : " + str(query_status))
            print("+++++++++++++++++++++")

        result = QueryResult(
            username=username,
            site_name=social_network,
            site_url_user=url,
            status=query_status,
            query_time=response_time,
            context=error_context,
        )

        # Save status and request metadata
        results_site["status"] = result
        results_site["http_status"] = http_status
        results_site["response_text"] = response_text
        entry["result"] = result

        if ordered:
            flush_ordered()
        else:
            notify_entry(entry)

    # Notify already-resolved entries (illegal usernames).
    if ordered:
        flush_ordered()
    else:
        for entry in entries:
            if entry["result"] is not None:
                notify_entry(entry)

    # Submit requests in a bounded sliding window with per-host concurrency
    # and rate limits. Consume results as they complete.
    inflight_limit = resolve_max_workers(len(site_data), jobs)
    limiter = HostLimiter(per_host_jobs, per_host_rate)
    pending = {}
    queued = list(tasks)

    def submit_more():
        while len(pending) < inflight_limit and queued:
            now = monotonic()
            chosen_index = None
            for index, entry in enumerate(queued):
                if limiter.try_acquire(entry["host"], now):
                    chosen_index = index
                    break
            if chosen_index is None:
                return
            entry = queued.pop(chosen_index)
            try:
                future = session.executor.submit(
                    perform_probe,
                    underlying_session.request,
                    entry["method"],
                    entry["url_probe"],
                    headers=entry["headers"],
                    proxies=entry["proxies"],
                    allow_redirects=entry["allow_redirects"],
                    timeout=timeout,
                    json_payload=entry["request_payload"],
                    retries=retries,
                )
            except Exception:
                limiter.release(entry["host"])
                raise
            pending[future] = entry

    def next_scheduler_timeout():
        if not queued or len(pending) >= inflight_limit:
            return None
        now = monotonic()
        waits = []
        for entry in queued:
            host = entry["host"]
            if limiter.active.get(host, 0) < limiter.max_concurrency:
                wait = limiter.time_until_available(host, now)
                if wait != float("inf"):
                    waits.append(wait)
        if not waits:
            return None
        return max(0.0, min(waits))

    try:
        while pending or queued:
            submit_more()
            if not pending:
                timeout = next_scheduler_timeout()
                time.sleep(min(timeout, 0.05) if timeout else 0.01)
                continue
            timeout = next_scheduler_timeout()
            done, _ = concurrent.futures.wait(
                pending,
                timeout=timeout,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            for future in done:
                entry = pending.pop(future)
                limiter.release(entry["host"])
                finish_entry(entry, future)
                submit_more()
    finally:
        if owns_sessions:
            session.close()
            underlying_session.close()
        elif owns_underlying:
            underlying_session.close()

    return results_total


def timeout_check(value):
    """Check Timeout Argument.

    Checks timeout for validity.

    Keyword Arguments:
    value                  -- Time in seconds to wait before timing out request.

    Return Value:
    Floating point number representing the time (in seconds) that should be
    used for the timeout.

    NOTE:  Will raise an exception if the timeout in invalid.
    """

    try:
        float_value = float(value)
    except (TypeError, ValueError) as exc:
        raise ArgumentTypeError(
            f"Invalid timeout value: {value}. Timeout must be a positive number."
        ) from exc

    if not math.isfinite(float_value) or float_value <= 0:
        raise ArgumentTypeError(
            f"Invalid timeout value: {value}. Timeout must be a finite, positive number."
        )
    if float_value > threading.TIMEOUT_MAX:
        raise ArgumentTypeError(
            f"Invalid timeout value: {value}. Timeout must not exceed "
            f"{int(threading.TIMEOUT_MAX)} seconds."
        )

    return float_value


def retries_check(value):
    """Check that the retries argument is a non-negative integer."""
    try:
        int_value = int(value)
    except (TypeError, ValueError):
        raise ArgumentTypeError(
            f"Invalid retries value: {value}. Retries must be a non-negative integer."
        )
    if int_value < 0:
        raise ArgumentTypeError(
            f"Invalid retries value: {value}. Retries must be a non-negative integer."
        )
    return int_value


def jobs_check(value):
    """Check that the jobs argument is a positive integer."""
    try:
        int_value = int(value)
    except (TypeError, ValueError):
        raise ArgumentTypeError(
            f"Invalid jobs value: {value}. Jobs must be a positive integer."
        )
    if int_value < 1:
        raise ArgumentTypeError(
            f"Invalid jobs value: {value}. Jobs must be a positive integer."
        )
    return int_value


def report_path(username, extension, output=None, folderoutput=None, prefix=""):
    """Resolve the output path for a username and report format."""
    if output:
        return output
    filename = safe_result_filename(f"{prefix}{safe_result_filename(username)}.{extension}")
    if folderoutput:
        return os.path.join(folderoutput, filename)
    return filename


def _report_rows(results, export_all=False):
    """Yield (site, result) pairs included in csv/xlsx exports.

    Exports default to claimed sites only and are controlled explicitly by
    --export-all, independent of terminal print flags.
    """
    for site, result in results.items():
        status = result.get("status")
        if not export_all and (status is None or status.status != QueryStatus.CLAIMED):
            continue
        yield site, result


def write_txt_report(result_file, username, results, export_all=False):
    del username, export_all
    with open(result_file, "w", encoding="utf-8") as file:
        exists_counter = 0
        for website_name in results:
            dictionary = results[website_name]
            if dictionary.get("status").status == QueryStatus.CLAIMED:
                exists_counter += 1
                file.write(dictionary["url_user"] + "\n")
        file.write(f"Total Websites Username Detected On : {exists_counter}\n")


def write_csv_report(result_file, username, results, export_all=False):
    with open(result_file, "w", newline="", encoding="utf-8") as csv_report:
        writer = csv.writer(csv_report)
        writer.writerow(
            [
                "username",
                "name",
                "url_main",
                "url_user",
                "exists",
                "http_status",
                "response_time_s",
            ]
        )
        for site, result in _report_rows(results, export_all):
            response_time_s = result["status"].query_time
            writer.writerow(
                [
                    spreadsheet_safe(username),
                    spreadsheet_safe(site),
                    spreadsheet_safe(result["url_main"]),
                    spreadsheet_safe(result["url_user"]),
                    str(result["status"].status),
                    result["http_status"],
                    "" if response_time_s is None else response_time_s,
                ]
            )


XLSX_ILLEGAL_CHARACTERS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def xlsx_safe(value):
    """Remove characters that are illegal in XLSX (XML 1.0) content."""
    if isinstance(value, str):
        return XLSX_ILLEGAL_CHARACTERS_RE.sub("", value)
    return value


def spreadsheet_safe(value):
    """Neutralize spreadsheet formula injection for plain-text cells."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def xlsx_cell(value):
    """Make a plain-text XLSX cell value legal XML and non-formula."""
    return spreadsheet_safe(xlsx_safe(value))


def excel_hyperlink(url):
    """Build a safe Excel HYPERLINK formula, or blank for an empty URL."""
    if not url:
        return ""
    escaped = xlsx_safe(str(url)).replace('"', '""').replace("\r", "").replace("\n", "")
    return f'=HYPERLINK("{escaped}")'


def xlsx_hyperlink(url):
    return excel_hyperlink(url)


def write_xlsx_report(result_file, username, results, export_all=False):
    import pandas as pd

    rows = list(_report_rows(results, export_all))
    response_times = [result["status"].query_time for _, result in rows]
    dataframe = pd.DataFrame(
        {
            "username": [xlsx_cell(username)] * len(rows),
            "name": [xlsx_cell(site) for site, _ in rows],
            "url_main": [excel_hyperlink(result["url_main"]) for _, result in rows],
            "url_user": [excel_hyperlink(result["url_user"]) for _, result in rows],
            "exists": [str(result["status"].status) for _, result in rows],
            "http_status": [result["http_status"] for _, result in rows],
            "response_time_s": ["" if t is None else t for t in response_times],
        }
    )
    with open(result_file, "wb") as xlsx_report:
        dataframe.to_excel(
            xlsx_report, sheet_name="sheet1", index=False, engine="openpyxl"
        )


def redact_proxy_url(proxy_url):
    """Return a proxy URL with credentials removed, keeping scheme and host:port."""
    if not proxy_url:
        return ""
    candidate = proxy_url if "://" in proxy_url else "//" + proxy_url
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return "<redacted>"
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    if parsed.scheme:
        return f"{parsed.scheme}://{netloc}"
    return netloc


def pull_request_manifest_url(status_code: int, payload) -> str:
    """Return the raw manifest URL for a GitHub pull request API response."""
    if status_code == 404:
        raise LookupError(f"HTTP {status_code}")
    if status_code != 200 or not isinstance(payload, dict):
        message = payload.get("message") if isinstance(payload, dict) else None
        if isinstance(message, str) and message != "":
            raise RuntimeError(f"HTTP {status_code}: {message}")
        raise RuntimeError(f"HTTP {status_code}")
    try:
        sha = payload["head"]["sha"]
    except (KeyError, TypeError) as error:
        raise RuntimeError(
            f"HTTP {status_code}: response did not include a head SHA."
        ) from error
    if not isinstance(sha, str) or sha == "":
        raise RuntimeError(f"HTTP {status_code}: response did not include a head SHA.")
    return (
        "https://raw.githubusercontent.com/sherlock-project/sherlock/"
        f"{sha}/sherlock_project/resources/data.json"
    )


def handler(signal_received, frame):
    """Exit immediately and quietly on Ctrl-C (SIGINT)."""
    with contextlib.suppress(Exception):
        sys.stdout.flush()
        sys.stderr.flush()
    os._exit(130)


def main():
    parser = ArgumentParser(
        formatter_class=RawDescriptionHelpFormatter,
        description=f"{__longname__} (Version {__version__})",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__shortname__} v{__version__}",
        help="Display version information and dependencies.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        "-d",
        "--debug",
        action="store_true",
        dest="verbose",
        default=False,
        help="Display extra debugging information and metrics.",
    )
    parser.add_argument(
        "--folderoutput",
        "-fo",
        "-f",
        dest="folderoutput",
        help="If using multiple usernames, the output of the results will be saved to this folder.",
    )
    parser.add_argument(
        "--output",
        "-o",
        dest="output",
        help="If using single username, the output of the result will be saved to this file.",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        dest="csv",
        default=False,
        help="Create Comma-Separated Values (CSV) File.",
    )
    parser.add_argument(
        "--xlsx",
        action="store_true",
        dest="xlsx",
        default=False,
        help="Create the standard file for the modern Microsoft Excel spreadsheet (xlsx).",
    )
    parser.add_argument(
        "--site",
        action="append",
        metavar="SITE_NAME",
        dest="site_list",
        default=[],
        help="Limit analysis to just the listed sites. Add multiple options to specify more than one site.",
    )
    parser.add_argument(
        "--proxy",
        "-p",
        metavar="PROXY_URL",
        action="store",
        dest="proxy",
        default=None,
        help="Make requests over a proxy. e.g. socks5://127.0.0.1:1080",
    )
    parser.add_argument(
        "--dump-response",
        action="store_true",
        dest="dump_response",
        default=False,
        help="Dump the HTTP response to stdout for targeted debugging.",
    )
    parser.add_argument(
        "--json",
        "-j",
        metavar="JSON_FILE",
        dest="json_file",
        default=None,
        help="Load data from a JSON file or an online, valid, JSON file. Upstream PR numbers also accepted.",
    )
    parser.add_argument(
        "--timeout",
        action="store",
        metavar="TIMEOUT",
        dest="timeout",
        type=timeout_check,
        default=DEFAULT_TIMEOUT,
        help=f"Time (in seconds) to wait for response to requests (Default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--retries",
        action="store",
        metavar="RETRIES",
        dest="retries",
        type=retries_check,
        default=DEFAULT_RETRIES,
        help=f"Number of retries for connection errors, timeouts, 429 and retryable 5xx responses (Default: {DEFAULT_RETRIES})",
    )
    parser.add_argument(
        "--jobs",
        action="store",
        metavar="JOBS",
        dest="jobs",
        type=jobs_check,
        default=None,
        help=f"Maximum number of concurrent site requests (Default: {DEFAULT_MAX_WORKERS})",
    )
    parser.add_argument(
        "--ordered",
        "--ordered-output",
        action="store_true",
        dest="ordered",
        default=False,
        help="Print results in the original site order instead of completion order.",
    )
    parser.add_argument(
        "--print-all",
        action="store_true",
        dest="print_all",
        default=False,
        help="Output sites where the username was not found.",
    )
    parser.add_argument(
        "--print-found",
        action=BooleanOptionalAction,
        dest="print_found",
        default=True,
        help="Output sites where the username was found (also if exported as file). Use --no-print-found to hide them.",
    )
    parser.add_argument(
        "--export-all",
        action="store_true",
        dest="export_all",
        default=False,
        help="Include all result statuses in CSV/XLSX exports (Default: only claimed sites).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        dest="no_color",
        default=False,
        help="Don't color terminal output",
    )
    parser.add_argument(
        "username",
        nargs="+",
        metavar="USERNAMES",
        action="store",
        help="One or more usernames to check with social networks. Check similar usernames using {?} (replace to '_', '-', '.').",
    )
    parser.add_argument(
        "--browse",
        "-b",
        action="store_true",
        dest="browse",
        default=False,
        help="Browse to all results on default browser.",
    )

    parser.add_argument(
        "--local",
        "-l",
        action="store_true",
        default=False,
        help="Force the use of the local data.json file.",
    )

    parser.add_argument(
        "--nsfw",
        action="store_true",
        default=False,
        help="Include checking of NSFW sites from default list.",
    )

    parser.add_argument(
        "--txt",
        action="store_true",
        dest="output_txt",
        default=False,
        help="Enable creation of a txt file",
    )

    parser.add_argument(
        "--filename-prefix",
        dest="filename_prefix",
        default="",
        help="Add a prefix to the output file names.",
    )
    parser.add_argument(
        "--ignore-exclusions",
        action="store_true",
        dest="ignore_exclusions",
        default=False,
        help="Ignore upstream exclusions (may return more false positives)",
    )

    parser.add_argument(
        "--no-version-check",
        "--no-update-check",
        action="store_false",
        dest="version_check",
        default=True,
        help="Disable the startup check for newer Sherlock releases.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        dest="no_cache",
        default=False,
        help="Ignore any cached remote site list and force a fresh download.",
    )

    args = parser.parse_args()

    # If the user presses CTRL-C, exit gracefully without throwing errors
    signal.signal(signal.SIGINT, handler)

    # Check for newer version of Sherlock. If it exists, let the user know about it.
    # This is optional, short-lived, and failures are silent so startup is not blocked.
    if args.version_check:
        with contextlib.suppress(Exception):
            latest_release_raw = requests.get(
                forge_api_latest_release, timeout=UPDATE_CHECK_TIMEOUT
            ).text
            latest_release_json = json_loads(latest_release_raw)
            latest_remote_tag = latest_release_json["tag_name"]

            if latest_remote_tag[1:] != __version__:
                print(
                    f"Update available! {__version__} --> {latest_remote_tag[1:]}"
                    f"\n{latest_release_json['html_url']}"
                )

    # Make prompts
    if args.proxy is not None:
        print("Using the proxy: " + redact_proxy_url(args.proxy))

    if args.no_color:
        # Disable color output.
        init(strip=True, convert=False)
    else:
        # Enable color output.
        init(autoreset=True)

    # Check if both output methods are entered as input.
    if args.output is not None and args.folderoutput is not None:
        print("You can only use one of the output methods.")
        sys.exit(1)

    # Expand any {?} wildcards up front so all validation sees real usernames.
    all_usernames = []
    for username in args.username:
        if check_for_parameter(username):
            for name in multiple_usernames(username):
                all_usernames.append(name)
        else:
            all_usernames.append(username)
    all_usernames = merge_usernames(all_usernames)

    # Check validity for single username output.
    if args.output is not None and len(all_usernames) != 1:
        print(
            "You can only use --output with a single username "
            "(a {?} wildcard expands to more than one)."
        )
        sys.exit(1)

    # A single --output path cannot represent multiple formats without overwriting.
    if args.output is not None and sum((args.output_txt, args.csv, args.xlsx)) > 1:
        print("You can only use --output with a single output format.")
        sys.exit(1)

    # Result files are named after the username unless --output names them directly.
    if args.output is None and (args.output_txt or args.csv or args.xlsx):
        filenames = {}
        for username in all_usernames:
            try:
                filename = safe_result_filename(username)
            except ValueError as error:
                print(f"Error: {error}.")
                sys.exit(1)
            other = filenames.setdefault(os.path.normcase(filename), username)
            if other != username:
                print(
                    f"Error: usernames {other!r} and {username!r} would both be "
                    f"saved as '{filename}'. Search for them separately."
                )
                sys.exit(1)

    # Create object with all information about sites we are aware of.
    try:
        if args.local:
            sites = SitesInformation(
                os.path.join(os.path.dirname(__file__), "resources/data.json"),
                honor_exclusions=False,
            )
        else:
            json_file_location = args.json_file
            if args.json_file:
                # If --json parameter is a number, interpret it as a pull request number
                if args.json_file.isnumeric():
                    pull_number = args.json_file
                    pull_url = f"https://api.github.com/repos/sherlock-project/sherlock/pulls/{pull_number}"
                    response = requests.get(pull_url, timeout=10)
                    try:
                        payload = json_loads(response.text)
                    except ValueError:
                        payload = None
                    try:
                        json_file_location = pull_request_manifest_url(
                            response.status_code, payload
                        )
                    except LookupError:
                        print(f"ERROR: Pull request #{pull_number} not found.")
                        sys.exit(1)
                    except RuntimeError as error:
                        print(
                            f"ERROR: Could not load pull request #{pull_number}: {error}"
                        )
                        sys.exit(1)

            sites = SitesInformation(
                data_file_path=json_file_location,
                honor_exclusions=not args.ignore_exclusions,
                do_not_exclude=args.site_list,
                no_cache=args.no_cache,
            )
    except Exception as error:
        print(f"ERROR:  {error}")
        sys.exit(1)

    if not args.nsfw:
        sites.remove_nsfw_sites(do_not_remove=args.site_list)

    # Create original dictionary from SitesInformation() object.
    # Eventually, the rest of the code will be updated to use the new object
    # directly, but this will glue the two pieces together.
    site_data_all = {site.name: site.information for site in sites}
    if args.site_list == []:
        # Not desired to look at a sub-set of sites
        site_data = site_data_all
    else:
        # User desires to selectively run queries on a sub-set of the site list.
        # Make sure that the sites are supported & build up pruned site database.
        site_data = {}
        site_missing = []
        for site in args.site_list:
            counter = 0
            for existing_site in site_data_all:
                if site.lower() == existing_site.lower():
                    site_data[existing_site] = site_data_all[existing_site]
                    counter += 1
            if counter == 0:
                # Build up list of sites not supported for future error message.
                site_missing.append(f"'{site}'")

        if site_missing:
            print(f"Error: Desired sites not found: {', '.join(site_missing)}.")

        if not site_data:
            sys.exit(1)

    # Create notify object for query results.
    query_notify = QueryNotifyPrint(
        result=None,
        verbose=args.verbose,
        print_all=args.print_all,
        print_found=args.print_found,
        browse=args.browse,
    )

    # Run report on all specified users with a shared session.
    write_failed = False
    underlying_session = requests.session()
    try:
        futures_session = SherlockFuturesSession(
            max_workers=resolve_max_workers(len(site_data), args.jobs),
            session=underlying_session,
        )
    except Exception:
        underlying_session.close()
        raise
    try:
        for username in all_usernames:
            results = sherlock(
                username,
                site_data,
                query_notify,
                dump_response=args.dump_response,
                proxy=args.proxy,
                timeout=args.timeout,
                retries=args.retries,
                ordered=args.ordered,
                jobs=args.jobs,
                futures_session=futures_session,
            )

            total_queries = sum(
                1
                for site in results
                if results[site].get("status").status is not QueryStatus.ILLEGAL
            )
            failed_queries = sum(
                1
                for site in results
                if results[site].get("status").status in (QueryStatus.UNKNOWN, QueryStatus.WAF)
            )
            if total_queries > 0 and failed_queries == total_queries and not args.print_all:
                print(
                    f"Warning: all {total_queries} site queries failed (errors/timeouts) "
                    "- check network/proxy, or use --print-all for per-site details.",
                    file=sys.stderr,
                )

            # --output without an explicit format keeps its historical meaning of
            # writing the text report to that file.
            write_txt = args.output_txt or (
                args.output is not None and not args.csv and not args.xlsx
            )
            reports = (
                ("txt", write_txt, write_txt_report),
                ("csv", args.csv, write_csv_report),
                ("xlsx", args.xlsx, write_xlsx_report),
            )
            for extension, enabled, writer in reports:
                if not enabled:
                    continue
                result_file = report_path(
                    username,
                    extension,
                    output=args.output,
                    folderoutput=args.folderoutput,
                    prefix=args.filename_prefix,
                )
                try:
                    parent = os.path.dirname(result_file)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    writer(result_file, username, results, export_all=args.export_all)
                except OSError as error:
                    write_failed = True
                    print(
                        f"Error: could not write {extension} report to '{result_file}': {error}",
                        file=sys.stderr,
                    )

            print()
    finally:
        futures_session.close()
        underlying_session.close()
    query_notify.finish()
    if write_failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
