#!/usr/bin/env python3
"""The Open Suite MCP server.

Lets an AI assistant drive Open Suite the way Burp's MCP server lets one drive
Burp: send HTTP requests through the suite, hand requests to Repeater, Intruder
or the scanner, read the proxy history, follow scans and read findings, and
work with the scope.

It speaks MCP over stdio (newline-delimited JSON-RPC 2.0) and has no
dependencies beyond Python 3.8's standard library. Every tool is a call on the
suite's REST API (Settings > Suite > REST API), which it reaches on
http://127.0.0.1:1337 unless told otherwise:

    OPENSUITE_URL       the service URL shown in the suite's settings
    OPENSUITE_API_KEY   one of the keys in the REST API settings, unless the
                        suite is set to allow access without one

Configuration, and what each tool does, is in README.md beside this file.
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

NAME = "opensuite-mcp"
VERSION = "1.0.0"

# The protocol versions this server is written against. A client's choice is
# echoed back when it is one of them; otherwise the newest is proposed.
PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"]

DEFAULT_URL = "http://127.0.0.1:1337"

# How much of a list is put in one answer. The REST API's own cap is lower for
# some endpoints; this is the last word on what reaches a model's context.
MAX_PAGE = 500
# Text past this many characters is cut, with a note of how much was held back.
MAX_TEXT = 200_000
# structuredContent is sent only while it is small; for a long list it would be
# the same text twice over.
MAX_STRUCTURED = 20_000

JSON_CT = "application/json"

# The suite the tools call, and the stream the protocol is written to: set by serve().
CLIENT = None
_STDOUT = sys.stdout


class ApiError(Exception):
    """The suite answered, but not with success. {@code status} is the HTTP code, 0 when nothing answered."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Client:
    """Calls on the suite's REST API. Thread-safe: each call opens its own connection."""

    def __init__(self, base_url=None, api_key=None, timeout=60):
        self.base_url = (base_url or os.environ.get("OPENSUITE_URL") or DEFAULT_URL).rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("OPENSUITE_API_KEY", "")
        self.timeout = timeout
        # A proxy set for the shell (http_proxy=...) is for other machines: the
        # suite is this one, and sending its API key to a proxy would leak it.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _url(self, path, query=None):
        key = urllib.parse.quote(self.api_key, safe="") if self.api_key else ""
        url = "%s/%s/v0.1%s" % (self.base_url, key, path) if key else "%s/v0.1%s" % (self.base_url, path)
        if query:
            url += "?" + urllib.parse.urlencode(query)
        return url

    def call(self, method, path, body=None, query=None, timeout=None):
        """One call; returns the decoded JSON, or raises {@link ApiError}."""
        data = None
        headers = {"Accept": JSON_CT}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = JSON_CT
        req = urllib.request.Request(self._url(path, query), data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read()
                status = resp.status
        except urllib.error.HTTPError as e:
            raw = e.read()
            status = e.code
        except urllib.error.URLError as e:
            raise ApiError(0, unreachable(self.base_url, e.reason))
        except OSError as e:
            raise ApiError(0, unreachable(self.base_url, e))
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            parsed = None
        if status >= 400:
            message = parsed.get("error") if isinstance(parsed, dict) else None
            if status == 401:
                message = ("The suite's REST API refused the key. Set OPENSUITE_API_KEY to a key listed in "
                           "Settings > Suite > REST API, or remove the environment variable if the suite is set "
                           "to allow access without one.") + (" (%s)" % message if message else "")
            raise ApiError(status, message or "The suite answered %d." % status)
        return parsed


def unreachable(base_url, reason):
    return ("Open Suite's REST service did not answer on %s (%s). Open the suite and switch the service on in "
            "Settings > Suite > REST API, or point OPENSUITE_URL at the address shown there." % (base_url, reason))


# ---- the tools ----

def _string(value):
    """A tool argument as text: None and non-strings come out as an empty string."""
    return value if isinstance(value, str) else ""


def _urls(value):
    """A tool's {@code urls} argument: one URL, a list of them, or text with one a line."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ApiError(400, "Give the URL or URLs as a string or a list of strings.")
    out = []
    for v in value:
        for one in _string(v).split():
            if one:
                out.append(one)
    return out


def _build_raw_request(url, method, headers, body):
    """A raw HTTP request out of a URL, a method, header lines and a body."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ApiError(400, "Not an http or https URL: %r" % url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    if parts.port and parts.port != (443 if parts.scheme == "https" else 80):
        host += ":%d" % parts.port
    lines = ["%s %s HTTP/1.1" % ((method or "GET").upper(), target), "Host: %s" % host]
    for line in (headers or "").replace("\r\n", "\n").split("\n"):
        if line.strip():
            lines.append(line.strip())
    payload = body.encode("utf-8") if isinstance(body, str) else b""
    if payload or method.upper() in ("POST", "PUT", "PATCH"):
        if not any(l.lower().startswith("content-length:") for l in lines):
            lines.append("Content-Length: %d" % len(payload))
    return "\r\n".join(lines) + "\r\n\r\n", payload


def send_http_request(client, args):
    """POST /v0.1/request."""
    url = _string(args.get("url"))
    request = args.get("request")
    body = {"follow_redirects": bool(args.get("follow_redirects", False))}
    if args.get("timeout_ms") is not None:
        body["timeout_ms"] = int(args["timeout_ms"])
    if isinstance(request, dict):
        # The parts of a request, instead of its text.
        url = url or _string(request.get("url"))
        head, payload = _build_raw_request(url, _string(request.get("method")), _string(request.get("headers")), request.get("body"))
        body["url"], body["request_b64"] = url, base64.b64encode((head.encode("utf-8") + payload)).decode("ascii")
    elif request:
        body["url"], body["request"] = url, _string(request)
    elif args.get("request_b64"):
        body["url"], body["request_b64"] = url, _string(args["request_b64"])
    elif url:
        head, payload = _build_raw_request(url, _string(args.get("method")) or "GET", _string(args.get("headers")), args.get("body"))
        body["url"], body["request_b64"] = url, base64.b64encode(head.encode("utf-8") + payload).decode("ascii")
    else:
        raise ApiError(400, "Give a url, or a request.")
    timeout = (int(args.get("timeout_ms")) / 1000.0 + 15) if args.get("timeout_ms") is not None else None
    return client.call("POST", "/request", body, timeout=timeout)


def _request_parts(body, args):
    """Put the url and the request of {@code args} into {@code body} in one of the API's two forms."""
    request = args.get("request")
    url = _string(args.get("url"))
    if isinstance(request, dict):
        url = url or _string(request.get("url"))
        head, payload = _build_raw_request(url, _string(request.get("method")) or "GET", _string(request.get("headers")), request.get("body"))
        body["url"], body["request_b64"] = url, base64.b64encode(head.encode("utf-8") + payload).decode("ascii")
    elif args.get("request_b64"):
        body["url"], body["request_b64"] = url, _string(args["request_b64"])
    elif request:
        body["url"], body["request"] = url, _string(request)
    else:
        raise ApiError(400, "Give the request.")


def send_to_tool(client, args, tool=None):
    """POST /v0.1/send."""
    tool = tool or _string(args.get("tool"))
    if not tool:
        raise ApiError(0, "Name the tool to send to.")
    request = args.get("request")
    url = _string(args.get("url"))
    body = {"tool": tool, "https": bool(args.get("https", False))}
    if isinstance(request, dict):
        url = url or _string(request.get("url"))
        head, payload = _build_raw_request(url, _string(request.get("method")) or "GET", _string(request.get("headers")), request.get("body"))
        body["url"], body["request_b64"] = url, base64.b64encode(head.encode("utf-8") + payload).decode("ascii")
    elif args.get("request_b64"):
        body["url"], body["request_b64"] = url, _string(args["request_b64"])
    elif request:
        body["url"], body["request"] = url, _string(request)
    else:
        raise ApiError(400, "Give the request to hand over.")
    return client.call("POST", "/send", body)


def _page(args, default=100):
    size = max(1, min(MAX_PAGE, int(args.get("page_size") or default)))
    offset = max(0, int(args.get("offset") or 0))
    return size, offset


def get_proxy_history(client, args):
    size, offset = _page(args)
    return client.call("GET", "/history", None, {"limit": size, "offset": offset,
                                                 "bodies": "true" if args.get("include_bodies") else "false"})


def get_history_item(client, args):
    return client.call("GET", "/history/%s" % urllib.parse.quote(str(args.get("id")), safe=""))


def start_scan(client, args):
    urls = _urls(args.get("urls"))
    if not urls:
        raise ApiError(400, "Give the URL or URLs to scan.")
    return client.call("POST", "/scan", {"urls": urls, "audit": bool(args.get("audit", True))})


def get_scan_status(client, args):
    task = args.get("task_id")
    if task is None:
        raise ApiError(400, "Give the task id the scan was started with.")
    status = client.call("GET", "/scan/%s" % urllib.parse.quote(str(task), safe=""))
    if not args.get("include_issue_events", True):
        status.pop("issue_events", None)
    return status


def cancel_scan(client, args):
    task = args.get("task_id")
    if task is None:
        raise ApiError(400, "Give the task id of the scan to stop.")
    return client.call("POST", "/scan/%s/cancel" % urllib.parse.quote(str(task), safe=""), {})


def get_issues(client, args):
    issues = client.call("GET", "/issues")
    host = _string(args.get("host")).lower()
    severity = _string(args.get("severity")).lower()
    if host:
        issues = [i for i in issues if urllib.parse.urlsplit(i.get("origin", "")).hostname == host]
    if severity:
        issues = [i for i in issues if i.get("severity", "").lower() == severity]
    return {"count": len(issues), "issues": issues[:MAX_PAGE]}


def get_issue_definitions(client, args):
    return client.call("GET", "/knowledge_base/issue_definitions")


def get_scope(client, args):
    return client.call("GET", "/scope")


def _scope_lists(args, include_key, exclude_key):
    include = _urls(args.get(include_key)) if args.get(include_key) is not None else []
    exclude = _urls(args.get(exclude_key)) if args.get(exclude_key) is not None else []
    return include, exclude


def set_scope(client, args):
    """Adds to the scope; what is in it already stays."""
    include, exclude = _scope_lists(args, "include", "exclude")
    if not include and not exclude:
        raise ApiError(400, "Give include or exclude URLs, such as https://example.com/.")
    return client.call("POST", "/scope", {"include": include, "exclude": exclude})


def remove_from_scope(client, args):
    include, exclude = _scope_lists(args, "include", "exclude")
    if not include and not exclude:
        raise ApiError(400, "Give the include or exclude URLs to take out.")
    return client.call("DELETE", "/scope", {"include": include, "exclude": exclude})


def _attack_id(args):
    if args.get("attack_id") is None:
        raise ApiError(400, "Give the id the attack was started with.")
    return urllib.parse.quote(str(args["attack_id"]), safe="")


def run_intruder_attack(client, args):
    """POST /v0.1/intruder/attack."""
    body = {"payloads": _urls(args.get("payloads")) if not _is_nested(args.get("payloads")) else _nested(args.get("payloads"))}
    if not body["payloads"]:
        raise ApiError(400, "Give the payloads to send: a list of strings.")
    if _string(args.get("attack_type")):
        body["attack_type"] = _string(args["attack_type"])
    for k in ("threads", "throttle_ms"):
        if args.get(k) is not None:
            body[k] = int(args[k])
    if args.get("follow_redirects"):
        body["follow_redirects"] = True
    _request_parts(body, args)
    return client.call("POST", "/intruder/attack", body)


def _is_nested(value):
    return isinstance(value, (list, tuple)) and bool(value) and isinstance(value[0], (list, tuple))


def _nested(value):
    out = []
    for one in value if isinstance(value, (list, tuple)) else []:
        if isinstance(one, (list, tuple)):
            out.append([_string(x) for x in one if x is not None])
    return out


def get_intruder_results(client, args):
    size, offset = _page(args)
    query = {"limit": size, "offset": offset, "max_body": max(0, min(1_000_000, int(args.get("max_body") or 8192)))}
    return client.call("GET", "/intruder/attack/" + _attack_id(args), None, query)


def stop_intruder_attack(client, args):
    return client.call("POST", "/intruder/attack/" + _attack_id(args) + "/stop", {})


def pause_intruder_attack(client, args):
    paused = bool(args.get("paused", True))
    return client.call("POST", "/intruder/attack/" + _attack_id(args) + "/pause", {"paused": paused})


def get_websocket_history(client, args):
    size, offset = _page(args)
    query = {"limit": size, "offset": offset}
    if args.get("connection_id") is not None:
        query["connection_id"] = int(args["connection_id"])
    if args.get("include_payloads"):
        query["include_payloads"] = "true"
    return client.call("GET", "/websockets", None, query)


def list_tasks(client, args):
    return client.call("GET", "/tasks")


def pause_all_tasks(client, args):
    return client.call("POST", "/tasks/pause-all", {})


def resume_all_tasks(client, args):
    return client.call("POST", "/tasks/resume-all", {})


def annotate_history_item(client, args):
    if args.get("id") is None:
        raise ApiError(400, "Give the id of the history item.")
    body = {}
    if args.get("notes") is not None:
        body["notes"] = _string(args["notes"])
    if args.get("highlight") is not None:
        body["highlight"] = _string(args["highlight"]).lower()
    if not body:
        raise ApiError(400, "Give notes or highlight (red, orange, yellow, green, cyan, blue, pink, magenta, grey or none).")
    return client.call("PATCH", "/history/%s" % urllib.parse.quote(str(args["id"]), safe=""), body)


def url_in_scope(client, args):
    url = _string(args.get("url"))
    if not url:
        raise ApiError(400, "Give the URL to ask about.")
    return client.call("GET", "/scope", None, {"url": url})


_RAW_REQUEST = ("Either a raw HTTP request as text (line feeds are fine; a Host header alone says where it goes), "
                "or an object {url, method, headers, body} for one built from its parts.")

_TOOLS = [
    {
        "name": "send_http_request",
        "description": "Send one HTTP request through Open Suite and get the response. The request goes out with the "
                       "suite's network settings (upstream proxy, client certificates, session rules), and is recorded "
                       "nowhere else. Give a url for a simple request, or a full request for exact bytes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Where it goes. Required unless the request names its target itself."},
                "method": {"type": "string", "description": "The method of a request built from url, headers and body. GET unless given."},
                "headers": {"type": "string", "description": "Header lines for the request built from the url, one a line."},
                "body": {"type": "string", "description": "The body of the request built from the url."},
                "request": {"description": _RAW_REQUEST},
                "request_b64": {"type": "string", "description": "The request as base64, for one holding bytes that are not text."},
                "follow_redirects": {"type": "boolean", "description": "Follow 3xx answers, up to five. Off unless true."},
                "timeout_ms": {"type": "integer", "description": "How long to wait for the connection and the answer, in milliseconds (at most 120000)."},
            },
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "send_to_repeater",
        "description": "Hand a request to Open Suite's Repeater tab, where it can be edited and sent again by hand. "
                       "Nothing is sent until someone presses Send in the suite.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Where the request goes, when it is not named by a Host header."},
                "request": {"description": "The request to hand over. " + _RAW_REQUEST},
                "request_b64": {"type": "string"},
                "https": {"type": "boolean", "description": "The request goes over https, when a Host header alone says where."},
            },
            "required": ["request"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "send_to_intruder",
        "description": "Hand a request to Open Suite's Intruder as a new tab, ready for payload positions to be marked. "
                       "No attack is started.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "request": {"description": "The request to hand over. " + _RAW_REQUEST},
                "request_b64": {"type": "string"},
                "https": {"type": "boolean"},
            },
            "required": ["request"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "send_to_scanner",
        "description": "Hand a request to Open Suite's scanner as an active audit of that one request. The audit starts "
                       "on its own, and sends further requests derived from the one given.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "request": {"description": "The request to audit. " + _RAW_REQUEST},
                "request_b64": {"type": "string"},
                "https": {"type": "boolean"},
            },
            "required": ["request"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "list_tools",
        "description": "List the tools of the suite that a request can be handed to.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_proxy_history",
        "description": "Read the proxy history, newest last, a page at a time. Each item says its id, URL, method, "
                       "status, size, time and notes. Set include_bodies for the full request and response of each "
                       "(large: keep pages small), or use get_history_item for one.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "offset": {"type": "integer", "description": "How many of the newest items to skip. 0 starts at the newest page."},
                "page_size": {"type": "integer", "description": "Items in a page, 100 unless given, 500 at most."},
                "include_bodies": {"type": "boolean", "description": "Add each item's request and response. Off unless true."},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_history_item",
        "description": "Read one item of the history by its id, with its full request and response.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "start_scan",
        "description": "Start a scan of one or more URLs with Open Suite's scan engine (ZAP): a crawl, and an audit of "
                       "what it finds unless audit is false. Returns the task id to follow it with get_scan_status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {"type": "array", "items": {"type": "string"}, "description": "The http or https URLs to scan."},
                "audit": {"type": "boolean", "description": "Also run the active audit. On unless false."},
            },
            "required": ["urls"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "get_scan_status",
        "description": "Follow a scan started with start_scan: whether it is initializing, running, paused or succeeded, "
                       "how far its audit queue is, and the issues it has found so far.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "integer", "description": "The task id start_scan returned."},
                "include_issue_events": {"type": "boolean", "description": "Add the issues found so far. On unless false."},
            },
            "required": ["task_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "cancel_scan",
        "description": "Stop a scan started with start_scan. What it has found so far is kept.",
        "inputSchema": {"type": "object", "properties": {"task_id": {"type": "integer"}}, "required": ["task_id"]},
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_issues",
        "description": "Every issue the suite has found in this project, optionally narrowed to one host and one "
                       "severity (high, medium, low, informational).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Only issues on this host."},
                "severity": {"type": "string", "description": "Only issues of this severity."},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_issue_definitions",
        "description": "What each kind of issue the suite can report means: its description, remediation and references.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_scope",
        "description": "Read the suite's scope: the URL prefixes included and those excluded.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "set_scope",
        "description": "Add URL prefixes to the scope (or to its exclusions). A URL with only a host covers the whole "
                       "host; one with a path covers that path and what is under it. What is in the scope already stays.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include": {"type": "array", "items": {"type": "string"}, "description": "URLs to include."},
                "exclude": {"type": "array", "items": {"type": "string"}, "description": "URLs to leave out, such as a logout endpoint."},
            },
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "remove_from_scope",
        "description": "Take URL prefixes out of the scope, or out of its exclusions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include": {"type": "array", "items": {"type": "string"}},
                "exclude": {"type": "array", "items": {"type": "string"}},
            },
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "run_intruder_attack",
        "description": "Run an Intruder attack with no window: each payload is put in turn into the §marked§ positions of the "
                       "request and sent. This sends real traffic to the target. Returns the attack id to read results with "
                       "get_intruder_results. Sniper puts one payload in one position at a time; battering_ram puts the same "
                       "one in every position; pitchfork and cluster_bomb take one list per position.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "request": {"description": "The request to attack, its payload positions marked like §value§. " + _RAW_REQUEST},
                "request_b64": {"type": "string"},
                "payloads": {"description": "A list of strings, or for pitchfork and cluster_bomb a list of one list for each position.",
                             "type": "array", "items": {}},
                "attack_type": {"type": "string", "description": "sniper (default), battering_ram, pitchfork or cluster_bomb."},
                "threads": {"type": "integer", "description": "Requests at once, 5 unless given, 50 at most."},
                "throttle_ms": {"type": "integer", "description": "A pause before each request, in milliseconds."},
                "follow_redirects": {"type": "boolean"},
            },
            "required": ["request", "payloads"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
    },
    {
        "name": "get_intruder_results",
        "description": "Read the results of an attack started with run_intruder_attack, oldest first: the attack's state "
                       "(running, paused or finished) and a page of results, each with its payload, status, length, time and, "
                       "unless max_body is 0, the start of its response.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "attack_id": {"type": "integer"},
                "offset": {"type": "integer"},
                "page_size": {"type": "integer", "description": "Results in a page, 100 unless given, 500 at most."},
                "max_body": {"type": "integer", "description": "Characters of each request and response to include, 8192 unless given; 0 for none."},
            },
            "required": ["attack_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "stop_intruder_attack",
        "description": "Stop an attack started with run_intruder_attack. Requests already sent stay in the history.",
        "inputSchema": {"type": "object", "properties": {"attack_id": {"type": "integer"}}, "required": ["attack_id"]},
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "pause_intruder_attack",
        "description": "Hold an attack started with run_intruder_attack, or let it run again.",
        "inputSchema": {"type": "object", "properties": {"attack_id": {"type": "integer"}, "paused": {"type": "boolean", "description": "True to hold it, false to let it run."}},
                        "required": ["attack_id"]},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_websocket_history",
        "description": "Read the WebSocket messages that went through the proxy, newest last: connection, host, direction, "
                       "type, time and the start of the text of each. Set include_payloads for each payload in base64.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "offset": {"type": "integer", "description": "How many of the newest messages to skip."},
                "page_size": {"type": "integer", "description": "Messages in a page, 100 unless given, 500 at most."},
                "connection_id": {"type": "integer", "description": "Only the messages of one connection."},
                "include_payloads": {"type": "boolean", "description": "Add each payload in base64. Off unless true."},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "list_tasks",
        "description": "The scan and live tasks of the dashboard: their number, state, title and progress.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "pause_all_tasks",
        "description": "Hold every running scan and live task, as the dashboard's pause-all does.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "resume_all_tasks",
        "description": "Let every held scan and live task run again.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": True},
    },
    {
        "name": "annotate_history_item",
        "description": "Set the notes or the highlight of one item of the history, as its context menu does.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "The item's id, from get_proxy_history."},
                "notes": {"type": "string"},
                "highlight": {"type": "string", "description": "red, orange, yellow, green, cyan, blue, pink, magenta, grey, or none."},
            },
            "required": ["id"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "url_in_scope",

        "description": "Say whether one URL is inside the suite's scope.",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
]

_HANDLERS = {
    "send_http_request": send_http_request,
    "send_to_repeater": lambda c, a: send_to_tool(c, a, "repeater"),
    "send_to_intruder": lambda c, a: send_to_tool(c, a, "intruder"),
    "send_to_scanner": lambda c, a: send_to_tool(c, a, "scanner"),
    "list_tools": lambda c, a: c.call("GET", "/tools"),
    "get_proxy_history": get_proxy_history,
    "get_history_item": get_history_item,
    "start_scan": start_scan,
    "get_scan_status": get_scan_status,
    "cancel_scan": cancel_scan,
    "get_issues": get_issues,
    "get_issue_definitions": get_issue_definitions,
    "get_scope": get_scope,
    "set_scope": set_scope,
    "remove_from_scope": remove_from_scope,
    "url_in_scope": url_in_scope,
    "run_intruder_attack": run_intruder_attack,
    "get_intruder_results": get_intruder_results,
    "stop_intruder_attack": stop_intruder_attack,
    "pause_intruder_attack": pause_intruder_attack,
    "get_websocket_history": get_websocket_history,
    "list_tasks": list_tasks,
    "pause_all_tasks": pause_all_tasks,
    "resume_all_tasks": resume_all_tasks,
    "annotate_history_item": annotate_history_item,
}


def call_tool(client, name, arguments):
    """Run one tool; returns the MCP result object for {@code tools/call}."""
    handler = _HANDLERS.get(name)
    args = arguments if isinstance(arguments, dict) else {}
    if handler is None:
        return {"content": [{"type": "text", "text": "There is no tool named %r here." % name}],
                "isError": True}
    try:
        data = handler(client, args)
    except ApiError as e:
        return {"content": [{"type": "text", "text": "Open Suite: %s" % e}], "isError": True}
    except (TypeError, ValueError) as e:
        return {"content": [{"type": "text", "text": "That is not an argument the tool can use: %s" % e}], "isError": True}

    text = json.dumps(data, indent=1, ensure_ascii=False) if data is not None else "done"
    # A page of history with its bodies can run to megabytes: the answer says so, and how to see less.
    held_back = 0
    if len(text) > MAX_TEXT:
        held_back = len(text) - MAX_TEXT
        text = text[:MAX_TEXT] + ("\n... %d more characters held back. Ask for less: a smaller page_size, "
                                  "include_bodies false, or get_history_item for one item." % held_back)
    result = {"content": [{"type": "text", "text": text}], "isError": False}
    if isinstance(data, (dict, list)) and held_back == 0 and len(text) <= MAX_STRUCTURED:
        result["structuredContent"] = data
    return result


# ---- the protocol ----

# Where the protocol goes. The tests hand in a buffer; the program gives the
# real stdout, while anything Python itself prints is sent to stderr first.
OUT = sys.stdout


def _send(message):
    OUT.write(json.dumps(message, ensure_ascii=False) + "\n")
    OUT.flush()


def _result(id_, result):
    _send({"jsonrpc": "2.0", "id": id_, "result": result})


def _error(id_, code, message, data=None):
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    _send({"jsonrpc": "2.0", "id": id_, "error": error})


PARSE_ERROR = -32700
INVALID_REQUEST = -32600
INVALID_PARAMS = -32602
METHOD_NOT_FOUND = -32601
INTERNAL_ERROR = -32603


def handle(message):
    """Answer one message from the client. A message without an id is a notice, and is not answered."""
    if not isinstance(message, dict) or "method" not in message:
        _error(message.get("id") if isinstance(message, dict) else None, INVALID_REQUEST, "A message is a JSON object with a method.")
        return
    method, id_ = message["method"], message.get("id")
    if id_ is None:
        return   # a notice
    params = message.get("params") or {}
    try:
        _dispatch(method, id_, params)
    except ApiError as e:
        _error(id_, INTERNAL_ERROR, str(e))
    except Exception as e:   # a bug in one call must not take the server down with it
        _error(id_, INTERNAL_ERROR, "The server failed on that call: %s" % e)


def _dispatch(method, id_, params):
    if method == "initialize":
        asked = params.get("protocolVersion")
        _result(id_, {
            "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": NAME, "version": VERSION},
            "instructions": ("This is Open Suite, a web security testing tool. Use send_http_request to make requests, "
                             "start_scan and get_scan_status to scan, get_issues to read findings, and get_proxy_history "
                             "to see the traffic that went through its proxy. Only test hosts you are authorised to."),
        })
    elif method == "ping":
        _result(id_, {})
    elif method == "tools/list":
        _result(id_, {"tools": [_public(t) for t in _TOOLS]})
    elif method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str):
            _error(id_, INVALID_PARAMS, "tools/call needs the name of a tool.")
            return
        _result(id_, call_tool(CLIENT, name, params.get("arguments")))
    elif method == "resources/list":
        _result(id_, {"resources": []})
    elif method == "prompts/list":
        _result(id_, {"prompts": []})
    elif method.startswith("notifications/"):
        return
    else:
        _error(id_, METHOD_NOT_FOUND, "There is no %r method here." % method)


def _public(tool):
    """A tool as it is listed: its description, schema and annotations only."""
    return {k: tool[k] for k in ("name", "description", "inputSchema", "annotations") if k in tool}


def serve(client, stdin=None, out=None):
    """Read messages from {@code stdin} until the client closes it, answering each on {@code out}."""
    global OUT, CLIENT
    CLIENT = client
    if out is not None:
        OUT = out
    stream = stdin if stdin is not None else sys.stdin
    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            _error(None, PARSE_ERROR, "That line is not JSON.")
            continue
        if isinstance(message, list):
            # A batch is answered as a batch, in the order it was asked in.
            for one in message:
                handle(one)
        else:
            handle(message)


def main(argv=None):
    parser = argparse.ArgumentParser(description="The Open Suite MCP server (stdio).")
    parser.add_argument("--url", help="the suite's REST service URL (default %s, or OPENSUITE_URL)" % DEFAULT_URL)
    parser.add_argument("--api-key", help="an API key of the suite's REST API (or OPENSUITE_API_KEY)")
    parser.add_argument("--timeout", type=float, default=60, help="seconds to wait for the suite on an ordinary call")
    parser.add_argument("--check", action="store_true", help="say whether the suite can be reached, and exit")
    args = parser.parse_args(argv)
    client = Client(args.url, args.api_key, args.timeout)
    if args.check:
        try:
            client.call("GET", "/tools", timeout=5)
        except ApiError as e:
            print("Open Suite is not reachable: %s" % e)
            return 2
        print("Open Suite's REST API answered on %s." % client.base_url)
        return 0
    # Only the protocol goes to stdout; anything Python prints on its own goes to stderr.
    sys.stdout = sys.stderr
    serve(client, out=_STDOUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
