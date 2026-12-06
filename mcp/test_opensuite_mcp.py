#!/usr/bin/env python3
"""Tests for the Open Suite MCP server.

Stands in for the suite with a small fake of its REST API, so nothing here
needs Open Suite, a network beyond the loopback, or any installed package:

    python3 mcp/test_opensuite_mcp.py

Exits 0 when every case passes.
"""

import base64
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import opensuite_mcp as mcp  # noqa: E402

PASSED = []
FAILED = []


def test(name):
    def wrap(body):
        try:
            body()
            PASSED.append(name)
        except AssertionError as e:
            FAILED.append((name, "expected " + str(e)))
        except Exception as e:  # a module that throws has found nothing
            FAILED.append((name, "threw %s: %s" % (type(e).__name__, e)))
    return wrap


def is_true(condition, what):
    if not condition:
        raise AssertionError(what)


def equal(actual, expected, what):
    if actual != expected:
        raise AssertionError("%s: expected <%r> but was <%r>" % (what, expected, actual))


# ---- a fake of the suite's REST API ----

HISTORY = [
    {"id": 11, "url": "http://a.test/", "method": "GET", "status": 200, "length": 5, "notes": "first"},
    {"id": 12, "url": "http://a.test/login", "method": "POST", "status": 302, "length": 0, "notes": ""},
    {"id": 13, "url": "http://b.test/x", "method": "GET", "status": 404, "length": 9, "notes": "last"},
]
ISSUES = [
    {"name": "Cookie without SameSite", "severity": "low", "origin": "http://a.test", "path": "/", "parameter": ""},
    {"name": "Content type is not specified", "severity": "informational", "origin": "http://b.test", "path": "/x", "parameter": ""},
    {"name": "Cross site scripting", "severity": "high", "origin": "http://a.test", "path": "/search", "parameter": "q"},
]
WS = [
    {"connection_id": 7, "host": "a.test", "direction": "C2S", "type": "TEXT", "time": 1, "length": 5, "text": "hello"},
    {"connection_id": 8, "host": "b.test", "direction": "S2C", "type": "TEXT", "time": 2, "length": 5, "text": "world"},
]
STATE = {"scans": {}, "next": 1, "sent": [], "requests": [], "include": [], "exclude": [], "ws": WS, "attacks": {}, "attack": 1}


def _raw(text):
    """A stored request's bytes out of the JSON the endpoints were given."""
    return base64.b64decode(text).decode("utf-8") if text else ""


class Fake(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def _answer(self, status, data):
        out = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def _split(self):
        url = urllib.parse.urlsplit(self.path)
        parts = [p for p in url.path.split("/") if p]
        # Every path is /v0.1/... or /<key>/v0.1/...
        if parts and parts[0] != "v0.1":
            if parts[0] != "good-key":
                self._answer(401, {"error": "The API key is not valid."})
                return None
            parts = parts[1:]
        elif self.headers.get("Host") == "evil.test":
            self._answer(403, {"error": "Refused."})
            return None
        return parts[1:], dict(urllib.parse.parse_qsl(url.query))

    def do_GET(self):
        route = self._split()
        if route is None:
            return
        parts, query = route
        what = "/".join(parts)
        if what == "tools":
            return self._answer(200, ["repeater", "intruder", "sequencer"])
        if what == "history":
            size, offset = int(query.get("limit", 100)), int(query.get("offset", 0))
            end = len(HISTORY) - offset
            items = []
            for item in HISTORY[max(0, end - size):end]:
                item = dict(item)
                if query.get("bodies") == "true":
                    item["request"], item["request_b64"] = "GET / HTTP/1.1\r\n\r\n", base64.b64encode(b"GET / HTTP/1.1\r\n\r\n").decode()
                    item["response"] = "HTTP/1.1 200 OK\r\n\r\nbody"
                items.append(item)
            return self._answer(200, items)
        if parts and parts[0] == "history":
            return self._answer(200, [dict(HISTORY[0], request="one", response="two")])
        if what == "tasks":
            return self._answer(200, [{"number": 1, "type": "live_passive", "state": "running", "title": "Live audit", "requests": 4}])
        if what == "websockets":
            size, offset = int(query.get("limit", 100)), int(query.get("offset", 0))
            end = len(STATE["ws"]) - offset
            items = STATE["ws"][max(0, end - size):end]
            if "connection_id" in query:
                items = [m for m in items if m["connection_id"] == int(query["connection_id"])]
            out = []
            for m in items:
                m = dict(m)
                if query.get("include_payloads") == "true":
                    m["payload_b64"] = base64.b64encode(m.get("text", "").encode()).decode()
                out.append(m)
            return self._answer(200, out)
        if len(parts) == 3 and parts[0] == "intruder" and parts[1] == "attack":
            return self._answer(200, {"attack_id": int(parts[2]), "status": "finished", "total": 2, "done": 2,
                                      "results": [{"number": 1, "payload": "a", "status": 200, "response": "one"},
                                                  {"number": 2, "payload": "b", "status": 500, "response": "two"}][:int(query.get("limit", 100))]})
        if what == "issues":
            return self._answer(200, ISSUES)
        if what == "scope":
            if "url" in query:
                url = query["url"]
                inside = any(url.startswith(p) for p in STATE["include"]) and not any(url.startswith(p) for p in STATE["exclude"])
                return self._answer(200, {"url": url, "in_scope": inside})
            return self._answer(200, {"include": STATE["include"], "exclude": STATE["exclude"]})
        if what == "knowledge_base/issue_definitions":
            return self._answer(200, [{"name": "Cross site scripting", "description": "d", "remediation": "r"}])
        if len(parts) == 2 and parts[0] == "scan":
            return self._answer(200, {"task_id": int(parts[1]), "scan_status": "running", "issue_events": ISSUES[:1]})
        self._answer(404, {"error": "Unknown path."})

    def do_POST(self):
        route = self._split()
        if route is None:
            return
        parts, _ = route
        body = self._body()
        what = "/".join(parts)
        if what == "request":
            STATE["requests"].append(body)
            req = _raw(body.get("request_b64")) or body.get("request", "")
            first = req.split("\r\n")[0]
            return self._answer(200, {"status": 200, "time_ms": 3, "error": "", "request": req,
                                      "request_b64": body.get("request_b64", ""), "response": "HTTP/1.1 200 OK\r\n\r\nhi",
                                      "response_b64": base64.b64encode(b"HTTP/1.1 200 OK\r\n\r\nhi").decode(),
                                      "saw": first})
        if what == "send":
            STATE["sent"].append(body)
            return self._answer(200, {"sent": True, "tool": body["tool"]})
        if what == "intruder/attack":
            task = STATE["attack"]
            STATE["attack"] += 1
            STATE["attacks"][task] = body
            marks = (body.get("request") or base64.b64decode(body.get("request_b64", "")).decode("utf-8")).count("\u00a7") // 2
            return self._answer(201, {"attack_id": task, "positions": marks, "attack_type": body.get("attack_type", "sniper"),
                                      "payload_counts": ([len(body["payloads"])] if isinstance(body["payloads"][0], str) else [len(x) for x in body["payloads"]])})
        if len(parts) == 4 and parts[0] == "intruder" and parts[1] == "attack":
            if parts[3] == "stop":
                return self._answer(200, {"stopped": True, "attack_id": int(parts[2])})
            return self._answer(200, {"attack_id": int(parts[2]), "paused": body.get("paused")})
        if what in ("tasks/pause-all", "tasks/resume-all"):
            return self._answer(200, {"done": True})
        if what == "scan":
            task = STATE["next"]
            STATE["next"] += 1
            STATE["scans"][task] = body
            return self._answer(201, {"task_id": task})
        if what == "scope":
            STATE["include"] += body.get("include", [])
            STATE["exclude"] += body.get("exclude", [])
            return self._answer(200, {"include": STATE["include"], "exclude": STATE["exclude"]})
        if len(parts) == 3 and parts[2] == "cancel":
            return self._answer(200, {"task_id": int(parts[1]), "cancelled": 1})
        self._answer(404, {"error": "Unknown path."})

    def do_PATCH(self):
        route = self._split()
        if route is None:
            return
        parts, _ = route
        body = self._body()
        for item in HISTORY:
            if len(parts) == 2 and parts[0] == "history" and str(item["id"]) == parts[1]:
                item.update({k: v for k, v in body.items() if k in ("notes", "highlight")})
                return self._answer(200, [dict(item)])
        self._answer(404, {"error": "No history item has that id."})

    def do_DELETE(self):
        route = self._split()
        if route is None:
            return
        parts, _ = route
        body = self._body()
        for url in body.get("include", []):
            if url in STATE["include"]:
                STATE["include"].remove(url)
        for url in body.get("exclude", []):
            if url in STATE["exclude"]:
                STATE["exclude"].remove(url)
        self._answer(200, {"include": STATE["include"], "exclude": STATE["exclude"]})


class FakeServer:
    def __init__(self):
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


# ---- the cases ----

@test("the API key travels in the path, and a wrong one is reported as the suite's answer")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, "good-key")
        equal(c.call("GET", "/tools"), ["repeater", "intruder", "sequencer"], "a key in the path")
        try:
            mcp.Client(fake.url, "bad-key").call("GET", "/tools")
            raise AssertionError("the call to be refused")
        except mcp.ApiError as e:
            equal(e.status, 401, "the status")
            is_true("OPENSUITE_API_KEY" in str(e), "the message says what to do: " + str(e))
    finally:
        fake.close()


@test("a suite that is not there is said so, with where to switch it on")
def _():
    try:
        mcp.Client("http://127.0.0.1:9", None, 2).call("GET", "/tools")
        raise AssertionError("the call to fail")
    except mcp.ApiError as e:
        equal(e.status, 0, "no answer at all")
        is_true("Settings > Suite > REST API" in str(e), "the message: " + str(e))


@test("send_http_request builds a request from a url, method, headers and body")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        out = mcp.call_tool(c, "send_http_request", {"url": "http://a.test:8080/p/a?x=1", "method": "post", "headers": "X-One: 1\nX-Two: 2", "body": "hello"})
        is_true(not out["isError"], str(out))
        sent = _raw(STATE["requests"][-1]["request_b64"])
        equal(sent.split("\r\n")[0], "POST /p/a?x=1 HTTP/1.1", "the request line")
        is_true("Host: a.test:8080\r\n" in sent and "X-One: 1\r\n" in sent and "Content-Length: 5\r\n" in sent and sent.endswith("\r\n\r\nhello"), "the head and body: " + repr(sent))
        is_true(STATE["requests"][-1]["follow_redirects"] is False, "redirects are not followed unless asked")
        equal(json.loads(out["content"][0]["text"])["status"], 200, "the answer is the suite's")
        is_true(out.get("structuredContent", {}).get("status") == 200, "and structured too")

        mcp.call_tool(c, "send_http_request", {"url": "https://a.test/", "follow_redirects": True, "timeout_ms": 2500})
        sent = STATE["requests"][-1]
        equal((sent["url"], sent["follow_redirects"], sent["timeout_ms"]), ("https://a.test/", True, 2500), "a plain GET, with its options")
        equal(_raw(sent["request_b64"]).split("\r\n")[0], "GET / HTTP/1.1", "GET on the root")
        is_true("Host: a.test\r\n" in _raw(sent["request_b64"]), "no port on the usual one")

        # A raw request as text, bare line feeds and all, is passed on as it was.
        mcp.call_tool(c, "send_http_request", {"url": "http://a.test/", "request": "PUT /x HTTP/1.1\nHost: a.test\n\n"})
        equal(STATE["requests"][-1]["request"], "PUT /x HTTP/1.1\nHost: a.test\n\n", "the raw request")
        # ... and as the parts of one, or base64.
        mcp.call_tool(c, "send_http_request", {"request": {"url": "http://a.test/q", "method": "DELETE", "headers": "A: b"}})
        equal(_raw(STATE["requests"][-1]["request_b64"]).split("\r\n")[0], "DELETE /q HTTP/1.1", "from its parts")
        mcp.call_tool(c, "send_http_request", {"url": "http://a.test/", "request_b64": base64.b64encode(b"HEAD / HTTP/1.1\r\n\r\n").decode()})
        equal(_raw(STATE["requests"][-1]["request_b64"]), "HEAD / HTTP/1.1\r\n\r\n", "from base64")

        out = mcp.call_tool(c, "send_http_request", {"method": "GET"})
        is_true(out["isError"] and "Give a url" in out["content"][0]["text"], "nothing to send: " + str(out))
        out = mcp.call_tool(c, "send_http_request", {"url": "http://a.test/", "timeout_ms": "soon"})
        is_true(out["isError"] and "not an argument" in out["content"][0]["text"], "an argument of the wrong kind: " + str(out))
    finally:
        fake.close()


@test("a request is handed to Repeater, Intruder or the scanner, or to any tool by name")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        raw = "GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n"
        for tool in ("send_to_repeater", "send_to_intruder", "send_to_scanner"):
            out = mcp.call_tool(c, tool, {"url": "http://a.test/", "request": raw})
            is_true(not out["isError"], str(out))
        equal([s["tool"] for s in STATE["sent"]], ["repeater", "intruder", "scanner"], "each to its own tool")
        equal(STATE["sent"][0]["request"], raw, "the request as given")
        out = mcp.call_tool(c, "list_tools", {})
        equal(json.loads(out["content"][0]["text"]), ["repeater", "intruder", "sequencer"], "the tools there are")
        out = mcp.call_tool(c, "send_to_repeater", {"url": "http://a.test/"})
        is_true(out["isError"] and "Give the request" in out["content"][0]["text"], "a request is needed: " + str(out))
    finally:
        fake.close()


@test("the proxy history pages back from the newest, with bodies only when asked")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        page = json.loads(mcp.call_tool(c, "get_proxy_history", {"page_size": 2})["content"][0]["text"])
        equal([i["id"] for i in page], [12, 13], "the newest two")
        is_true(all("request" not in i for i in page), "no bodies")
        page = json.loads(mcp.call_tool(c, "get_proxy_history", {"page_size": 2, "offset": 2})["content"][0]["text"])
        equal([i["id"] for i in page], [11], "and back from there")
        page = json.loads(mcp.call_tool(c, "get_proxy_history", {"page_size": 5000, "include_bodies": True})["content"][0]["text"])
        equal(len(page), 3, "a page is never larger than the most a client should be given")
        is_true(page[0]["request"] == "GET / HTTP/1.1\r\n\r\n", "with bodies")
        one = json.loads(mcp.call_tool(c, "get_history_item", {"id": 11})["content"][0]["text"])
        equal((one[0]["id"], one[0]["response"]), (11, "two"), "one item by id")
    finally:
        fake.close()


@test("scans are started, followed and stopped by their task id")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        out = mcp.call_tool(c, "start_scan", {"urls": "http://a.test/ https://b.test/"})
        equal((json.loads(out["content"][0]["text"])["task_id"], STATE["scans"][1]), (1, {"urls": ["http://a.test/", "https://b.test/"], "audit": True}), "started with the URLs given, line by line")
        mcp.call_tool(c, "start_scan", {"urls": ["http://c.test/"], "audit": False})
        equal(STATE["scans"][2]["audit"], False, "a crawl alone")
        status = json.loads(mcp.call_tool(c, "get_scan_status", {"task_id": 1})["content"][0]["text"])
        equal((status["scan_status"], len(status["issue_events"])), ("running", 1), "followed")
        status = json.loads(mcp.call_tool(c, "get_scan_status", {"task_id": 1, "include_issue_events": False})["content"][0]["text"])
        is_true("issue_events" not in status, "without its issues when not wanted")
        equal(json.loads(mcp.call_tool(c, "cancel_scan", {"task_id": 1})["content"][0]["text"])["cancelled"], 1, "stopped")
        is_true(mcp.call_tool(c, "start_scan", {"urls": []})["isError"], "no URLs is an error")
    finally:
        fake.close()


@test("issues are read whole or narrowed to a host and a severity")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        equal(json.loads(mcp.call_tool(c, "get_issues", {})["content"][0]["text"])["count"], 3, "every one")
        out = json.loads(mcp.call_tool(c, "get_issues", {"host": "A.test", "severity": "HIGH"})["content"][0]["text"])
        equal([i["name"] for i in out["issues"]], ["Cross site scripting"], "high ones on a.test, whatever the case")
        equal(len(json.loads(mcp.call_tool(c, "get_issue_definitions", {})["content"][0]["text"])), 1, "the definitions")
    finally:
        fake.close()


@test("the scope is read, widened, asked about and narrowed")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        mcp.call_tool(c, "set_scope", {"include": ["http://a.test/"], "exclude": ["http://a.test/logout"]})
        out = json.loads(mcp.call_tool(c, "get_scope", {})["content"][0]["text"])
        equal(out, {"include": ["http://a.test/"], "exclude": ["http://a.test/logout"]}, "what was set")
        equal(json.loads(mcp.call_tool(c, "url_in_scope", {"url": "http://a.test/x"})["content"][0]["text"])["in_scope"], True, "in")
        equal(json.loads(mcp.call_tool(c, "url_in_scope", {"url": "http://a.test/logout"})["content"][0]["text"])["in_scope"], False, "but an exclusion is not")
        mcp.call_tool(c, "remove_from_scope", {"exclude": ["http://a.test/logout"]})
        equal(json.loads(mcp.call_tool(c, "get_scope", {})["content"][0]["text"])["exclude"], [], "the exclusion is gone")
        is_true(mcp.call_tool(c, "set_scope", {})["isError"], "nothing to set")
    finally:
        fake.close()


@test("an answer too long for a model's context is cut, and says so")
def _():
    fake = FakeServer()
    try:
        old = mcp.MAX_TEXT
        mcp.MAX_TEXT = 40
        out = mcp.call_tool(mcp.Client(fake.url, None), "get_issues", {})
        text = out["content"][0]["text"]
        is_true(len(json.dumps(out)) < 600 and "structuredContent" not in out, "cut, and not said twice: " + str(out)[:300])
        is_true("held back" in text and "page_size" in text, "and it says what was cut and what to do: " + text[-160:])
        mcp.MAX_TEXT = old
    finally:
        fake.close()


@test("the protocol is answered over its lines: initialize, list, call, ping, errors and notices")
def _():
    fake = FakeServer()
    try:
        out = io.StringIO()
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            "{ not json",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "url_in_scope", "arguments": {"url": "http://a.test/"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "no such tool"}},
            {"jsonrpc": "2.0", "id": 5, "method": "ping"},
            {"jsonrpc": "2.0", "id": 6, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 7, "method": "nothing/here"},
            {"jsonrpc": "2.0", "id": "text id", "method": "ping"},
        ]
        mcp.serve(mcp.Client(fake.url, None), io.StringIO("\n".join(json.dumps(l) if isinstance(l, dict) else l for l in lines) + "\n"), out)
        answers = [json.loads(l) for l in out.getvalue().splitlines()]
        equal([a.get("id") for a in answers], [1, None, 2, 3, 4, 5, 6, 7, "text id"], "one answer for each request, none for the notice, ids kept as they came")
        equal(answers[0]["result"]["protocolVersion"], "2025-03-26", "the client's version is echoed back")
        equal(answers[0]["result"]["serverInfo"]["name"], mcp.NAME, "the server names itself")
        equal(answers[1]["error"]["code"], mcp.PARSE_ERROR, "a line that is not JSON")
        tools = answers[2]["result"]["tools"]
        equal(len(tools), len(mcp._TOOLS), "every tool is listed")
        is_true(all(t["inputSchema"]["type"] == "object" and t["description"] and t["annotations"]["readOnlyHint"] in (True, False) for t in tools), "each with a schema, a description and its annotations")
        is_true(not answers[3]["result"]["isError"] and "in_scope" in answers[3]["result"]["content"][0]["text"], "a call answered")
        is_true(answers[4]["result"]["isError"] and "no tool named" in answers[4]["result"]["content"][0]["text"], "a tool that is not there is an error of the tool, not of the protocol")
        equal(answers[5]["result"], {}, "a ping")
        equal(answers[6]["result"], {"resources": []}, "no resources")
        equal(answers[7]["error"]["code"], mcp.METHOD_NOT_FOUND, "an unknown method")
        equal(answers[8]["result"], {}, "an id may be text")

        # A batch is answered as a batch, and the first new protocol version is proposed for one never heard of.
        out = io.StringIO()
        mcp.serve(mcp.Client(fake.url, None), io.StringIO(json.dumps([
            {"jsonrpc": "2.0", "id": "a", "method": "initialize", "params": {"protocolVersion": "1999-01-01"}},
            {"jsonrpc": "2.0", "id": "b", "method": "ping"}]) + "\n"), out)
        answers = [json.loads(l) for l in out.getvalue().splitlines()]
        equal((len(answers), answers[0]["result"]["protocolVersion"]), (2, mcp.PROTOCOL_VERSIONS[0]), "a batch, and the newest version proposed")
    finally:
        fake.close()


@test("the server runs as a program, speaking on stdout and nothing else")
def _():
    fake = FakeServer()
    try:
        script = os.path.join(HERE, "opensuite_mcp.py")
        asked = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                 {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_issues", "arguments": {"severity": "high"}}}]
        done = subprocess.run([sys.executable, "-I", script, "--url", fake.url, "--api-key", "good-key"],
                              input="\n".join(json.dumps(a) for a in asked) + "\n", capture_output=True, text=True, timeout=60)
        equal(done.returncode, 0, "a clean exit when the client closes the stream")
        equal(done.stderr, "", "nothing on stderr: " + done.stderr)
        answers = [json.loads(l) for l in done.stdout.splitlines()]
        equal([a["id"] for a in answers], [1, 2, 3], "three answers, and only protocol on stdout")
        equal(len(answers[1]["result"]["tools"]), len(mcp._TOOLS), "the tools")
        equal(len(answers[2]["result"]["structuredContent"]["issues"]), 1, "a call through the key")

        done = subprocess.run([sys.executable, "-I", script, "--url", fake.url, "--check"], capture_output=True, text=True, timeout=60)
        equal(done.returncode, 0, "--check passes while the suite is there")
        done = subprocess.run([sys.executable, "-I", script, "--url", "http://127.0.0.1:9", "--check"], capture_output=True, text=True, timeout=60)
        equal(done.returncode, 2, "and fails when it is not: " + done.stdout)
    finally:
        fake.close()


@test("an Intruder attack is run without a window, and its results read back a page at a time")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        raw = "GET /?q=\u00a7x\u00a7 HTTP/1.1\r\nHost: a.test\r\n\r\n"
        out = mcp.call_tool(c, "run_intruder_attack", {"url": "http://a.test/", "request": raw, "payloads": ["1", "2"]})
        is_true(not out["isError"], str(out))
        made = json.loads(out["content"][0]["text"])
        equal((made["attack_id"], made["positions"], made["attack_type"], made["payload_counts"]), (1, 1, "sniper", [2]), "started: " + str(made))
        equal(STATE["attacks"][1]["request"], raw, "the marked request as given")
        equal(STATE["attacks"][1]["payloads"], ["1", "2"], "the payloads")

        mcp.call_tool(c, "run_intruder_attack", {"url": "http://a.test/", "request": raw, "payloads": [["1"], ["2"]], "attack_type": "cluster_bomb", "threads": 2, "throttle_ms": 10})
        equal((STATE["attacks"][2]["attack_type"], STATE["attacks"][2]["payloads"], STATE["attacks"][2]["threads"], STATE["attacks"][2]["throttle_ms"]),
              ("cluster_bomb", [["1"], ["2"]], 2, 10), "a list for each position, with its options")
        mcp.call_tool(c, "run_intruder_attack", {"request": {"url": "http://a.test/", "method": "POST", "body": "a=\u00a71\u00a7"}, "payloads": ["x"]})
        is_true("\u00a71\u00a7" in base64.b64decode(STATE["attacks"][3]["request_b64"]).decode(), "a request from its parts")

        page = json.loads(mcp.call_tool(c, "get_intruder_results", {"attack_id": 1})["content"][0]["text"])
        equal((page["status"], page["total"], len(page["results"])), ("finished", 2, 2), "read back")
        page = json.loads(mcp.call_tool(c, "get_intruder_results", {"attack_id": 1, "page_size": 1, "max_body": 0})["content"][0]["text"])
        equal(len(page["results"]), 1, "a page of one")
        equal(json.loads(mcp.call_tool(c, "stop_intruder_attack", {"attack_id": 1})["content"][0]["text"])["stopped"], True, "stopped")
        equal(json.loads(mcp.call_tool(c, "pause_intruder_attack", {"attack_id": 1, "paused": False})["content"][0]["text"])["paused"], False, "let run again")
        is_true(mcp.call_tool(c, "get_intruder_results", {})["isError"], "an id is needed")
        is_true(mcp.call_tool(c, "run_intruder_attack", {"request": raw, "payloads": []})["isError"], "payloads are needed")
    finally:
        fake.close()


@test("WebSocket messages, tasks and annotations on history items")
def _():
    fake = FakeServer()
    try:
        c = mcp.Client(fake.url, None)
        page = json.loads(mcp.call_tool(c, "get_websocket_history", {})["content"][0]["text"])
        equal([m["text"] for m in page], ["hello", "world"], "the messages, oldest first")
        page = json.loads(mcp.call_tool(c, "get_websocket_history", {"connection_id": 8, "include_payloads": True})["content"][0]["text"])
        equal((len(page), base64.b64decode(page[0]["payload_b64"]).decode()), (1, "world"), "one connection, with its payload")

        tasks = json.loads(mcp.call_tool(c, "list_tasks", {})["content"][0]["text"])
        equal((tasks[0]["title"], tasks[0]["state"]), ("Live audit", "running"), "the tasks")
        equal(json.loads(mcp.call_tool(c, "pause_all_tasks", {})["content"][0]["text"]), {"done": True}, "paused")
        equal(json.loads(mcp.call_tool(c, "resume_all_tasks", {})["content"][0]["text"])["done"], True, "resumed")

        out = json.loads(mcp.call_tool(c, "annotate_history_item", {"id": 13, "notes": "look here", "highlight": "RED"})["content"][0]["text"])
        equal((out[0]["notes"], out[0]["highlight"]), ("look here", "red"), "annotated, the colour by its name")
        equal(HISTORY[2]["notes"], "look here", "and the suite holds it")
        mcp.call_tool(c, "annotate_history_item", {"id": 13, "highlight": "none"})
        equal(HISTORY[2]["highlight"], "none", "cleared")
        is_true(mcp.call_tool(c, "annotate_history_item", {"id": 13})["isError"], "nothing to set")
        is_true(mcp.call_tool(c, "annotate_history_item", {"notes": "x"})["isError"], "an id is needed")
    finally:
        fake.close()


@test("every tool has a handler, a schema and a description")
def _():
    names = [t["name"] for t in mcp._TOOLS]
    equal(len(names), len(set(names)), "no tool is listed twice")
    equal(set(names), set(mcp._HANDLERS), "each listed tool can be called, and no handler is unlisted")
    for t in mcp._TOOLS:
        is_true(t["description"].strip() and t["inputSchema"].get("type") == "object", t["name"])
        is_true(set(t["inputSchema"].get("required", [])) <= set(t["inputSchema"]["properties"]), t["name"] + ": a required argument is one of its properties")


if __name__ == "__main__":
    # The cases ran as they were defined; this only reports them.
    print("Open Suite MCP server tests")
    for name in PASSED:
        print("  ok    " + name)
    print()
    if FAILED:
        print("Failures:")
        for name, detail in FAILED:
            print("    " + name)
            print("        " + detail)
        print()
    print("%d cases, %d passed, %d failed" % (len(PASSED) + len(FAILED), len(PASSED), len(FAILED)))
    sys.exit(1 if FAILED else 0)
