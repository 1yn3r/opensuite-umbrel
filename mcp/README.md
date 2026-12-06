# Open Suite MCP server

An [MCP](https://modelcontextprotocol.io) server for Open Suite, along the lines
of Burp's: an AI assistant in any MCP client can send HTTP requests through the
suite, hand requests to Repeater, Intruder or the scanner, read the proxy
history, follow scans and read findings, and work with the scope.

It is one file, `opensuite_mcp.py`, and needs only Python 3.8 or later: no
packages to install. It speaks MCP over stdio, and every tool is a call on the
suite's REST API.

## Set it up

1. Open Open Suite and go to **Settings > Suite > REST API**.
2. Switch **Service running** on. Note the service URL (`http://127.0.0.1:1337` unless changed).
3. Either add a key under the API keys, or tick **Allow access without API key** (less secure: any program on this machine, and any web page that can reach the port with a loopback `Host`, can then use the API).
4. Add the server to your MCP client:

```json
{
  "mcpServers": {
    "opensuite": {
      "command": "python3",
      "args": ["/path/to/open-suite/mcp/opensuite_mcp.py"],
      "env": {
        "OPENSUITE_URL": "http://127.0.0.1:1337",
        "OPENSUITE_API_KEY": "paste a key here, or leave it out"
      }
    }
  }
}
```

| Client | Where the snippet goes |
|---|---|
| Claude Desktop | `claude_desktop_config.json` |
| Claude Code | `claude mcp add opensuite -e OPENSUITE_API_KEY=... -- python3 /path/to/open-suite/mcp/opensuite_mcp.py` |
| Cursor, Cline, Zed, ZCode and other clients | their MCP servers settings, in the same shape |

The same two settings can be given as arguments instead: `--url` and `--api-key`.

Check that the suite can be reached:

```sh
python3 mcp/opensuite_mcp.py --check
```

## The tools

| Tool | What it does |
|---|---|
| `send_http_request` | Sends one request through the suite's HTTP client and returns the response. Give a `url` (with optional `method`, `headers`, `body`), or a full `request` as raw text, as `{url, method, headers, body}`, or base64. Optional `follow_redirects` and `timeout_ms`. |
| `send_to_repeater` | Puts a request in a Repeater tab. Nothing is sent until someone presses Send in the suite. |
| `send_to_intruder` | Opens the request as an Intruder tab. No attack is started. |
| `send_to_scanner` | Starts an active audit of that one request. This does send traffic. |
| `list_tools` | The tools of the suite a request can be handed to. |
| `get_proxy_history` | A page of the proxy history, newest last: `offset`, `page_size` (100 by default, 500 at most), and `include_bodies` for the full request and response of each item. |
| `get_history_item` | One item by its `id`, with its full request and response. |
| `start_scan` | Starts a crawl, and an active audit unless `audit` is false, of the `urls` given. Returns the `task_id`. |
| `get_scan_status` | Follows a scan by `task_id`: its status, audit queue counts, and the issues found so far. |
| `cancel_scan` | Stops a scan by `task_id`. Findings so far are kept. |
| `get_issues` | Every finding in the project, optionally narrowed by `host` and `severity`. |
| `get_issue_definitions` | What each kind of issue means: description, remediation, references. |
| `get_scope` | The include and exclude URL prefixes of the scope. |
| `set_scope` | Adds `include` and `exclude` prefixes. A host alone covers the whole host. |
| `remove_from_scope` | Takes `include` or `exclude` prefixes out. |
| `url_in_scope` | Whether one `url` is in scope. |

A raw request may be written with bare line feeds; its head is put on CRLF
lines before it is sent. Where it goes is taken from `url` when given, else
from its `Host` header (set `https` true for TLS), else from an absolute URL in
its request line.

Responses come back with both a text form (`response`) and base64
(`response_b64`), so a body that is not text survives. An answer over 200,000
characters is cut and says how much was held back.

## Notes

- Only the scope of what the suite can do is exposed. Anything the REST API
  cannot do yet, such as reading Intruder results, has no tool.
- The tools act with the suite's own settings: upstream proxies, client
  certificates and session rules apply to `send_http_request`, and `start_scan`
  uses the engine and limits configured in the suite.
- Only test hosts you are authorised to test. `send_http_request`,
  `send_to_scanner` and `start_scan` send real traffic to real hosts.

## Tests

```sh
python3 mcp/test_opensuite_mcp.py
```

Twelve cases against a stand-in for the REST API, including one that runs the
server as a program and speaks MCP to it over stdio. `./test.sh` runs them too
when a `python3` is installed.

## REST API

The server uses these endpoints of the suite's REST API (`/v0.1/...`, or
`/<api key>/v0.1/...` when keys are required):

```
POST   /request                     {"url": "...", "request": "<raw>" | "request_b64": "...", "follow_redirects": false, "timeout_ms": 30000}
POST   /send                        {"tool": "repeater", "url": "...", "request": "<raw>"}
GET    /tools
GET    /history?limit=N&offset=N&bodies=true
GET    /history/{id}
POST   /scan                        {"urls": ["http://..."], "audit": true}
GET    /scan/{task id}
POST   /scan/{task id}/cancel
GET    /issues
GET    /knowledge_base/issue_definitions
GET    /scope       (?url=... for one URL)
POST   /scope                       {"include": [...], "exclude": [...]}
DELETE /scope                       {"include": [...], "exclude": [...]}
```

A request to the service that names another site in its `Host` header, or
carries an `Origin` of another site, is refused with 403, so that a web page
cannot use the service as its reader.
