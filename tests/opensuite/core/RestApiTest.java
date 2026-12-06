package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.ArrayList;
import java.util.Map;
import java.util.List;

/** The REST API: who is let in, and what each endpoint answers. */
public final class RestApiTest {

    public void run() {
        Harness.suite("rest api");

        Harness.test("a request needs an enabled key unless keys are switched off", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            String good = RestApi.newKey(), disabled = RestApi.newKey();
            try {
                s.set(RestApi.KEYS, "true\tci\t2026-01-01\t" + RestApi.hash(good) + "\nfalse\told\t2025-01-01\t" + RestApi.hash(disabled) + "\n");
                RestApi api = ctx.restApi();
                Expect.isTrue(api.handle("GET", "/v0.1/", "")[0].startsWith("401"), "no key");
                Expect.isTrue(api.handle("GET", "/not-the-key/v0.1/", "")[0].startsWith("401"), "a wrong key");
                Expect.isTrue(api.handle("GET", "/" + disabled + "/v0.1/", "")[0].startsWith("401"), "a disabled key");
                Expect.isTrue(api.handle("GET", "/" + good + "/v0.1/", "")[0].startsWith("200"), "the key");
                Expect.isTrue(!s.get(RestApi.KEYS, "").contains(good), "the key itself is not what is stored");
                s.set(RestApi.NO_KEY, "true");
                Expect.isTrue(api.handle("GET", "/v0.1/", "")[0].startsWith("200"), "keys switched off");
            } finally { s.remove(RestApi.KEYS); s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a scan is started for each URL and can be followed by its task id", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"http://a.test/\"]}")[0].startsWith("503"), "no scanner yet");
                List<String> launched = new ArrayList<>();
                ctx.setScanLauncher((url, audit) -> launched.add(url + " " + audit));
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{}")[0].startsWith("400"), "no URLs");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"file:///etc/passwd\"]}")[0].startsWith("400"), "only http and https are scanned");
                Expect.isTrue(launched.isEmpty(), "and nothing was launched for the refused requests");
                String[] made = api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://a.test/\", \"https://b.test/x\"], \"audit\": false}");
                Expect.isTrue(made[0].startsWith("201") && made.length == 3, "created, with a Location");
                Expect.isTrue(launched.equals(List.of("http://a.test/ false", "https://b.test/x false")), "launched " + launched);
                String[] status = api.handle("GET", "/v0.1/scan/" + made[2], "");
                Expect.isTrue(status[0].startsWith("200") && status[1].contains("\"scan_status\":\"initializing\""), status[1]);
                Expect.isTrue(api.handle("GET", "/v0.1/scan/999", "")[0].startsWith("404"), "an unknown task id");
                Expect.isTrue(api.handle("GET", "/v0.1/scan", "")[0].startsWith("405"), "the wrong method");
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a request is sent once and answered with what came back", () -> {
            Server srv = null;
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                srv = new Server((rq, out) -> {
                    String seen = header(rq, "X-One");
                    byte[] b = "hi there".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
                    out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n" + (seen.isEmpty() ? "" : "X-Seen: " + seen + "\r\n")
                            + "Content-Length: " + b.length + "\r\nConnection: close\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
                    out.write(b);
                });
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                String url = "http://127.0.0.1:" + srv.port() + "/hello?a=1";

                // A URL alone is a GET built from it.
                String[] got = api.handle("POST", "/v0.1/request", "{\"url\":\"" + url + "\"}");
                Expect.isTrue(got[0].startsWith("200"), got[0] + " " + got[1]);
                Expect.isTrue(got[1].contains("\"status\":200") && got[1].contains("hi there"), "the response, as text: " + got[1]);
                Expect.isTrue(got[1].contains("GET /hello?a=1 HTTP/1.1\\r\\nHost: 127.0.0.1:" + srv.port()), "a GET built from the URL");

                // A raw request, with bare line feeds as an agent types it, goes out with its headers.
                String raw = "POST /hello HTTP/1.1\nHost: anything\nX-One: kept\nContent-Length: 0\n\n";
                got = api.handle("POST", "/v0.1/request", "{\"url\":\"" + url + "\",\"request\":" + RestApi.str(raw) + "}");
                Expect.isTrue(got[0].startsWith("200"), got[0] + " " + got[1]);
                Expect.isTrue(got[1].contains("POST /hello HTTP/1.1\\r\\nHost: anything") && got[1].contains("X-One: kept"), "the request as given, on CRLF lines");
                Expect.isTrue(got[1].contains("X-Seen: kept"), "the server saw the header: " + got[1]);

                // The same as base64, for a request that is not all text.
                String b64 = java.util.Base64.getEncoder().encodeToString(raw.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
                got = api.handle("POST", "/v0.1/request", "{\"url\":\"" + url + "\",\"request_b64\":\"" + b64 + "\"}");
                Expect.isTrue(got[0].startsWith("200") && got[1].contains("X-Seen: kept"), "the base64 form: " + got[1]);

                // Where it goes can come from the Host header instead of a URL.
                got = api.handle("POST", "/v0.1/request",
                        "{\"request\":\"GET /hello HTTP/1.1\\r\\nHost: 127.0.0.1:" + srv.port() + "\\r\\n\\r\\n\"}");
                Expect.isTrue(got[0].startsWith("200") && got[1].contains("hi there"), "the Host header names the server: " + got[1]);

                Expect.isTrue(api.handle("GET", "/v0.1/request", "").length == 2 && api.handle("GET", "/v0.1/request", "")[0].startsWith("405"), "POST only");
                Expect.isTrue(api.handle("POST", "/v0.1/request", "{\"url\":\"file:///etc/passwd\"}")[0].startsWith("400"), "only http and https");
                Expect.isTrue(api.handle("POST", "/v0.1/request", "{\"url\":\"" + url + "\",\"request_b64\":\"not base64!\"}")[0].startsWith("400"), "base64 that is not");
                Expect.isTrue(api.handle("POST", "/v0.1/request", "{\"request\":\"GET / HTTP/1.1\\r\\n\\r\\n\"}")[0].startsWith("400"), "nothing says where it goes");
                Expect.isTrue(api.handle("POST", "/v0.1/request", "not json")[0].startsWith("400"), "a body that is not a JSON object");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally { try { if (srv != null) srv.close(); } catch (Exception ignore) { } s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a request is handed to a tool that is there, and only to one that is", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                List<String> got = new ArrayList<>();
                ctx.registerSink("repeater", (svc, req, resp, cap) -> got.add(svc.url() + " " + req.method() + " " + cap));
                String body = "{\"tool\":\"repeater\",\"url\":\"https://a.test/x\",\"request\":\"PUT /y HTTP/1.1\\nHost: a.test\\n\\n\",\"anything\":\"{\\\"tool\\\":\\\"other\\\"}\"}";
                String[] sent = api.handle("POST", "/v0.1/send", body);
                Expect.isTrue(sent[0].startsWith("200") && sent[1].contains("\"sent\":true"), sent[0] + " " + sent[1]);
                Expect.equal(got.size(), 1, "the repeater was given it");
                Expect.isTrue(got.get(0).equals("https://a.test PUT rest api"), "the service from the URL, the request as given: " + got.get(0));
                Expect.isTrue(api.handle("POST", "/v0.1/send", "{\"tool\":\"no such tool\",\"url\":\"https://a.test/\"}")[0].startsWith("404"), "no tool of that name");
                Expect.isTrue(api.handle("POST", "/v0.1/send", "{\"url\":\"https://a.test/\"}")[0].startsWith("400"), "no tool named");
                String[] tools = api.handle("GET", "/v0.1/tools", "");
                Expect.isTrue(tools[0].startsWith("200") && tools[1].contains("\"repeater\"") && !tools[1].contains("\"scanner\""),
                        "the tools that take a send: " + tools[1]);
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("the history pages back from the newest, with bodies when asked", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                HttpService svc = HttpService.parse("http://a.test");
                for (int i = 1; i <= 5; i++) {
                    LogEntry e = new LogEntry("proxy", svc, new HttpMessage(Bytes.bytes("GET /p" + i + " HTTP/1.1\r\nHost: a.test\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody" + i)));
                    e.setNotes("n" + i);
                    ctx.store().add(e);
                }
                String[] page = api.handle("GET", "/v0.1/history?limit=2&offset=1", "");
                Expect.isTrue(page[0].startsWith("200"), page[0]);
                Expect.isTrue(page[1].contains("\"notes\":\"n4\"") && page[1].contains("\"notes\":\"n3\"") && !page[1].contains("\"notes\":\"n5\"")
                        && !page[1].contains("\"notes\":\"n2\""), "the second-newest pair: " + page[1]);
                Expect.isTrue(!page[1].contains("\"request_b64\""), "no bodies unless asked for");
                page = api.handle("GET", "/v0.1/history?limit=1&bodies=true", "");
                Expect.isTrue(page[1].contains("\"notes\":\"n5\"") && page[1].contains("GET /p5 HTTP/1.1") && page[1].contains("body5")
                        && page[1].contains("\"host\":\"a.test\"") && page[1].contains("\"status\":200"), "the newest, with both bodies: " + page[1]);
                int third = ctx.store().all().get(2).number();
                String[] one = api.handle("GET", "/v0.1/history/" + third, "");
                Expect.isTrue(one[0].startsWith("200") && one[1].contains("body3") && !one[1].contains("body4"), "one item by its id: " + one[1]);
                Expect.isTrue(api.handle("GET", "/v0.1/history/999", "")[0].startsWith("404"), "an id that is not there");
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("the scope is read, widened, narrowed and asked about by URL", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                Expect.isTrue((api.handle("GET", "/v0.1/scope", ""))[1].equals("{\"include\":[],\"exclude\":[]}"), "empty to start with");
                Expect.isTrue(api.handle("POST", "/v0.1/scope", "{\"include\":[\"https://a.test/\",\"http://b.test/app/\"],\"exclude\":[\"https://a.test/logout\"]}")
                        [0].startsWith("200"), "added");
                Expect.isTrue((api.handle("GET", "/v0.1/scope?url=https://a.test/x", ""))[1].contains("\"in_scope\":true"), "a.test is in");
                Expect.isTrue((api.handle("GET", "/v0.1/scope?url=https://a.test/logout", ""))[1].contains("\"in_scope\":false"), "but not its logout");
                Expect.isTrue((api.handle("GET", "/v0.1/scope?url=http://b.test/other", ""))[1].contains("\"in_scope\":false"), "only b.test's /app/");
                Expect.isTrue((api.handle("GET", "/v0.1/scope?url=http://c.test/", ""))[1].contains("\"in_scope\":false"), "c.test was never added");
                String[] shown = api.handle("GET", "/v0.1/scope", "");
                Expect.isTrue(shown[1].contains("a.test") && shown[1].contains("/app/") && shown[1].contains("logout"), "what is in it: " + shown[1]);
                Expect.isTrue(api.handle("POST", "/v0.1/scope", "{\"include\":[\"not a url\"]}")[0].startsWith("400"), "a list must hold URLs");
                Expect.isTrue(api.handle("DELETE", "/v0.1/scope", "{\"include\":[\"http://b.test/app/\"],\"exclude\":[\"https://a.test/logout\"]}")[0].startsWith("200"), "taken out");
                Expect.isTrue(ctx.scope().exclude().isEmpty(), "the exclude rule is gone");
                Expect.isTrue((api.handle("GET", "/v0.1/scope?url=https://a.test/logout", ""))[1].contains("\"in_scope\":true"), "logout is back in");
                Expect.isTrue((api.handle("GET", "/v0.1/scope?url=http://b.test/app/", ""))[1].contains("\"in_scope\":false"), "and /app/ is out");
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a scan is stopped by its task id", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                ScanTask live = new ScanTask(ScanTask.Type.LIVE_PASSIVE, "live", "live");
                ctx.addTask(live);
                List<ScanTask> made = new ArrayList<>();
                // As the dashboard does: the task is made by the launch the scan asks for, so it is newer than the scan.
                ctx.setScanLauncher((url, audit) -> { ScanTask t = new ScanTask(ScanTask.Type.AUDIT, "one", "audit"); made.add(t); ctx.addTask(t); });
                String id = api.handle("POST", "/v0.1/scan", "{\"urls\":[\"http://a.test/\"]}")[2];
                Expect.equal(made.size(), 1, "the launch made the scan's task");
                ScanTask mine = made.get(0);
                Expect.isTrue(!mine.cancelled(), "running before");
                String[] stopped = api.handle("POST", "/v0.1/scan/" + id + "/cancel", "");
                Expect.isTrue(stopped[0].startsWith("200") && stopped[1].contains("\"cancelled\":1"), stopped[1]);
                Expect.isTrue(mine.cancelled(), "the scan's task is told to stop");
                Expect.isTrue(!live.cancelled(), "the live tasks are left running");
                Expect.isTrue(api.handle("POST", "/v0.1/scan/999/cancel", "")[0].startsWith("404"), "an unknown task id");
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("the bodies of the newer endpoints are read as JSON, whatever they hold", () -> {
            Object v;
            try { v = RestApi.json("{\"a\":[1,2.5,\"x\\\"y\",true,null],\"b\":{\"c\":\"\\u00e9\\n\"}}");
            } catch (Exception e) { throw new RuntimeException(e); }
            Expect.isTrue(v instanceof Map<?, ?> m && ((List<?>) m.get("a")).size() == 5
                    && ((List<?>) m.get("a")).get(0).equals(1L) && ((List<?>) m.get("a")).get(1).equals(2.5)
                    && ((List<?>) m.get("a")).get(2).equals("x\"y") && ((List<?>) m.get("a")).get(3).equals(Boolean.TRUE)
                    && ((List<?>) m.get("a")).get(4) == null, "an array of each kind");
            Expect.isTrue(v instanceof Map<?, ?> m && "\u00e9\n".equals(((Map<?, ?>) m.get("b")).get("c")), "escapes, a unicode one included");
            Expect.isTrue(RestApi.object("{\"request\":\"GET / HTTP/1.1\\r\\nHost: \\\"x\\\"\\r\\n\\r\\n\",\"tool\":\"repeater\"}").get("tool").equals("repeater"),
                    "a quote inside a string is not the end of it");
            Expect.isTrue(RestApi.object("[1]") == null && RestApi.object("{") == null && RestApi.object("{} x") == null, "what is not one object");
        });

        Harness.test("who a request says it is from is read out of its headers", () -> {
            Expect.equal(RestApi.hostOf("127.0.0.1:1337"), "127.0.0.1", "an address and a port");
            Expect.equal(RestApi.hostOf("[::1]:1337"), "::1", "an IPv6 literal and a port");
            Expect.equal(RestApi.hostOf("example.com"), "example.com", "a name alone");
            Expect.isTrue(RestApi.isLoopbackName("127.0.0.1") && RestApi.isLoopbackName("127.5.4.3") && RestApi.isLoopbackName("::1")
                    && RestApi.isLoopbackName("localhost") && RestApi.isLoopbackName("LOCALhost") && RestApi.isLoopbackName("a.localhost"), "this machine");
            Expect.isTrue(!RestApi.isLoopbackName("example.com") && !RestApi.isLoopbackName("localhost.example.com") && !RestApi.isLoopbackName("")
                    && !RestApi.isLoopbackName("192.168.1.2") && !RestApi.isLoopbackName(null), "anywhere else");
        });
        Harness.test("text is escaped in the JSON it answers with", () -> {
            Expect.isTrue("\"a\\\"b\\\\c\\nd\\u0001\"".equals(RestApi.str("a\"b\\c\nd\u0001")), RestApi.str("a\"b\\c\nd\u0001"));
        });

        Harness.test("over a socket, a request naming another site is refused, from a page or not", () -> {
            // The key alone does not make a browser safe to hear from: without one, and by DNS rebinding with one,
            // a page on another site could read the history or start scans through this service.
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            java.net.http.HttpClient http = java.net.http.HttpClient.newHttpClient();
            try {
                s.set(RestApi.NO_KEY, "true");
                s.set(RestApi.URL, "http://127.0.0.1:0");   // port 0: the system gives the service one
                s.set(RestApi.RUNNING, "true");
                RestApi api = ctx.restApi();
                Expect.equal(api.problem(), "", "the service is listening: " + api.problem());
                String base = "http://127.0.0.1:" + api.port() + "/v0.1/";
                java.util.function.BiFunction<String, String, java.net.http.HttpResponse<String>> get = (host, origin) -> {
                    try {
                        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(java.net.URI.create(base)).GET();
                        if (host != null) b.header("Host", host);
                        if (origin != null) b.header("Origin", origin);
                        return http.send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
                    } catch (Exception e) { throw new RuntimeException(e); }
                };
                Expect.equal(get.apply(null, null).statusCode(), 200, "a request of this machine's own");
                Expect.equal(get.apply("127.0.0.1:" + api.port(), null).statusCode(), 200, "its own address and port");
                Expect.equal(get.apply("localhost:" + api.port(), "http://127.0.0.1:" + api.port()).statusCode(), 200, "or localhost, from a page on this machine");
                java.net.http.HttpResponse<String> other = get.apply("evil.test", null);
                Expect.equal(other.statusCode(), 403, "a Host of another site");
                Expect.isTrue(other.body().contains("Refused"), "and it says so: " + other.body());
                Expect.equal(get.apply("127.0.0.1:" + api.port(), "https://evil.test").statusCode(), 403, "a page of another site, posting from here");
                Expect.equal(get.apply("127.0.0.1:" + api.port(), "null").statusCode(), 403, "a page of no origin at all");
                Expect.equal(get.apply("[::1]:" + api.port(), null).statusCode(), 200, "IPv6 loopback");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally {
                s.set(RestApi.RUNNING, "false");
                ctx.restApi().sync();
                s.remove(RestApi.NO_KEY); s.remove(RestApi.URL); s.remove(RestApi.RUNNING);
            }
        });
        Harness.test("an Intruder attack runs without a window, and its results are read back", () -> {
            Server srv = null;
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                srv = new Server((rq, out) -> {
                    byte[] b = ("got " + rq.split("\r\n")[0]).getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
                    out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + b.length + "\r\nConnection: close\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
                    out.write(b);
                });
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                String url = "http://127.0.0.1:" + srv.port() + "/";
                String body = "{\"url\":\"" + url + "\",\"request\":\"GET /?q=\u00a7x\u00a7 HTTP/1.1\\r\\nHost: a.test\\r\\n\\r\\n\",\"payloads\":[\"1\",\"2\"]}";
                String[] made = api.handle("POST", "/v0.1/intruder/attack", body);
                Expect.isTrue(made[0].startsWith("201"), made[0] + " " + made[1]);
                Expect.isTrue(made[1].contains("\"positions\":1") && made[1].contains("\"payload_counts\":[2]"), made[1]);
                String id = made[2];

                String[] read = { "", "" };
                long deadline = System.currentTimeMillis() + 15000;
                while (System.currentTimeMillis() < deadline) {
                    read = api.handle("GET", "/v0.1/intruder/attack/" + id, "");
                    if (read[1].contains("\"status\":\"finished\"")) break;
                    try { Thread.sleep(50); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
                }
                Expect.isTrue(read[0].startsWith("200") && read[1].contains("\"status\":\"finished\""), "it finished: " + read[1]);
                Expect.isTrue(read[1].contains("\"total\":2") && read[1].contains("\"done\":2"), "two requests: " + read[1]);
                Expect.isTrue(read[1].contains("\"payload\":\"1\"") && read[1].contains("\"payload\":\"2\""), "one for each payload");
                Expect.isTrue(read[1].contains("got GET /?q=1") && read[1].contains("got GET /?q=2") && !read[1].contains("\u00a7"), "each sent with its payload in the position, the marks gone: " + read[1]);
                Expect.isTrue(ctx.store().all().stream().anyMatch(e -> "intruder".equals(e.tool())), "and the requests are in the history like any attack's");
                String[] page = api.handle("GET", "/v0.1/intruder/attack/" + id + "?limit=1&offset=1", "");
                Expect.isTrue(page[1].contains("\"number\":2") && !page[1].contains("\"number\":1"), "a page of the second alone: " + page[1]);
                Expect.isTrue(api.handle("GET", "/v0.1/intruder/attack/" + id + "?max_body=0", "")[1].contains("\"truncated\":true"), "and nothing of the bodies when none are asked for");

                Expect.isTrue(api.handle("POST", "/v0.1/intruder/attack/" + id + "/pause", "{\"paused\":true}")[1].contains("\"paused\":true"), "held");
                Expect.isTrue(api.handle("POST", "/v0.1/intruder/attack/" + id + "/stop", "{}")[1].contains("\"stopped\":true"), "stopped");
                String noMarks = "{\"url\":\"" + url + "\",\"request\":\"GET / HTTP/1.1\\r\\nHost: a.test\\r\\n\\r\\n\",\"payloads\":[\"1\"]}";
                Expect.isTrue(api.handle("POST", "/v0.1/intruder/attack", noMarks)[0].startsWith("400"), "a request with no position marked");
                String odd = "{\"url\":\"" + url + "\",\"request\":\"GET /?q=\u00a7x HTTP/1.1\\r\\n\\r\\n\",\"payloads\":[\"1\"]}";
                Expect.isTrue(api.handle("POST", "/v0.1/intruder/attack", odd)[0].startsWith("400"), "a mark that is not closed");
                String none = "{\"url\":\"" + url + "\",\"request\":\"GET /?q=\u00a7x\u00a7 HTTP/1.1\\r\\n\\r\\n\",\"payloads\":[]}";
                Expect.isTrue(api.handle("POST", "/v0.1/intruder/attack", none)[0].startsWith("400"), "no payloads");
                String kind = "{\"url\":\"" + url + "\",\"request\":\"GET /?q=\u00a7x\u00a7 HTTP/1.1\\r\\n\\r\\n\",\"payloads\":[\"1\"],\"attack_type\":\"hammer\"}";
                Expect.isTrue(api.handle("POST", "/v0.1/intruder/attack", kind)[0].startsWith("400"), "no such kind of attack");
                Expect.isTrue(api.handle("GET", "/v0.1/intruder/attack/999", "")[0].startsWith("404"), "an id that is not there");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally { try { if (srv != null) srv.close(); } catch (Exception ignore) { } s.remove(RestApi.NO_KEY); }
        });

        Harness.test("WebSocket messages are listed, by connection, with their payloads when asked", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                ctx.wsStore().add(new WebSocketMessage(7, "a.test", WebSocketMessage.Direction.C2S, WebSocketMessage.Op.TEXT, Bytes.bytes("hello"), false));
                ctx.wsStore().add(new WebSocketMessage(8, "b.test", WebSocketMessage.Direction.S2C, WebSocketMessage.Op.TEXT, Bytes.bytes("world"), false));
                String[] all = api.handle("GET", "/v0.1/websockets", "");
                Expect.isTrue(all[0].startsWith("200") && all[1].contains("\"connection_id\":7") && all[1].contains("\"connection_id\":8")
                        && all[1].contains("\"direction\":\"C2S\"") && all[1].contains("\"text\":\"hello\""), all[1]);
                Expect.isTrue(!all[1].contains("payload_b64"), "no payload unless asked for");
                String[] one = api.handle("GET", "/v0.1/websockets?connection_id=8&include_payloads=true", "");
                Expect.isTrue(one[1].contains("\"connection_id\":8") && !one[1].contains("\"connection_id\":7")
                        && one[1].contains("\"payload_b64\":\"d29ybGQ=\""), "one connection, its payload: " + one[1]);
                Expect.equal(api.handle("GET", "/v0.1/websockets?limit=1", "")[1].contains("\"connection_id\":8"), true, "the newest is the one asked for first");
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("the tasks are listed and held together", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                Expect.isTrue(api.handle("POST", "/v0.1/tasks/pause-all", "")[0].startsWith("503"), "nothing runs tasks here yet");
                List<String> did = new ArrayList<>();
                ctx.setPauseAll(() -> did.add("pause"));
                ctx.setResumeAll(() -> did.add("resume"));
                ctx.addTask(new ScanTask(ScanTask.Type.AUDIT, "one", "audit"));
                String[] tasks = api.handle("GET", "/v0.1/tasks", "");
                Expect.isTrue(tasks[0].startsWith("200") && tasks[1].contains("\"title\":\"one\"") && tasks[1].contains("\"type\":\"audit\"")
                        && tasks[1].contains("\"state\":\"running\""), tasks[1]);
                Expect.isTrue(api.handle("POST", "/v0.1/tasks/pause-all", "")[0].startsWith("200"), "paused");
                Expect.isTrue(api.handle("POST", "/v0.1/tasks/resume-all", "")[0].startsWith("200"), "resumed");
                Expect.isTrue(did.equals(List.of("pause", "resume")), "by the suite's own pause-all and resume-all: " + did);
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a history item takes notes and a highlight, and nothing else", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                LogEntry e = new LogEntry("proxy", HttpService.parse("http://a.test"), new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")));
                ctx.store().add(e);
                String path = "/v0.1/history/" + e.number();
                String[] set = api.handle("PATCH", path, "{\"notes\":\"look here\",\"highlight\":\"RED\"}");
                Expect.isTrue(set[0].startsWith("200") && set[1].contains("\"notes\":\"look here\"") && set[1].contains("\"highlight\":\"red\""), set[1]);
                Expect.isTrue("look here".equals(e.notes()) && "red".equals(e.highlight()), "the item itself");
                Expect.isTrue(api.handle("PATCH", path, "{\"highlight\":\"chartreuse\"}")[0].startsWith("400"), "a colour there is no highlight of");
                Expect.isTrue(api.handle("PATCH", path, "{\"method\":\"DELETE\"}")[0].startsWith("400"), "and nothing but notes and highlight");
                Expect.isTrue("red".equals(e.highlight()), "which changed nothing");
                Expect.isTrue(api.handle("PATCH", path, "{\"highlight\":\"none\"}")[1].contains("\"highlight\":\"\"") && e.highlight().isEmpty(), "none clears it");
                Expect.isTrue(api.handle("PATCH", "/v0.1/history/999999", "{\"notes\":\"x\"}")[0].startsWith("404"), "an id that is not there");
            } finally { s.remove(RestApi.NO_KEY); }
        });

    }

    /** The value of a header of a raw request head, or empty. */
    private static String header(String head, String name) {
        for (String line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, name + ":", 0, name.length() + 1)) return line.substring(name.length() + 1).trim();
        }
        return "";
    }

    /** A small server: each request's head is read whole, then {@code reply} writes the answer. */
    private static final class Server implements AutoCloseable {
        final java.net.ServerSocket socket;
        interface Reply { void write(String requestHead, java.io.OutputStream out) throws Exception; }

        Server(Reply reply) throws Exception {
            socket = new java.net.ServerSocket(0, 20, java.net.InetAddress.getLoopbackAddress());
            Thread t = new Thread(() -> {
                while (!socket.isClosed()) {
                    try {
                        java.net.Socket c = socket.accept();
                        Thread h = new Thread(() -> {
                            try (c) {
                                java.io.InputStream in = c.getInputStream();
                                StringBuilder sb = new StringBuilder();
                                int b;
                                while ((b = in.read()) >= 0) {
                                    sb.append((char) b);
                                    if (sb.length() >= 4 && sb.substring(sb.length() - 4).equals("\r\n\r\n")) break;
                                }
                                if (b < 0) return;
                                reply.write(sb.toString(), c.getOutputStream());
                                c.getOutputStream().flush();
                            } catch (Exception ignored) { }
                        });
                        h.setDaemon(true);
                        h.start();
                    } catch (Exception e) { return; }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        int port() { return socket.getLocalPort(); }
        @Override public void close() throws Exception { socket.close(); }
    }
}
