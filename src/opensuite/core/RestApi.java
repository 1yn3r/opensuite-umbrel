package opensuite.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Collection;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The REST API of Settings &gt; Suite &gt; REST API: other tools start scans,
 * follow their progress and read issues and traffic over HTTP.
 *
 * Paths are {@code /v0.1/...}, or {@code /<api key>/v0.1/...} when keys are
 * required. The service only ever listens on the address in the service URL,
 * which is the loopback address unless changed, and it has no access beyond
 * what the endpoints below give.
 *
 * <pre>
 * GET  /v0.1/                                   this list of endpoints
 * GET  /v0.1/knowledge_base/issue_definitions   every kind of issue reported so far
 * POST /v0.1/scan                               {"urls": ["http://..."], "audit": true}; 201 with the task id in Location
 * GET  /v0.1/scan/{task id}                     the scan's status, counts and the issues found on its hosts
 * GET  /v0.1/issues                             every issue in the project
 * GET  /v0.1/history?limit=N                    the newest N requests of the history (100 unless given);
 *                                              offset=N skips the newest N, bodies=true adds each request and response
 * GET  /v0.1/history/{id}                       one request of the history, with its request and response
 * POST /v0.1/request                            {"url": "http://...", "request": "<raw>"}; sent once, the response returned
 * POST /v0.1/send                               {"tool": "repeater", "url": "...", "request": "<raw>"}; handed to a tool
 * GET  /v0.1/tools                              the tools a request can be sent to
 * GET  /v0.1/scope  (or ?url=...)               the include and exclude prefixes, or whether one URL is in scope
 * POST /v0.1/scope  {"include": [...], "exclude": [...]}   add prefixes to the scope
 * DELETE /v0.1/scope {"include": [...], "exclude": [...]}  take prefixes out of the scope
 * POST /v0.1/scan/{task id}/cancel              stop the scan's tasks
 * GET  /v0.1/tasks                              the scan and live tasks, with their state
 * POST /v0.1/tasks/pause-all  /resume-all       hold every task, or let them run again
 * PATCH /v0.1/history/{id}                      {"notes": "...", "highlight": "red"}; annotate an item
 * GET  /v0.1/websockets?limit=N&offset=N        the WebSocket messages seen, newest last
 * POST /v0.1/intruder/attack                    {"url", "request" with §position§ marks, "payloads": [...]}: run an attack
 * GET  /v0.1/intruder/attack/{id}               its results, a page at a time
 * POST /v0.1/intruder/attack/{id}/pause|stop    hold it, let it run, or stop it
 * </pre>
 *
 * <p>The {@code request} endpoints take a raw HTTP request as text or, for one
 * holding bytes that are not text, as {@code request_b64}. Responses carry the
 * same pair, {@code response} and {@code response_b64}. These are what the
 * suite's MCP server ({@code mcp/}) is built on.
 */
public final class RestApi {

    public static final String RUNNING = "rest.running", URL = "rest.url", NO_KEY = "rest.noKey", KEYS = "rest.keys";
    public static final String DEFAULT_URL = "http://127.0.0.1:1337";

    private final SuiteContext ctx;
    private volatile ServerSocket server;
    private volatile String boundTo = "";
    private volatile String problem = "";

    /** The scans started here: task id to the URLs asked for and the first task number that belongs to it. */
    private record Started(List<String> urls, int afterTask, long at) {}
    private final Map<Integer, Started> scans = new ConcurrentHashMap<>();
    /** Only the last so many scans are remembered; an older id is then not found. */
    private static final int SCANS_KEPT = 200;
    private final java.util.concurrent.ThreadPoolExecutor workers = new java.util.concurrent.ThreadPoolExecutor(
            4, 16, 60, java.util.concurrent.TimeUnit.SECONDS, new java.util.concurrent.ArrayBlockingQueue<>(64), r -> {
                Thread t = new Thread(r, "rest-api-request");
                t.setDaemon(true);
                return t;
            });
    private final AtomicInteger nextScan = new AtomicInteger(1);

    public RestApi(SuiteContext ctx) {
        this.ctx = ctx;
        ctx.settings().addListener(key -> { if (key != null && (key.equals(RUNNING) || key.equals(URL))) sync(); });
    }

    /** Why the service is not running although asked to, or empty. */
    public String problem() { return problem; }
    public boolean running() { return server != null; }

    /** Start, stop or move the service so that it is as the settings say. */
    public synchronized void sync() {
        boolean want = ctx.settings().getBool(RUNNING, false);
        String url = ctx.settings().get(URL, DEFAULT_URL);
        if (server != null && (!want || !url.equals(boundTo))) {
            try { server.close(); } catch (IOException ignored) { }
            server = null;
        }
        problem = "";
        if (!want || server != null) return;
        try {
            URI u = URI.create(url.trim());
            int port = u.getPort() < 0 ? 1337 : u.getPort();
            ServerSocket s = new ServerSocket(port, 50, InetAddress.getByName(u.getHost() == null ? "127.0.0.1" : u.getHost()));
            server = s;
            boundTo = url;
            Thread t = new Thread(() -> accept(s), "rest-api");
            t.setDaemon(true);
            t.start();
            ctx.alert("rest api", "listening on " + url);
        } catch (Exception e) {
            problem = String.valueOf(e.getMessage());
            ctx.alert("rest api", "could not listen on " + url + ": " + e.getMessage());
        }
    }

    /** The port the service is listening on, or -1; a service URL with port 0 gets one from the system. */
    public int port() { ServerSocket s = server; return s == null ? -1 : s.getLocalPort(); }

    private void accept(ServerSocket s) {
        while (!s.isClosed()) {
            try {
                Socket c = s.accept();
                // A fixed number of threads, not one a connection: connections are
                // short-lived, and one thread each could be made without end.
                try { workers.execute(() -> serve(c)); }
                catch (java.util.concurrent.RejectedExecutionException full) { try { c.close(); } catch (IOException ignored) { } }
            } catch (IOException e) {
                return;
            }
        }
    }

    private void serve(Socket c) {
        try (c) {
            c.setSoTimeout(15_000);
            InputStream in = c.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int b, state = 0;
            while (state < 4 && (b = in.read()) >= 0) {
                head.write(b);
                state = (b == '\r' && (state == 0 || state == 2)) || (b == '\n' && (state == 1 || state == 3)) ? state + 1 : (b == '\r' ? 1 : 0);
                if (head.size() > 64 * 1024) break;
            }
            HttpMessage req = new HttpMessage(head.toByteArray());
            // A web page is a program on this machine too, so the key alone does
            // not make a browser safe to hear from: without a key (and, by DNS
            // rebinding, with one) a page on another site could read the history
            // or start scans. A request that names another site is refused.
            if (!fromThisMachine(req.header("Host"), req.header("Origin"))) {
                byte[] denied = "{\"error\":\"Refused: the request names a site other than this machine.\"}".getBytes(StandardCharsets.UTF_8);
                OutputStream os = c.getOutputStream();
                os.write(("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: " + denied.length
                        + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                os.write(denied);
                os.flush();
                return;
            }
            int length = 0;
            try { length = Integer.parseInt(String.valueOf(req.header("Content-Length")).trim()); } catch (NumberFormatException ignored) { }
            length = Math.max(0, Math.min(length, 1024 * 1024));
            byte[] body = in.readNBytes(length);
            String[] answer = handle(req.method(), req.requestTarget(), new String(body, StandardCharsets.UTF_8));
            byte[] out = answer[1].getBytes(StandardCharsets.UTF_8);
            StringBuilder h = new StringBuilder("HTTP/1.1 ").append(answer[0]).append("\r\n")
                    .append("Content-Type: application/json; charset=utf-8\r\n")
                    .append("Content-Length: ").append(out.length).append("\r\n")
                    .append("X-Content-Type-Options: nosniff\r\n")
                    .append("Connection: close\r\n");
            if (answer.length > 2) h.append("Location: ").append(answer[2]).append("\r\n");
            OutputStream os = c.getOutputStream();
            os.write(h.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1));
            os.write(out);
            os.flush();
        } catch (Exception e) {
            Debug.error("rest api request failed", e);
        }
    }

    /**
     * Whether a request's Host, and its Origin when it has one (a browser sends
     * one with a POST), name this machine. Always true of a service listening on
     * another machine's address, which other machines are meant to reach.
     */
    private boolean fromThisMachine(String hostHeader, String origin) {
        ServerSocket s = server;
        if (s == null || !s.getInetAddress().isLoopbackAddress()) return true;
        if (hostHeader != null && !hostHeader.isBlank() && !isLoopbackName(hostOf(hostHeader))) return false;
        if (origin != null && !origin.isBlank()) {
            try { return isLoopbackName(java.net.URI.create(origin.trim()).getHost()); }
            catch (IllegalArgumentException e) { return false; }
        }
        return true;
    }

    /** {@code host} out of {@code host} or {@code host:port}, IPv6 literals included. */
    static String hostOf(String hostOrAuthority) {
        String h = hostOrAuthority == null ? "" : hostOrAuthority.trim();
        if (h.startsWith("[")) { int end = h.indexOf(']'); return end < 0 ? h.substring(1) : h.substring(1, end); }
        int c = h.lastIndexOf(':');
        return c < 0 ? h : h.substring(0, c);
    }

    /** A loopback address, {@code localhost}, or a name under it. */
    static boolean isLoopbackName(String host) {
        if (host == null || host.isBlank()) return false;
        if (host.equalsIgnoreCase("localhost") || host.toLowerCase(Locale.ROOT).endsWith(".localhost")) return true;
        try { return InetAddress.getByName(host).isLoopbackAddress(); }
        catch (java.net.UnknownHostException e) { return false; }
    }

    /** One request: the status line's code and text, the JSON body, and for a new scan its Location. */
    String[] handle(String method, String target, String body) {
        String path = target == null ? "/" : target;
        String query = "";
        int q = path.indexOf('?');
        if (q >= 0) { query = path.substring(q + 1); path = path.substring(0, q); }
        List<String> parts = new ArrayList<>();
        for (String p : path.split("/")) if (!p.isEmpty()) parts.add(p);

        boolean open = ctx.settings().getBool(NO_KEY, false);
        if (!parts.isEmpty() && !parts.get(0).equals("v0.1")) {
            if (!open && !validKey(parts.get(0))) return error("401 Unauthorized", "The API key is not valid.");
            parts.remove(0);
        } else if (!open) {
            return error("401 Unauthorized", "An API key is required: /<api key>/v0.1/...");
        }
        if (parts.isEmpty() || !parts.get(0).equals("v0.1")) return error("404 Not Found", "Unknown path. The API is under /v0.1/.");
        parts.remove(0);
        String what = String.join("/", parts);
        boolean get = "GET".equalsIgnoreCase(method), post = "POST".equalsIgnoreCase(method);

        if (what.isEmpty()) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            return ok("{\"version\":\"0.1\",\"endpoints\":["
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/knowledge_base/issue_definitions\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/scan\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/scan/{task_id}\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/issues\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/history?limit=N&offset=N&bodies=true\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/history/{id}\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/request\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/send\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/tools\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/scope\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/scope\"},"
                    + "{\"method\":\"DELETE\",\"path\":\"/v0.1/scope\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/scan/{task_id}/cancel\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/tasks\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/tasks/pause-all\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/tasks/resume-all\"},"
                    + "{\"method\":\"PATCH\",\"path\":\"/v0.1/history/{id}\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/websockets?limit=N&offset=N\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/intruder/attack\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/intruder/attack/{attack_id}\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/intruder/attack/{attack_id}/pause\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/intruder/attack/{attack_id}/stop\"}]}");
        }
        if (what.equals("knowledge_base/issue_definitions")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            Map<String, Issue> kinds = new LinkedHashMap<>();
            for (Issue i : ctx.issues()) kinds.putIfAbsent(i.title(), i);
            StringBuilder sb = new StringBuilder("[");
            for (Issue i : kinds.values()) {
                if (sb.length() > 1) sb.append(',');
                sb.append("{\"name\":").append(str(i.title())).append(",\"issue_type_id\":").append(i.moduleId())
                  .append(",\"description\":").append(str(i.background())).append(",\"remediation\":").append(str(i.remediation()))
                  .append(",\"references\":").append(str(i.references())).append('}');
            }
            return ok(sb.append(']').toString());
        }
        if (what.equals("issues")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            return ok(issues(ctx.issues()));
        }
        if (what.equals("history")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            int limit = 100, offset = 0;
            Matcher m = Pattern.compile("(?:^|&)limit=(\\d{1,6})").matcher(query);
            if (m.find()) limit = Integer.parseInt(m.group(1));
            m = Pattern.compile("(?:^|&)offset=(\\d{1,9})").matcher(query);
            if (m.find()) offset = Integer.parseInt(m.group(1));
            boolean bodies = Pattern.compile("(?:^|&)bodies=(?:true|1|yes)(?:&|$)").matcher(query).find();
            List<LogEntry> all = ctx.store().all();
            // The newest are first in line to be asked for: offset counts back from the end.
            int end = all.size() - offset;
            StringBuilder sb = new StringBuilder("[");
            for (int i = Math.max(0, end - limit); i < end && i < all.size(); i++) {
                if (sb.length() > 1) sb.append(',');
                entry(sb, all.get(i), bodies);
            }
            return ok(sb.append(']').toString());
        }
        if (parts.size() == 2 && parts.get(0).equals("history") && get) {
            List<LogEntry> all = ctx.store().all();
            for (LogEntry e : all) {
                if (String.valueOf(e.number()).equals(parts.get(1))) {
                    StringBuilder sb = new StringBuilder("[");
                    entry(sb, e, true);
                    return ok(sb.append(']').toString());
                }
            }
            return error("404 Not Found", "No history item has that id.");
        }
        if (parts.size() == 2 && parts.get(0).equals("history") && ("PATCH".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method))) {
            Map<String, Object> in = object(body);
            if (in == null) return error("400 Bad Request", "Send a JSON object: {\"notes\": \"...\"} and/or {\"highlight\": \"red\"}.");
            if (!in.containsKey("notes") && !in.containsKey("highlight")) return error("400 Bad Request", "Nothing to set: give notes or highlight.");
            String highlight = text(in.get("highlight"));
            if (highlight != null && !highlight.equalsIgnoreCase("none") && !HIGHLIGHTS.contains(highlight.toLowerCase(Locale.ROOT))) {
                return error("400 Bad Request", "highlight is one of: " + String.join(", ", HIGHLIGHTS) + ", none.");
            }
            List<LogEntry> all = ctx.store().all();
            for (LogEntry e : all) {
                if (!String.valueOf(e.number()).equals(parts.get(1))) continue;
                if (in.containsKey("notes")) e.setNotes(text(in.get("notes")) == null ? "" : text(in.get("notes")));
                if (highlight != null) e.setHighlight(highlight.equals("none") ? "" : highlight.toLowerCase(Locale.ROOT));
                ctx.store().updated(e);
                StringBuilder sb = new StringBuilder("[");
                entry(sb, e, false);
                return ok(sb.append(']').toString());
            }
            return error("404 Not Found", "No history item has that id.");
        }
        if (what.equals("tasks")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            StringBuilder sb = new StringBuilder("[");
            for (ScanTask t : ctx.tasks()) {
                if (sb.length() > 1) sb.append(',');
                sb.append("{\"number\":").append(t.number).append(",\"type\":").append(str(t.type().name().toLowerCase(Locale.ROOT)))
                  .append(",\"state\":").append(str(t.state().name().toLowerCase(Locale.ROOT))).append(",\"title\":").append(str(t.title()))
                  .append(",\"requests\":").append(t.requests()).append(",\"items_total\":").append(t.itemsTotal())
                  .append(",\"items_done\":").append(t.itemsDone()).append(",\"cancelled\":").append(t.cancelled())
                  .append(",\"note\":").append(str(t.note())).append('}');
            }
            return ok(sb.append(']').toString());
        }
        if (what.equals("tasks/pause-all") || what.equals("tasks/resume-all")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            boolean did = what.endsWith("pause-all") ? ctx.pauseAllTasks() : ctx.resumeAllTasks();
            if (!did) return error("503 Service Unavailable", "Nothing is running tasks here yet.");
            return ok("{\"done\":true}");
        }
        if (what.equals("websockets")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            int limit = 100, offset = 0;
            Matcher mw = Pattern.compile("(?:^|&)limit=(\\d{1,6})").matcher(query);
            if (mw.find()) limit = Integer.parseInt(mw.group(1));
            mw = Pattern.compile("(?:^|&)offset=(\\d{1,9})").matcher(query);
            if (mw.find()) offset = Integer.parseInt(mw.group(1));
            int only = -1;
            mw = Pattern.compile("(?:^|&)connection_id=(\\d{1,9})").matcher(query);
            if (mw.find()) only = Integer.parseInt(mw.group(1));
            boolean payloads = Pattern.compile("(?:^|&)include_payloads=(?:true|1|yes)(?:&|$)").matcher(query).find();
            List<WebSocketMessage> all = ctx.wsStore().all();
            if (only >= 0) {
                List<WebSocketMessage> one = new ArrayList<>();
                for (WebSocketMessage m : all) if (m.connectionId == only) one.add(m);
                all = one;
            }
            int end = all.size() - offset;
            StringBuilder sb = new StringBuilder("[");
            for (int i = Math.max(0, end - limit); i < end && i < all.size(); i++) {
                if (sb.length() > 1) sb.append(',');
                WebSocketMessage m = all.get(i);
                sb.append("{\"connection_id\":").append(m.connectionId).append(",\"host\":").append(str(m.host))
                  .append(",\"direction\":").append(str(m.direction.name())).append(",\"type\":").append(str(m.op.name()))
                  .append(",\"time\":").append(m.time).append(",\"length\":").append(m.length()).append(",\"edited\":").append(m.edited);
                String t = m.text();
                if (t != null) {
                    boolean cut = t.length() > WS_TEXT_MAX;
                    sb.append(",\"text\":").append(str(cut ? t.substring(0, WS_TEXT_MAX) : t)).append(",\"truncated\":").append(cut);
                }
                if (payloads) sb.append(",\"payload_b64\":").append(str(java.util.Base64.getEncoder().encodeToString(m.payload())));
                sb.append('}');
            }
            return ok(sb.append(']').toString());
        }
        if (what.equals("intruder/attack")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            return startAttack(object(body));
        }
        if (parts.size() >= 3 && parts.get(0).equals("intruder") && parts.get(1).equals("attack")) {
            Attack a = attack(parts.get(2));
            if (a == null) return error("404 Not Found", "No attack matches that id.");
            if (parts.size() == 3) {
                if (!get) return error("405 Method Not Allowed", "Use GET.");
                return ok(attackJson(a, parts.get(2), query));
            }
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            if (parts.get(3).equals("stop")) { a.engine().stop(); return ok("{\"stopped\":true,\"attack_id\":" + parts.get(2) + "}"); }
            if (parts.get(3).equals("pause")) {
                Map<String, Object> in = object(body);
                if (in == null || !in.containsKey("paused")) return error("400 Bad Request", "Send {\"paused\": true} to hold the attack, or false to let it run.");
                a.engine().setPaused(Boolean.TRUE.equals(in.get("paused")));
                return ok("{\"attack_id\":" + parts.get(2) + ",\"paused\":" + Boolean.TRUE.equals(in.get("paused")) + "}");
            }
            return error("404 Not Found", "Unknown path for that attack: stop or pause.");
        }
        if (what.equals("request")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            Map<String, Object> in = object(body);
            if (in == null) return error("400 Bad Request", "Send a JSON object: {\"url\": \"http://...\", \"request\": \"<raw request>\"}");
            Given g = given(in);
            if (g.problem != null) return error("400 Bad Request", g.problem);
            opensuite.core.HttpClient.Options opt = new opensuite.core.HttpClient.Options();
            opt.followRedirects = Boolean.TRUE.equals(in.get("follow_redirects"));
            if (in.get("timeout_ms") instanceof Number n) {
                int ms = (int) Math.max(1, Math.min(120_000, n.longValue()));
                opt.connectTimeoutMs = ms;
                opt.readTimeoutMs = ms;
            }
            opensuite.core.HttpClient.Result r = new opensuite.core.HttpClient().send(g.svc, g.msg, opt);
            return ok(exchange(r, g.msg));
        }
        if (what.equals("send")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            Map<String, Object> in = object(body);
            if (in == null) return error("400 Bad Request", "Send a JSON object: {\"tool\": \"repeater\", \"url\": \"http://...\", \"request\": \"<raw request>\"}");
            String tool = text(in.get("tool"));
            if (tool == null || tool.isBlank()) return error("400 Bad Request", "Name the tool to send to; GET /v0.1/tools lists them.");
            if (!ctx.hasSink(tool)) return error("404 Not Found", "There is no tool named \"" + tool + "\" here.");
            Given g = given(in);
            if (g.problem != null) return error("400 Bad Request", g.problem);
            ctx.sendTo(tool, g.svc, g.msg, null, "rest api");
            return ok("{\"sent\":true,\"tool\":" + str(tool) + "}");
        }
        if (what.equals("tools")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            StringBuilder sb = new StringBuilder("[");
            for (String t : ctx.sinkNames()) { if (sb.length() > 1) sb.append(','); sb.append(str(t)); }
            return ok(sb.append(']').toString());
        }
        if (what.equals("scope")) {
            Map<String, Object> in = post || "DELETE".equalsIgnoreCase(method) ? object(body) : null;
            if ((post || "DELETE".equalsIgnoreCase(method)) && in == null) {
                return error("400 Bad Request", "Send a JSON object: {\"include\": [\"http://host/\"]} or {\"exclude\": [...]}.");
            }
            if (get) {
                Matcher mu = Pattern.compile("(?:^|&)url=([^&]+)").matcher(query);
                if (mu.find()) {
                    String url = java.net.URLDecoder.decode(mu.group(1), StandardCharsets.UTF_8);
                    HttpService svc = HttpService.parse(url);
                    if (svc == null) return error("400 Bad Request", "Not an http or https URL.");
                    String urlPath = pathOf(url);
                    return ok("{\"url\":" + str(url) + ",\"in_scope\":" + ctx.scope().isInScope(svc, urlPath) + "}");
                }
            }
            boolean add = post, remove = "DELETE".equalsIgnoreCase(method);
            if (add || remove) {
                if (!scopeChange(in.get("include"), true, remove) | !scopeChange(in.get("exclude"), false, remove)) {
                    return error("400 Bad Request", "include and exclude are lists of http and https URLs.");
                }
                ctx.scopeChanged();
            }
            StringBuilder sb = new StringBuilder("{\"include\":");
            prefixes(sb, ctx.scope().include());
            sb.append(",\"exclude\":");
            prefixes(sb, ctx.scope().exclude());
            return ok(sb.append('}').toString());
        }
        if (parts.size() == 3 && parts.get(0).equals("scan") && parts.get(2).equals("cancel")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            Started st;
            try { st = scans.get(Integer.parseInt(parts.get(1))); } catch (NumberFormatException e) { st = null; }
            if (st == null) return error("404 Not Found", "No scan matches that task ID.");
            int n = 0;
            for (ScanTask t : ctx.tasks()) {
                // The same tasks its status is made of.
                if (t.number <= st.afterTask() || t.type() == ScanTask.Type.LIVE_PASSIVE) continue;
                t.cancel();
                n++;
            }
            return ok("{\"task_id\":" + parts.get(1) + ",\"cancelled\":" + n + "}");
        }
        if (what.equals("scan")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            if (!ctx.canScan()) return error("503 Service Unavailable", "The scanner is not ready yet.");
            List<String> urls = new ArrayList<>();
            Matcher list = Pattern.compile("\"urls\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL).matcher(body);
            if (list.find()) {
                Matcher one = Pattern.compile("\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(list.group(1));
                while (one.find()) urls.add(one.group(1).replace("\\/", "/"));
            }
            if (urls.isEmpty()) return error("400 Bad Request", "Specify the URLs to scan: {\"urls\": [\"http://example.test/\"]}");
            for (String u : urls) {
                String l = u.toLowerCase(Locale.ROOT);
                if (!(l.startsWith("http://") || l.startsWith("https://"))) return error("400 Bad Request", "Not an http or https URL: " + u);
            }
            boolean audit = !Pattern.compile("\"audit\"\\s*:\\s*false").matcher(body).find();
            int after = 0;
            for (ScanTask t : ctx.tasks()) after = Math.max(after, t.number);
            int id = nextScan.getAndIncrement();
            scans.put(id, new Started(urls, after, System.currentTimeMillis()));
            // Forget the oldest beyond the last few.
            while (scans.size() > SCANS_KEPT) {
                Integer oldest = null;
                for (Integer k : scans.keySet()) if (oldest == null || k < oldest) oldest = k;
                if (oldest == null || (oldest != id && scans.remove(oldest) == null)) break;
            }
            for (String u : urls) ctx.launchScan(u, audit);
            return new String[] { "201 Created", "{\"task_id\":" + id + "}", String.valueOf(id) };
        }
        if (parts.size() == 2 && parts.get(0).equals("scan")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            Started st;
            try { st = scans.get(Integer.parseInt(parts.get(1))); } catch (NumberFormatException e) { st = null; }
            if (st == null) return error("404 Not Found", "No scan matches that task ID.");
            int requests = 0, total = 0, done = 0;
            boolean any = false, running = false, paused = false;
            for (ScanTask t : ctx.tasks()) {
                // A scan is one task: a crawl while it crawls, an audit once it goes on to audit.
                if (t.number <= st.afterTask() || t.type() == ScanTask.Type.LIVE_PASSIVE) continue;
                any = true;
                requests += t.requests(); total += t.itemsTotal(); done += t.itemsDone();
                running |= t.state() == ScanTask.State.RUNNING;
                paused |= t.state() == ScanTask.State.PAUSED;
            }
            String status = !any ? "initializing" : running ? "running" : paused ? "paused" : "succeeded";
            List<Issue> found = new ArrayList<>();
            for (Issue i : ctx.issues()) {
                if (i.time() < st.at()) continue;
                for (String u : st.urls()) {
                    try { if (URI.create(u).getHost().equalsIgnoreCase(i.host())) { found.add(i); break; } } catch (Exception ignored) { }
                }
            }
            return ok("{\"task_id\":" + parts.get(1) + ",\"scan_status\":" + str(status)
                    + ",\"scan_metrics\":{\"audit_requests_made\":" + requests + ",\"audit_queue_items_completed\":" + done
                    + ",\"audit_queue_items_waiting\":" + Math.max(0, total - done) + ",\"issue_events\":" + found.size() + "}"
                    + ",\"issue_events\":" + issues(found) + "}");
        }
        return error("404 Not Found", "Unknown path. GET /v0.1/ lists the endpoints.");
    }

    /** One history item; with its request and response when {@code bodies}. */
    private static void entry(StringBuilder sb, LogEntry e, boolean bodies) {
        HttpMessage rq = e.hasRequest() ? e.request() : null, rp = e.hasResponse() ? e.response() : null;
        HttpService svc = e.service();
        sb.append("{\"id\":").append(e.number())
          .append(",\"tool\":").append(str(e.tool()))
          .append(",\"url\":").append(str(e.url()))
          .append(",\"host\":").append(str(svc == null ? "" : svc.host()))
          .append(",\"port\":").append(svc == null ? 0 : svc.port())
          .append(",\"https\":").append(svc != null && svc.secure())
          .append(",\"method\":").append(str(rq == null ? "" : rq.method()))
          .append(",\"path\":").append(str(rq == null ? "" : rq.requestTarget()))
          .append(",\"status\":").append(rp == null ? 0 : rp.statusCode())
          .append(",\"length\":").append(rp == null ? 0 : rp.length())
          .append(",\"mime_type\":").append(str(e.mimeType()))
          .append(",\"ip\":").append(str(e.remoteIp()))
          .append(",\"time\":").append(e.time() == null ? 0 : e.time().getTime())
          .append(",\"duration_ms\":").append(e.durationMillis())
          .append(",\"notes\":").append(str(e.notes()))
          .append(",\"highlight\":").append(str(e.highlight()));
        if (bodies) {
            sb.append(",\"request_b64\":").append(str(rq == null ? "" : java.util.Base64.getEncoder().encodeToString(rq.raw())));
            if (rq != null) sb.append(",\"request\":").append(str(Bytes.str(rq.raw())));
            sb.append(",\"response_b64\":").append(str(rp == null ? "" : java.util.Base64.getEncoder().encodeToString(rp.raw())));
            if (rp != null) sb.append(",\"response\":").append(str(Bytes.str(rp.raw())));
        }
        sb.append('}');
    }

    /** One send, as the request endpoint answers it: what went out and what came back. */
    private static String exchange(opensuite.core.HttpClient.Result r, HttpMessage asked) {
        HttpMessage sent = r.finalRequest == null ? asked : r.finalRequest;
        StringBuilder sb = new StringBuilder("{\"status\":").append(r.response == null ? 0 : r.response.statusCode())
          .append(",\"time_ms\":").append(r.millis)
          .append(",\"remote_ip\":").append(str(r.remoteIp))
          .append(",\"redirects_followed\":").append(r.redirectsFollowed)
          .append(",\"error\":").append(str(r.error));
        sb.append(",\"request_b64\":").append(str(java.util.Base64.getEncoder().encodeToString(sent.raw())))
          .append(",\"request\":").append(str(Bytes.str(sent.raw())));
        if (r.response != null) {
            sb.append(",\"response_b64\":").append(str(java.util.Base64.getEncoder().encodeToString(r.response.raw())))
              .append(",\"response\":").append(str(Bytes.str(r.response.raw())));
        }
        return sb.append('}').toString();
    }

    /** A request read from an endpoint's body; {@code problem} says why it cannot be used. */
    private static final class Given {
        HttpService svc;
        HttpMessage msg;
        String problem;
    }

    /**
     * The request an endpoint was given: as text ({@code request}) or base64
     * ({@code request_b64}), or else a GET built from {@code url}. Where it goes
     * is {@code url} when there is one, else the request's own Host header (for
     * https, say so with {@code "https": true}).
     */
    private static Given given(Map<String, Object> in) {
        Given g = new Given();
        String url = text(in.get("url"));
        String raw = text(in.get("request")), b64 = text(in.get("request_b64"));
        HttpService fromUrl = null;
        if (url != null && !url.isBlank()) {
            fromUrl = HttpService.parse(url);
            if (fromUrl == null) { g.problem = "url is not an http or https URL: " + url; return g; }
        }
        byte[] bytes = null;
        if (b64 != null) {
            try { bytes = java.util.Base64.getMimeDecoder().decode(b64); }
            catch (IllegalArgumentException e) { g.problem = "request_b64 is not base64."; return g; }
        } else if (raw != null) bytes = Bytes.bytes(raw);
        if (bytes != null) {
            // However it came, its head is put on CRLF lines: an agent writes bare line feeds, and a
            // server reads the end of the head only in the two of them.
            bytes = opensuite.core.HttpClient.normaliseLineEndings(bytes);
        }
        if (bytes == null) {
            if (fromUrl == null) { g.problem = "Give a request, or a url to send a GET to."; return g; }
            try {
                java.net.URI u = java.net.URI.create(url.trim());
                String target = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
                if (u.getRawQuery() != null) target += "?" + u.getRawQuery();
                bytes = Bytes.bytes("GET " + target + " HTTP/1.1\r\nHost: " + authority(fromUrl)
                        + "\r\nUser-Agent: Open Suite\r\nAccept: */*\r\nConnection: close\r\n\r\n");
            } catch (IllegalArgumentException e) { g.problem = "url is not a valid URL: " + url; return g; }
            g.svc = fromUrl;
        } else {
            HttpMessage m = new HttpMessage(bytes);
            if (m.raw().length == 0 || m.method().isBlank()) { g.problem = "The request does not start with a request line."; return g; }
            g.msg = m;
            if (fromUrl != null) g.svc = fromUrl;
            else {
                // The request line may carry the whole URL (as a proxy is given it).
                String target = m.requestTarget();
                HttpService fromLine = target.startsWith("http://") || target.startsWith("https://") ? HttpService.parse(target) : null;
                boolean secure = Boolean.TRUE.equals(in.get("https")) || (fromLine != null && fromLine.secure());
                String host = hostOf(m.header("Host"));
                int port = 0;
                try { port = Integer.parseInt(m.header("Host").substring(m.header("Host").lastIndexOf(':') + 1)); }
                catch (Exception ignored) { }
                if (fromLine != null) g.svc = fromLine;
                else if (!host.isBlank()) g.svc = new HttpService(host, port > 0 ? port : (secure ? 443 : 80), secure);
                else g.problem = "The request has no Host header; give a url.";
            }
        }
        if (g.msg == null) g.msg = new HttpMessage(bytes);
        return g;
    }

    private static String authority(HttpService svc) {
        return svc.defaultPort() ? svc.host() : svc.host() + ":" + svc.port();
    }

    /** The path and query of a URL, as a request line writes them. */
    static String pathOf(String url) {
        try {
            java.net.URI u = java.net.URI.create(url.trim());
            String p = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            return u.getRawQuery() == null ? p : p + "?" + u.getRawQuery();
        } catch (IllegalArgumentException e) { return "/"; }
    }

    /** Add each URL of {@code list} to the include or the exclude rules, or take it out; false when one is not a URL. */
    private boolean scopeChange(Object list, boolean include, boolean remove) {
        if (list == null) return true;
        if (!(list instanceof Collection<?> c)) return false;
        for (Object o : c) {
            String u = text(o);
            HttpService svc = u == null ? null : HttpService.parse(u);
            if (svc == null) return false;
            String path = pathOf(u);
            boolean wholeHost = path.equals("/") || path.startsWith("?");
            if (remove && !include) {
                String p = Scope.prefixFor(svc, wholeHost ? null : path, wholeHost);
                ctx.scope().exclude().removeIf(r -> p != null && p.equals(r.prefix));
            } else if (include) {
                if (remove) ctx.scope().removeUrl(svc, wholeHost ? null : path, wholeHost);
                else ctx.scope().includeUrl(svc, wholeHost ? null : path, wholeHost);
            } else ctx.scope().excludeUrl(svc, wholeHost ? null : path, wholeHost);
        }
        return true;
    }

    private static void prefixes(StringBuilder sb, Collection<Scope.Rule> rules) {
        sb.append('[');
        for (Scope.Rule r : rules) {
            if (sb.charAt(sb.length() - 1) != '[') sb.append(',');
            sb.append("{\"prefix\":").append(str(r.describe())).append(",\"enabled\":").append(r.enabled).append('}');
        }
        sb.append(']');
    }

    // ---- annotations, WebSocket messages, Intruder attacks ----

    /** The highlight colours a history item can carry, as the menus name them; none clears it. */
    static final List<String> HIGHLIGHTS = List.of("red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "grey");

    /** Most text of a WebSocket message put in one answer; the payload in full is there for the asking. */
    private static final int WS_TEXT_MAX = 8192;

    /** What an attack started here keeps of one response, so a long attack of big answers cannot fill the memory. */
    private static final int ATTACK_BODY_MAX = 256 * 1024;

    /** An attack run for the API, with nowhere to show itself: its results are kept to be read. */
    private static final class Kept implements opensuite.intruder.AttackSink {
        volatile int total;
        volatile boolean done;
        final List<opensuite.intruder.ResultsWindow.Result> results = java.util.Collections.synchronizedList(new ArrayList<>());
        @Override public void setTotal(int total) { this.total = total; }
        @Override public void finished() { done = true; }
        @Override public void autoPaused(int number) { }
        @Override public void addResult(opensuite.intruder.ResultsWindow.Result r) {
            if (r.response() != null && r.response().raw().length > ATTACK_BODY_MAX) {
                byte[] head = new byte[ATTACK_BODY_MAX];
                System.arraycopy(r.response().raw(), 0, head, 0, head.length);
                r = new opensuite.intruder.ResultsWindow.Result(r.number(), r.payload(), r.svc(), r.request(), new HttpMessage(head),
                        r.status(), r.length(), r.millis(), r.error(), r.extra(), r.sentAt(), r.firstByte());
            }
            results.add(r);
        }
    }

    private record Attack(opensuite.intruder.AttackEngine engine, Kept kept, long at) {}

    /** The attacks started here, newest last; only the last few are kept. */
    private final java.util.LinkedHashMap<Integer, Attack> attacks = new java.util.LinkedHashMap<>();
    private final AtomicInteger nextAttack = new AtomicInteger(1);
    private static final int ATTACKS_KEPT = 10;

    private Attack attack(String id) {
        int n;
        try { n = Integer.parseInt(id); } catch (NumberFormatException e) { return null; }
        synchronized (attacks) { return attacks.get(n); }
    }

    /** POST /v0.1/intruder/attack: an attack of the given request, positions and payloads, run with no window. */
    private String[] startAttack(Map<String, Object> in) {
        if (in == null) return error("400 Bad Request", "Send a JSON object: {\"url\": \"http://...\", \"request\": \"GET /?q=§a§ HTTP/1.1\\r\\nHost: ...\", \"payloads\": [\"1\", \"2\"]}.");
        Given g = given(in);
        if (g.problem != null) return error("400 Bad Request", g.problem);
        String marked = Bytes.str(g.msg.raw());
        int positions = 0;
        for (int i = 0; i < marked.length(); i++) if (marked.charAt(i) == '\u00a7') positions++;   // each § that opens or closes a payload position
        if (positions == 0) return error("400 Bad Request", "Mark the payload positions in the request with §…§ pairs.");
        if ((positions & 1) != 0) return error("400 Bad Request", "A § that opens a position needs one to close it: " + positions + " marks, an odd number.");
        positions /= 2;
        List<List<String>> sets = new ArrayList<>();
        Object p = in.get("payloads");
        if (p instanceof Collection<?> c && !c.isEmpty()) {
            boolean lists = c.iterator().next() instanceof Collection;
            if (lists) for (Object one : c) {
                List<String> s = new ArrayList<>();
                if (!(one instanceof Collection<?> cc)) return error("400 Bad Request", "payloads is a list of strings, or a list of a list for each position.");
                for (Object o : cc) { String t = text(o); if (t != null) s.add(t); }
                sets.add(s);
            } else {
                List<String> s = new ArrayList<>();
                for (Object o : c) { String t = text(o); if (t != null) s.add(t); }
                sets.add(s);
            }
        }
        if (sets.isEmpty() || sets.get(0).isEmpty()) return error("400 Bad Request", "Give the payloads to send.");
        for (List<String> s : sets) if (s.isEmpty()) return error("400 Bad Request", "One of the payload lists is empty.");
        opensuite.intruder.AttackType type;
        try { type = opensuite.intruder.AttackType.valueOf(String.valueOf(text(in.getOrDefault("attack_type", "sniper"))).toUpperCase(Locale.ROOT).replace(' ', '_')); }
        catch (IllegalArgumentException e) { return error("400 Bad Request", "attack_type is sniper, battering_ram, pitchfork or cluster_bomb."); }
        if (type != opensuite.intruder.AttackType.SNIPER && sets.size() == 1 && positions > 1) sets.addAll(java.util.Collections.nCopies(positions - 1, sets.get(0)));
        int threads = in.get("threads") instanceof Number n ? (int) Math.max(1, Math.min(50, n.longValue())) : 5;
        long throttle = in.get("throttle_ms") instanceof Number n ? Math.max(0, Math.min(60_000, n.longValue())) : 0;
        boolean follow = Boolean.TRUE.equals(in.get("follow_redirects"));
        Kept kept = new Kept();
        opensuite.intruder.AttackEngine engine = new opensuite.intruder.AttackEngine(ctx, g.svc, marked, type, positions, sets, null,
                threads, follow, throttle, HttpMode.HTTP_1, kept);
        int id = nextAttack.getAndIncrement();
        synchronized (attacks) {
            // The oldest is stopped and let go of: only the last few are kept.
            if (attacks.size() >= ATTACKS_KEPT) {
                Attack old = attacks.remove(attacks.keySet().iterator().next());
                old.engine().stop();
            }
            attacks.put(id, new Attack(engine, kept, System.currentTimeMillis()));
        }
        engine.start();
        StringBuilder sb = new StringBuilder("{\"attack_id\":").append(id).append(",\"positions\":").append(positions)
          .append(",\"attack_type\":").append(str(type.name().toLowerCase(Locale.ROOT))).append(",\"payload_counts\":[");
        for (List<String> s : sets) { if (sb.charAt(sb.length() - 1) != '[') sb.append(','); sb.append(s.size()); }
        return new String[] { "201 Created", sb.append("]}").toString(), String.valueOf(id) };
    }

    /** GET /v0.1/intruder/attack/{id}: the attack's state and a page of its results, oldest first. */
    private String attackJson(Attack a, String id, String query) {
        int limit = 100, offset = 0, maxBody = 8192;
        Matcher m = Pattern.compile("(?:^|&)limit=(\\d{1,6})").matcher(query);
        if (m.find()) limit = Integer.parseInt(m.group(1));
        m = Pattern.compile("(?:^|&)offset=(\\d{1,9})").matcher(query);
        if (m.find()) offset = Integer.parseInt(m.group(1));
        m = Pattern.compile("(?:^|&)max_body=(\\d{1,8})").matcher(query);
        if (m.find()) maxBody = Math.max(0, Integer.parseInt(m.group(1)));
        List<opensuite.intruder.ResultsWindow.Result> all;
        synchronized (a.kept().results) { all = new ArrayList<>(a.kept().results); }
        // They arrive in the order the requests finish; read in the order they were made.
        all.sort(java.util.Comparator.comparingInt(opensuite.intruder.ResultsWindow.Result::number));
        String status = a.kept().done ? "finished" : a.engine().isPaused() ? "paused" : "running";
        StringBuilder sb = new StringBuilder("{\"status\":").append(str(status)).append(",\"total\":").append(a.kept().total)
          .append(",\"done\":").append(all.size()).append(",\"results\":[");
        for (int i = offset; i < Math.min(all.size(), offset + limit); i++) {
            opensuite.intruder.ResultsWindow.Result r = all.get(i);
            if (i > offset) sb.append(',');
            sb.append("{\"number\":").append(r.number()).append(",\"payload\":").append(str(r.payload()))
              .append(",\"status\":").append(r.status()).append(",\"length\":").append(r.length())
              .append(",\"time_ms\":").append(r.millis()).append(",\"error\":").append(str(r.error()));
            if (r.request() != null) sb.append(",\"request\":").append(str(r.request().raw().length > maxBody ? Bytes.str(java.util.Arrays.copyOf(r.request().raw(), maxBody)) : Bytes.str(r.request().raw())));
            if (r.response() != null) {
                String body = Bytes.str(r.response().raw());
                sb.append(",\"response\":").append(str(body.length() > maxBody ? body.substring(0, maxBody) : body)).append(",\"truncated\":").append(body.length() > maxBody);
            }
            sb.append('}');
        }
        return sb.append("],\"attack_id\":").append(str(id)).append('}').toString();
    }

    // ---- JSON ----

    private static String text(Object o) { return o instanceof String s ? s : null; }

    /** The JSON object in {@code body}, or null when it is not one. */
    static Map<String, Object> object(String body) {
        try {
            Object o = json(body == null ? "" : body);
            @SuppressWarnings("unchecked") Map<String, Object> m = o instanceof Map ? (Map<String, Object>) o : null;
            return m;
        } catch (IOException e) { return null; }
    }

    /** Read one JSON value; the rest of the endpoints read their bodies with regexes, but a raw request inside one would be read as JSON itself. */
    static Object json(String s) throws IOException {
        int[] p = { 0 };
        Object v = jsonValue(s, p);
        jsonWs(s, p);
        if (p[0] != s.length()) throw new IOException("text after the value at " + p[0]);
        return v;
    }

    private static void jsonWs(String s, int[] p) {
        while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) p[0]++;
    }

    private static char jsonPeek(String s, int[] p) throws IOException {
        jsonWs(s, p);
        if (p[0] >= s.length()) throw new IOException("the JSON ends early");
        return s.charAt(p[0]);
    }

    private static Object jsonValue(String s, int[] p) throws IOException {
        char c = jsonPeek(s, p);
        if (c == '{') {
            p[0]++;
            Map<String, Object> m = new LinkedHashMap<>();
            if (jsonPeek(s, p) == '}') { p[0]++; return m; }
            while (true) {
                String k = jsonString(s, p);
                if (jsonPeek(s, p) != ':') throw new IOException("expected ':' at " + p[0]);
                p[0]++;
                m.put(k, jsonValue(s, p));
                char d = jsonPeek(s, p);
                p[0]++;
                if (d == '}') return m;
                if (d != ',') throw new IOException("expected ',' or '}' at " + (p[0] - 1));
            }
        }
        if (c == '[') {
            p[0]++;
            List<Object> l = new ArrayList<>();
            if (jsonPeek(s, p) == ']') { p[0]++; return l; }
            while (true) {
                l.add(jsonValue(s, p));
                char d = jsonPeek(s, p);
                p[0]++;
                if (d == ']') return l;
                if (d != ',') throw new IOException("expected ',' or ']' at " + (p[0] - 1));
            }
        }
        if (c == '"') return jsonString(s, p);
        if (s.startsWith("true", p[0])) { p[0] += 4; return Boolean.TRUE; }
        if (s.startsWith("false", p[0])) { p[0] += 5; return Boolean.FALSE; }
        if (s.startsWith("null", p[0])) { p[0] += 4; return null; }
        int start = p[0];
        while (p[0] < s.length() && "+-.eE0123456789".indexOf(s.charAt(p[0])) >= 0) p[0]++;
        if (p[0] == start) throw new IOException("not JSON at " + start);
        String n = s.substring(start, p[0]);
        try { return n.indexOf('.') < 0 && n.indexOf('e') < 0 && n.indexOf('E') < 0 ? (Object) Long.parseLong(n) : (Object) Double.parseDouble(n); }
        catch (NumberFormatException e) { throw new IOException("not a number at " + start); }
    }

    private static String jsonString(String s, int[] p) throws IOException {
        if (jsonPeek(s, p) != '"') throw new IOException("expected a string at " + p[0]);
        p[0]++;
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (p[0] >= s.length()) throw new IOException("a string is not closed");
            char c = s.charAt(p[0]++);
            if (c == '"') return sb.toString();
            if (c != '\\') { sb.append(c); continue; }
            if (p[0] >= s.length()) throw new IOException("a string is not closed");
            char n = s.charAt(p[0]++);
            switch (n) {
                case 'n' -> sb.append('\n');
                case 't' -> sb.append('\t');
                case 'r' -> sb.append('\r');
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'u' -> {
                    if (p[0] + 4 > s.length()) throw new IOException("a short \\u escape at " + p[0]);
                    try { sb.append((char) Integer.parseInt(s.substring(p[0], p[0] + 4), 16)); }
                    catch (NumberFormatException e) { throw new IOException("a bad \\u escape at " + p[0]); }
                    p[0] += 4;
                }
                default -> sb.append(n);
            }
        }
    }

    private static String issues(List<Issue> list) {
        StringBuilder sb = new StringBuilder("[");
        for (Issue i : list) {
            if (sb.length() > 1) sb.append(',');
            sb.append("{\"name\":").append(str(i.title())).append(",\"severity\":").append(str(i.severity().label().toLowerCase(Locale.ROOT)))
              .append(",\"confidence\":").append(str(i.confidence().label().toLowerCase(Locale.ROOT)))
              .append(",\"origin\":").append(str(i.service() == null ? "" : i.service().url())).append(",\"path\":").append(str(i.path()))
              .append(",\"parameter\":").append(str(i.param())).append(",\"description\":").append(str(i.detail()))
              .append(",\"evidence\":").append(str(i.evidence())).append('}');
        }
        return sb.append(']').toString();
    }

    private static String[] ok(String json) { return new String[] { "200 OK", json }; }
    private static String[] error(String status, String message) { return new String[] { status, "{\"error\":" + str(message) + "}" }; }

    static String str(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> { if (ch < 0x20) sb.append(String.format("\\u%04x", (int) ch)); else sb.append(ch); }
            }
        }
        return sb.append('"').toString();
    }

    // ---- keys ----

    /** A new API key: 32 random characters. Only its hash is kept. */
    public static String newKey() {
        byte[] raw = new byte[24];
        new java.security.SecureRandom().nextBytes(raw);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    public static String hash(String key) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** Rows of the key table are: enabled, name, created, hash of the key. */
    private boolean validKey(String key) {
        byte[] want = hash(key).getBytes(StandardCharsets.UTF_8);
        boolean valid = false;
        for (String line : ctx.settings().get(KEYS, "").split("\n")) {
            String[] cells = line.split("\t", -1);
            if (cells.length < 4 || "false".equals(cells[0])) continue;
            // Compared in constant time, and every row is compared, so timing tells nothing about a key.
            valid |= MessageDigest.isEqual(want, cells[3].getBytes(StandardCharsets.UTF_8));
        }
        return valid;
    }
}
