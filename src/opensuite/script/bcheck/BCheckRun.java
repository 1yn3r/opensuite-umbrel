package opensuite.script.bcheck;

import opensuite.script.api.HttpRequest;
import opensuite.script.api.HttpRequestResponse;
import opensuite.script.api.HttpResponse;
import opensuite.script.api.Issue;
import opensuite.script.api.Utilities;
import opensuite.script.bcheck.BCheck.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Runs a parsed BCheck on one request and response and returns what it reports. Pure: it sends nothing. */
public final class BCheckRun {

    /** Text past this is not searched: the longest a regex can be made to chew on. */
    static final int MAX_TEXT = 256 * 1024;

    private final BCheck check;
    private final HttpRequestResponse message;
    private final List<Issue> issues = new ArrayList<>();
    private boolean done;

    private BCheckRun(BCheck check, HttpRequestResponse message) { this.check = check; this.message = message; }

    public static List<Issue> run(BCheck check, HttpRequestResponse message) {
        BCheckRun r = new BCheckRun(check, message);
        r.statements(check.body());
        return r.issues;
    }

    private void statements(List<Stmt> body) {
        for (Stmt s : body) {
            if (done) return;
            switch (s) {
                case If i -> {
                    int n = 0;
                    while (n < i.conds().size() && !test(i.conds().get(n))) n++;
                    statements(n < i.conds().size() ? i.bodies().get(n) : i.otherwise());
                }
                case Report r -> {
                    issues.add(issue(r));
                    done = !r.andContinue();
                }
            }
        }
    }

    private Issue issue(Report r) {
        String name = text(r, "name");
        Issue.Severity severity = switch (text(r, "severity")) {
            case "high" -> Issue.Severity.HIGH;
            case "medium" -> Issue.Severity.MEDIUM;
            case "low" -> Issue.Severity.LOW;
            default -> Issue.Severity.INFORMATION;
        };
        Issue.Confidence confidence = switch (text(r, "confidence")) {
            case "certain" -> Issue.Confidence.CERTAIN;
            case "firm" -> Issue.Confidence.FIRM;
            default -> Issue.Confidence.TENTATIVE;
        };
        if (name.isBlank()) name = check.meta().getOrDefault("name", "");
        return Issue.of(name.isBlank() ? "BCheck" : name, severity).confidence(confidence)
                .detail(text(r, "detail")).remediation(text(r, "remediation"));
    }

    private String text(Report r, String key) { return r.props().containsKey(key) ? value(r.props().get(key)) : ""; }

    // ---- tests

    private boolean test(Cond c) {
        return switch (c) {
            case And a -> test(a.left()) && test(a.right());
            case Or o -> test(o.left()) || test(o.right());
            case Not n -> !test(n.cond());
            case Cmp m -> {
                String left = value(m.left()), right = value(m.right());
                yield switch (m.op()) {
                    case MATCHES -> matches(left, right);
                    case IN -> right.contains(left);
                    case IS -> left.equals(right);
                    case DIFFERS -> !left.equals(right);
                };
            }
        };
    }

    private static String cap(String text) { return text.length() > MAX_TEXT ? text.substring(0, MAX_TEXT) : text; }

    private static boolean matches(String text, String regex) {
        try {
            return Pattern.compile(regex).matcher(new Utilities.Interruptible(cap(text))).find();
        } catch (PatternSyntaxException e) { return false; }
    }

    // ---- values

    private String value(Expr e) {
        return switch (e) {
            case Str s -> fill(s.text());
            case Var v -> variable(v.path());
            case Call c -> call(c);
        };
    }

    private static final Pattern HOLE = Pattern.compile("\\{([A-Za-z_][A-Za-z0-9_.]*)\\}");

    private String fill(String text) {
        if (text.indexOf('{') < 0) return text;
        return HOLE.matcher(text).replaceAll(m -> java.util.regex.Matcher.quoteReplacement(variable(m.group(1))));
    }

    private String call(Call c) {
        List<String> a = new ArrayList<>();
        for (Expr x : c.args()) a.add(value(x));
        String first = a.isEmpty() ? "" : a.get(0);
        return switch (c.fn()) {
            case "to_lower" -> first.toLowerCase(java.util.Locale.ROOT);
            case "to_upper" -> first.toUpperCase(java.util.Locale.ROOT);
            case "concat" -> String.join("", a);
            case "base64_encode" -> Base64.getEncoder().encodeToString(first.getBytes(StandardCharsets.UTF_8));
            case "base64_decode" -> {
                try { yield new String(Base64.getDecoder().decode(first), StandardCharsets.UTF_8); }
                catch (IllegalArgumentException ex) { yield ""; }
            }
            case "regex_replace" -> {
                try { yield a.size() < 3 ? first : Pattern.compile(a.get(1)).matcher(new Utilities.Interruptible(cap(first))).replaceAll(a.get(2)); }
                catch (RuntimeException ex) { yield first; }
            }
            default -> "";
        };
    }

    /** A {@code {latest.response.body}}-style variable, or a {@code define:} value; empty when there is no such thing. */
    private String variable(String path) {
        if (check.defines().containsKey(path)) return value(check.defines().get(path));
        String p = path.replaceFirst("^(latest|base)\\.", "");
        HttpRequest req = message.request();
        HttpResponse res = message.hasResponse() ? message.response() : null;
        return switch (p) {
            case "request.url" -> req.url();
            case "request.url.host" -> req.service().host();
            case "request.url.path" -> req.path();
            case "request.url.query" -> req.query() == null ? "" : req.query();
            case "request.method" -> req.method();
            case "request.headers" -> String.join("\r\n", req.headers());
            case "request.body" -> req.bodyText();
            case "response.body" -> res == null ? "" : res.bodyText();
            case "response.headers" -> res == null ? "" : String.join("\r\n", res.headers());
            case "response.status_code" -> res == null ? "" : String.valueOf(res.statusCode());
            default -> "";
        };
    }
}
