package opensuite.script.bcheck;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.script.api.HttpRequest;
import opensuite.script.api.HttpRequestResponse;
import opensuite.script.api.HttpResponse;
import opensuite.script.api.Issue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.List;

/** BCheck files: what the parser accepts and refuses, and what a passive check reports on a response. */
public final class BCheckTest {

    private static final String HEAD = "metadata:\n    language: v2-beta\n    name: \"Leaky\"\n    description: \"d\"\n    author: \"me\"\n    tags: \"a\", \"b\"\n\n";

    private static List<Issue> run(String body, String response) {
        BCheck.Parsed p = BCheck.parse(HEAD + body);
        Expect.equal(p.errors(), List.of(), "parses");
        HttpService svc = new HttpService("example.test", 80, false);
        HttpMessage req = new HttpMessage(Bytes.bytes("GET /a?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n"));
        HttpMessage res = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nServer: nginx/1.2\r\n\r\n" + response));
        return BCheckRun.run(p.check(), new HttpRequestResponse(HttpRequest.of(svc, req), HttpResponse.of(res)));
    }

    private static String errorOf(String text) {
        List<String> e = BCheck.parse(text).errors();
        Expect.isFalse(e.isEmpty(), "has an error");
        return e.get(0);
    }

    public void run() {
        Harness.suite("bcheck");

        Harness.test("the metadata is kept, quoted or not", () -> {
            BCheck c = BCheck.parse(HEAD + "given response then\n  if {latest.response.body} matches \"x\" then\n    report issue:\n      severity: low\n  end if\n").check();
            Expect.equal(c.meta().get("name"), "Leaky", "name");
            Expect.equal(c.meta().get("language"), "v2-beta", "bare value");
            Expect.equal(c.meta().get("tags"), "\"a\", \"b\"", "tags as written");
        });

        Harness.test("a matching regex reports the issue with its severity, confidence and text", () -> {
            List<Issue> r = run("given response then\n  if {latest.response.body} matches \"AKIA[0-9]{4}\" then\n"
                    + "    report issue:\n      severity: high\n      confidence: certain\n      detail: \"key on {latest.request.url.path}\"\n"
                    + "      remediation: \"rotate it\"\n  end if\n", "a AKIA1234 b");
            Expect.equal(r.size(), 1, "one issue");
            Expect.equal(r.get(0).title(), "Leaky", "the metadata name when the issue has none");
            Expect.equal(r.get(0).severity(), Issue.Severity.HIGH, "severity");
            Expect.equal(r.get(0).confidence(), Issue.Confidence.CERTAIN, "confidence");
            Expect.equal(r.get(0).detail(), "key on /a", "interpolated");
            Expect.equal(r.get(0).remediation(), "rotate it", "remediation");
        });

        Harness.test("no match, no issue; else branches and else if run in order", () -> {
            String b = "given response then\n  if {latest.response.body} matches \"zzz\" then\n    report issue:\n      name: \"one\"\n      severity: info\n"
                    + "  else if {latest.response.body} is \"hello\" then\n    report issue:\n      name: \"two\"\n      severity: info\n"
                    + "  else then\n    report issue:\n      name: \"three\"\n      severity: info\n  end if\n";
            Expect.equal(run(b, "hello").get(0).title(), "two", "else if");
            Expect.equal(run(b, "other").get(0).title(), "three", "else");
            Expect.equal(run("given response then\n  if {latest.response.body} matches \"zzz\" then\n    report issue:\n      severity: low\n  end if\n", "q").size(), 0, "none");
        });

        Harness.test("in, differs from, and, or, not and functions", () -> {
            String hit = "\n    report issue:\n      severity: low\n";
            Expect.equal(run("given response then\n  if \"nginx\" in {latest.response.headers} and not({latest.response.status_code} differs from \"200\") then" + hit + "  end if\n", "").size(), 1, "in, and, not, differs");
            Expect.equal(run("given response then\n  if to_lower({latest.response.body}) matches \"secret\" or {latest.response.body} is \"no\" then" + hit + "  end if\n", "A SECRET").size(), 1, "to_lower, or");
            Expect.equal(run("define:\n  needle = \"abc\"\n\ngiven response then\n  if {needle} in {latest.response.body} then" + hit + "  end if\n", "xabcx").size(), 1, "define");
        });

        Harness.test("report issue ends the run unless it says and continue", () -> {
            String two = "given response then\n  report issue%s:\n    name: \"a\"\n    severity: low\n  report issue:\n    name: \"b\"\n    severity: low\n";
            Expect.equal(run(String.format(two, ""), "").size(), 1, "ends");
            Expect.equal(run(String.format(two, " and continue"), "").size(), 2, "continues");
        });

        Harness.test("errors name the line", () -> {
            Expect.isTrue(errorOf(HEAD + "given response then\n  if {latest.response.body} matchs \"x\" then\n  end if\n").startsWith("line 9:"), "unknown word");
            Expect.isTrue(errorOf(HEAD + "given response then\n  if {latest.response.body} matches \"(\" then\n  end if\n").contains("regular expression"), "bad regex");
            Expect.isTrue(errorOf(HEAD + "given response then\n  report issue:\n    severity: huge\n").contains("severity"), "bad severity");
            Expect.isTrue(errorOf(HEAD + "given response then\n  if {latest.response.body} is \"x\" then\n").contains("end if"), "unclosed if");
            Expect.isTrue(errorOf(HEAD + "given response then\n  report issue:\n    detail: \"open\n").contains("string"), "unterminated string");
            Expect.isTrue(errorOf(HEAD + "given response then\n  if nope({latest.response.body}) is \"x\" then\n  end if\n").contains("nope"), "unknown function");
        });

        Harness.test("what the passive runner cannot do yet is said, not skipped", () -> {
            String e = errorOf(HEAD + "given host then\n  send request:\n    appending path: \"/.git/config\"\n");
            Expect.isTrue(e.contains("active runner") && e.contains("send request"), e);
            String s = errorOf(HEAD + "given response then\n  send request called check:\n    appending path: \"/x\"\n");
            Expect.isTrue(s.contains("active runner") && s.contains("send request") && s.startsWith("line 9:"), s);
        });

        Harness.test("the sample parses and reports a versioned Server header, not a bare one", () -> {
            BCheck.Parsed p = BCheck.parse(opensuite.script.Samples.BCHECK);
            Expect.equal(p.errors(), List.of(), "parses");
            HttpService svc = new HttpService("example.test", 80, false);
            HttpRequest rq = HttpRequest.of(svc, new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")));
            HttpResponse hit = HttpResponse.of(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nServer: nginx/1.2\r\n\r\n")));
            HttpResponse bare = HttpResponse.of(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n")));
            Expect.equal(BCheckRun.run(p.check(), new HttpRequestResponse(rq, hit)).size(), 1, "versioned");
            Expect.equal(BCheckRun.run(p.check(), new HttpRequestResponse(rq, bare)).size(), 0, "bare");
        });

        Harness.test("what would be skipped silently is an error: run for each, an unknown or circular variable, a missing then", () -> {
            Expect.isTrue(errorOf(HEAD + "run for each:\n  item = \"a\", \"b\"\ngiven response then\n").contains("run for each"), "run for each");
            Expect.isTrue(errorOf(HEAD + "given response then\n  if {latest.response.bodyy} is \"x\" then\n  end if\n").contains("unknown variable"), "typo");
            Expect.isTrue(errorOf(HEAD + "define:\n  a = {a}\n\ngiven response then\n").contains("unknown variable"), "circular define");
            Expect.isTrue(errorOf(HEAD + "given response\n  if {latest.response.body} is \"x\" then\n  end if\n").contains("then"), "missing then");
            Expect.isTrue(errorOf(HEAD + "given response then\n  report issue:\n    detail: \"{nope}\"\n").contains("unknown variable"), "in a string");
        });

        Harness.test("nested if, CRLF, comments, a quantifier in a regex and escapes", () -> {
            String hit = "      report issue:\n        severity: low\n";
            String text = "given response then\r\n  # look at the body\r\n  if {latest.response.body} matches \"a{2,3}\" then\r\n"
                    + "    if {latest.request.method} is \"GET\" then\r\n" + hit.replace("\n", "\r\n") + "    end if\r\n  end if\r\n";
            Expect.equal(run(text, "xaax").size(), 1, "nested, CRLF, {2,3} kept as a quantifier");
            Expect.equal(run(text, "xax").size(), 0, "one a is not enough");
            Expect.equal(run("given response then\n  if {latest.response.body} matches \"\\\\d+\\\\.\" then\n" + hit + "  end if\n", "v 12.").size(), 1, "\\d kept");
            Expect.equal(run("given response then\n  if {latest.response.body} is \"a\\\\nb\" then\n" + hit + "  end if\n", "a\\nb").size(), 1, "a doubled backslash is one");
        });

        Harness.test("a nested if on the line after else is not an else if", () -> {
            BCheck.Parsed p = BCheck.parse(HEAD + "given response then\n  if {latest.response.body} is \"x\" then\n  else\n    if {latest.response.body} is \"y\" then\n    end if\n  end if\n");
            Expect.equal(p.errors(), List.of(), "parses");
        });

        Harness.test("a long string and a regex that never finishes do not bring the check down", () -> {
            Expect.equal(BCheck.parse(HEAD + "given response then\n  if {latest.response.body} is \"" + "x".repeat(20_000) + "\" then\n  end if\n").errors(), List.of(), "a long string");
            Thread.currentThread().interrupt();   // as the script runner does when a check's time is up
            try {
                run("given response then\n  if {latest.response.body} matches \"a+\" then\n    report issue:\n      severity: low\n  end if\n", "aaa");
                Expect.isTrue(false, "should have been stopped");
            } catch (java.util.concurrent.CancellationException expected) {
                // the match noticed the interrupt
            } finally { Thread.interrupted(); }
        });

        Harness.test("a file is a BCheck by its name, or by how it opens, never by being Java", () -> {
            Expect.isTrue(opensuite.script.CheckLanguage.isBCheck("x.bcheck", "anything"), "by name");
            Expect.isTrue(opensuite.script.CheckLanguage.isBCheck("", "# comment\n\ngiven response then\n"), "opens with a comment, then given");
            Expect.isTrue(opensuite.script.CheckLanguage.isBCheck("", "metadata:\n  name: x\n"), "metadata");
            Expect.isFalse(opensuite.script.CheckLanguage.isBCheck("x", "// given\nreturn List.of();"), "java");
        });

        Harness.test("a file too large or nested too deep is refused, not run", () -> {
            Expect.isTrue(errorOf("x".repeat(70_000)).contains("too large"), "size");
            StringBuilder b = new StringBuilder(HEAD + "given response then\n");
            for (int i = 0; i < 40; i++) b.append("if {latest.response.body} is \"x\" then\n");
            Expect.isTrue(errorOf(b.toString()).contains("nested"), "depth");
        });
    }
}
