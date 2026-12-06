package opensuite.ui;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

/** The Search window's negative search. */
public final class SearchWindowTest {

    public void run() {
        Harness.suite("search window");

        Harness.test("a negative search keeps what the term is not in", () -> {
            Expect.isTrue(SearchWindow.wanted(true, false), "found, ordinary search");
            Expect.isFalse(SearchWindow.wanted(false, false), "not found, ordinary search");
            Expect.isFalse(SearchWindow.wanted(true, true), "found, negative search");
            Expect.isTrue(SearchWindow.wanted(false, true), "not found, negative search");
        });
        Harness.test("a search looks only where it is asked to, and in the case it is asked for", () -> {
            opensuite.core.LogEntry e = new opensuite.core.LogEntry("proxy", opensuite.core.HttpService.parse("http://a.test"),
                    new opensuite.core.HttpMessage(opensuite.core.Bytes.bytes("GET /x HTTP/1.1\r\nHost: a.test\r\n\r\nSecret body")));
            Expect.isTrue(opensuite.ui.SearchWindow.matches(e, "host", null, false, true, false, false, false), "in the request headers, any case");
            Expect.isTrue(!opensuite.ui.SearchWindow.matches(e, "host", null, false, false, true, false, false), "not in the body, which was not asked for");
            Expect.isTrue(!opensuite.ui.SearchWindow.matches(e, "SECRET", null, true, true, false, false, false), "not when case matters");
            Expect.isTrue(opensuite.ui.SearchWindow.matches(e, "Secret", null, true, false, true, false, false), "when it matters and the case is right");
            Expect.isTrue(opensuite.ui.SearchWindow.matches(e, "Se.ret", java.util.regex.Pattern.compile("Se.ret"), true, false, true, false, false), "as a regular expression");
        });

    }
}
