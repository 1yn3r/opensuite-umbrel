package opensuite.proxy;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.List;

/**
 * Which exchanges the HTTP history shows.
 *
 * <p>The table filters by the tool that recorded an entry. Live proxy traffic is
 * "proxy" and an imported Burp project is "burp"; anything else belongs to
 * another tool's own view, so it must not appear here.
 */
public final class HistoryToolFilterTest {

    private static final HttpService SVC = new HttpService("example.com", 443, true);

    private static LogEntry entry(String tool, String path) {
        return new LogEntry(tool, SVC,
                new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: example.com\r\n\r\n")));
    }

    public void run() {
        Harness.suite("history tool filter");

        Harness.test("the proxy's own traffic and an imported project are both shown", () -> {
            HistoryModel model = new HistoryModel("proxy", "burp");
            model.add(entry("proxy", "/live"));
            model.add(entry("burp", "/imported"));
            Expect.equal(model.getRowCount(), 2, "both tools shown");
        });

        Harness.test("another tool's exchanges stay out of the history", () -> {
            HistoryModel model = new HistoryModel("proxy", "burp");
            model.add(entry("proxy", "/live"));
            model.add(entry("repeater", "/sent"));
            model.add(entry("intruder", "/brute"));
            Expect.equal(model.getRowCount(), 1, "only the proxy entry");
        });

        Harness.test("a restored history is filtered the same way as live entries", () -> {
            HistoryModel model = new HistoryModel("proxy", "burp");
            model.reload(List.of(entry("proxy", "/live"), entry("burp", "/imported"), entry("scanner", "/scan")));
            Expect.equal(model.getRowCount(), 2, "proxy and burp kept, scanner dropped");
        });

        Harness.test("a model with no tool names shows every tool", () -> {
            HistoryModel model = new HistoryModel();
            model.add(entry("proxy", "/live"));
            model.add(entry("repeater", "/sent"));
            Expect.equal(model.getRowCount(), 2, "no filter means no tool filter");
        });
    }
}
