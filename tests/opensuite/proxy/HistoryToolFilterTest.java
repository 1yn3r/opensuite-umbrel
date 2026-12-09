package opensuite.proxy;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.List;

/**
 * The history table's view of the message store.
 *
 * <p>The table listens to the store, which holds every tool's traffic, not just
 * the proxy's: a crawl, an audit, an intruder attack and a request recorded by
 * hand all land there under their own labels. The tool filter is what keeps the
 * proxy history the proxy's, so it is pinned here — a table that quietly showed
 * other tools' entries, or quietly dropped its own, is the failure these cases
 * exist for.
 */
public final class HistoryToolFilterTest {

    private static final HttpService SVC = new HttpService("example.com", 443, true);

    private static LogEntry entry(String tool, String path) {
        return new LogEntry(tool, SVC,
                new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: example.com\r\n\r\n")));
    }

    public void run() {
        Harness.suite("proxy history tool filter");

        Harness.test("the table shows the proxy's own traffic", () -> {
            HistoryModel model = new HistoryModel("proxy");
            model.add(entry("proxy", "/admin"));
            Expect.equal(model.getRowCount(), 1, "one row for a proxied exchange");
        });

        Harness.test("an exchange another tool recorded does not appear", () -> {
            HistoryModel model = new HistoryModel("proxy");
            model.add(entry("crawl", "/from-the-spider"));
            model.add(entry("intruder", "/from-an-attack"));
            model.add(entry("proxy", "/admin"));
            Expect.equal(model.getRowCount(), 1, "only the proxied exchange shows");
        });

        Harness.test("a restored history keeps the proxy's entries and only those", () -> {
            HistoryModel model = new HistoryModel("proxy");
            model.reload(List.of(
                    entry("proxy", "/live"),
                    entry("crawl", "/crawled"),
                    entry("repeater", "/sent-by-hand"),
                    entry("proxy", "/live-again")));
            Expect.equal(model.getRowCount(), 2, "two proxied exchanges of the four restored entries");
        });

        Harness.test("an entry dropped to stay within the cap leaves the table", () -> {
            HistoryModel model = new HistoryModel("proxy");
            LogEntry kept = entry("proxy", "/kept");
            LogEntry dropped = entry("proxy", "/dropped");
            model.add(kept);
            model.add(dropped);
            Expect.equal(model.getRowCount(), 2, "both added");
            model.remove(dropped);
            Expect.equal(model.getRowCount(), 1, "the dropped one is gone");
            Expect.isTrue(model.at(0) == kept, "the one kept is the one left");
        });

        Harness.test("an update to an entry the table never showed does not add it", () -> {
            HistoryModel model = new HistoryModel("proxy");
            model.updated(entry("crawl", "/crawled"));
            Expect.equal(model.getRowCount(), 0, "nothing to update, nothing added");
        });
    }
}
