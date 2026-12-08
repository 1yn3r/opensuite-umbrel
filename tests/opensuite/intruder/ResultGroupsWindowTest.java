package opensuite.intruder;

import opensuite.core.HttpMessage;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;

/** The Groups tab of an attack's results window. */
public final class ResultGroupsWindowTest {

    private static HttpMessage msg(String s) { return new HttpMessage(s.getBytes(StandardCharsets.ISO_8859_1)); }

    private static ResultsWindow.Result ok(int n, String payload, String body) {
        HttpMessage resp = msg("HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\n\r\n" + body);
        return new ResultsWindow.Result(n, payload, null, msg("GET /" + payload + " HTTP/1.1\r\n\r\n"), resp, 200, resp.length(), 5, null, new Object[0]);
    }

    private static void edt(Runnable r) {
        try { SwingUtilities.invokeAndWait(r); } catch (Exception e) { throw new RuntimeException(e); }
    }

    private static ResultsWindow window() {
        ResultsWindow[] w = new ResultsWindow[1];
        edt(() -> w[0] = new ResultsWindow(null, 1, ResponseGrep.none(), null));
        return w[0];
    }

    /** Results are added on the event thread later; wait for them, and for the groups to be counted. */
    private static void add(ResultsWindow w, ResultsWindow.Result... rs) {
        for (ResultsWindow.Result r : rs) w.addResult(r);
        edt(() -> { });
        edt(() -> w.groupsPanel().refreshNow());
    }

    public void run() {
        Harness.suite("intruder result groups tab");

        Harness.test("the results window has a Groups tab that counts answers, the rarest first", () -> {
            ResultsWindow w = window();
            edt(() -> Expect.isTrue(w.hasView("Groups"), "a Groups tab"));
            add(w, ok(1, "a", "wrong password"), ok(2, "b", "wrong password"), ok(3, "admin", "welcome back admin"));
            edt(() -> {
                Expect.equal(w.groupsPanel().rowCount(), 2, "two groups");
                Expect.equal(w.groupsPanel().countAt(0), 1, "the odd answer is first");
                Expect.equal(w.groupsPanel().countAt(1), 2, "the common one is last");
            });
        });

        Harness.test("a rule that ignores the echoed payload joins answers the length rule splits", () -> {
            ResultsWindow w = window();
            add(w, ok(1, "alpha", "no user alpha here"), ok(2, "bravo-long", "no user bravo-long here"));
            edt(() -> {
                Expect.equal(w.groupsPanel().rowCount(), 2, "split by length");
                w.groupsPanel().chooseRule(ResultGroups.Rule.STATUS_BODY);
                Expect.equal(w.groupsPanel().rowCount(), 1, "one group");
            });
        });

        Harness.test("Show these rows leaves only that group, Show all brings the rest back, new matching rows are shown", () -> {
            ResultsWindow w = window();
            add(w, ok(1, "a", "wrong password"), ok(2, "b", "wrong password"), ok(3, "admin", "welcome back admin"));
            edt(() -> {
                Expect.equal(w.shownRows(), 3, "all rows");
                w.groupsPanel().chooseRow(0);
                w.groupsPanel().showSelected();
                Expect.equal(w.shownRows(), 1, "only the odd answer");
                Expect.isTrue(w.groupNoteShown(), "the results say a group is shown");
            });
            add(w, ok(4, "root", "welcome back root"), ok(5, "c", "wrong password"));
            edt(() -> Expect.equal(w.shownRows(), 1, "the odd group has no new row yet, and the common one stays hidden"));
            add(w, ok(6, "guest", "welcome back guest"));
            edt(() -> {
                Expect.equal(w.shownRows(), 2, "a later row of the same length joins it");
                w.groupsPanel().showAll();
                Expect.equal(w.shownRows(), 6, "all rows again");
                Expect.isTrue(!w.groupNoteShown(), "and the note goes");
            });
        });

        Harness.test("changing the rule clears a chosen group, which would mean nothing under the new rule", () -> {
            ResultsWindow w = window();
            add(w, ok(1, "alpha", "no user alpha here"), ok(2, "bravo-long", "no user bravo-long here"), ok(3, "root", "welcome root"));
            edt(() -> {
                w.groupsPanel().chooseRow(0);
                w.groupsPanel().showSelected();
                Expect.equal(w.shownRows(), 1, "one group shown");
                w.groupsPanel().chooseRule(ResultGroups.Rule.STATUS_BODY);
                Expect.equal(w.shownRows(), 3, "every row again");
                Expect.isTrue(!w.groupNoteShown(), "no note");
            });
        });
    }
}
