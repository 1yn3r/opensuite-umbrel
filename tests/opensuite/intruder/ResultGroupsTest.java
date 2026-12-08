package opensuite.intruder;

import opensuite.core.HttpMessage;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Tests the counting of attack answers into groups, rarest first. */
public final class ResultGroupsTest {

    private static HttpMessage msg(String s) { return new HttpMessage(s.getBytes(StandardCharsets.ISO_8859_1)); }

    private static ResultsWindow.Result result(int number, String payload, int status, String body, String error) {
        HttpMessage resp = status == 0 ? null : msg("HTTP/1.1 " + status + " X\r\nContent-Length: " + body.length() + "\r\n\r\n" + body);
        return new ResultsWindow.Result(number, payload, null, msg("GET /" + payload + " HTTP/1.1\r\n\r\n"), resp, status,
                resp == null ? 0 : resp.length(), 5, error, new Object[0]);
    }

    private static ResultsWindow.Result ok(int number, String payload, String body) { return result(number, payload, 200, body, null); }

    public void run() {
        Harness.suite("intruder result groups");

        Harness.test("answers with the same status and length are one group, the rarest group first", () -> {
            ResultGroups g = new ResultGroups(ResultGroups.Rule.STATUS_LENGTH);
            for (int i = 1; i <= 5; i++) g.add(ok(i, "p" + i, "wrong password"));
            g.add(ok(6, "secret", "welcome back, admin"));
            g.add(result(7, "x", 302, "", null));
            List<ResultGroups.Group> list = g.groups();
            Expect.equal(list.size(), 3, "three groups");
            Expect.equal(list.get(2).count(), 5, "the common group is last");
            Expect.equal(list.get(0).example().payload(), "secret", "ties keep the order first seen, and the example is the first row");
            Expect.equal(list.get(0).count(), 1, "one welcome");
        });

        Harness.test("the body rule ignores a payload the page echoes, and still splits a real difference", () -> {
            ResultGroups g = new ResultGroups(ResultGroups.Rule.STATUS_BODY);
            g.add(ok(1, "alpha", "no user alpha here"));
            g.add(ok(2, "bravo-long", "no user bravo-long here"));
            g.add(ok(3, "charlie", "no user charlie here"));
            g.add(ok(4, "root", "welcome root"));
            List<ResultGroups.Group> list = g.groups();
            Expect.equal(list.size(), 2, "the echoes are one group");
            Expect.equal(list.get(0).count(), 1, "the real difference is alone and first");
            ResultGroups lengths = new ResultGroups(ResultGroups.Rule.STATUS_LENGTH);
            lengths.add(ok(1, "alpha", "no user alpha here"));
            lengths.add(ok(2, "bravo-long", "no user bravo-long here"));
            Expect.equal(lengths.groups().size(), 2, "the length rule is split by the echo, which is why the body rule exists");
        });

        Harness.test("an empty or missing payload does not break the body rule", () -> {
            ResultGroups g = new ResultGroups(ResultGroups.Rule.STATUS_BODY);
            g.add(ok(1, null, "same"));
            g.add(ok(2, "", "same"));
            Expect.equal(g.groups().size(), 1, "one group");
            Expect.equal(g.groups().get(0).count(), 2, "both counted");
        });

        Harness.test("a failed request is a group by its message, and an unanswered one is 'no answer'", () -> {
            ResultGroups g = new ResultGroups(ResultGroups.Rule.STATUS_LENGTH);
            g.add(result(1, "a", 0, "", "connection refused"));
            g.add(result(2, "b", 0, "", "connection refused"));
            g.add(result(3, "c", 0, "", null));
            List<ResultGroups.Group> list = g.groups();
            Expect.equal(list.size(), 2, "two groups");
            Expect.equal(list.get(0).label(), "no answer", "rarest first");
            Expect.equal(list.get(1).label(), "connection refused", "the message names it");
        });

        Harness.test("only 200 groups are listed, and the rest are counted", () -> {
            ResultGroups g = new ResultGroups(ResultGroups.Rule.STATUS_LENGTH);
            for (int i = 1; i <= 300; i++) g.add(ok(i, "p" + i, "x".repeat(i)));
            Expect.equal(g.groups().size(), ResultGroups.MAX_GROUPS, "the cap");
            Expect.equal(g.hidden(), 100, "the others");
        });

        Harness.test("a new rule recounts the rows already seen", () -> {
            List<ResultsWindow.Result> all = new ArrayList<>();
            all.add(ok(1, "alpha", "hello alpha"));
            all.add(ok(2, "bravo-long", "hello bravo-long"));
            ResultGroups g = new ResultGroups(ResultGroups.Rule.STATUS_LENGTH);
            all.forEach(g::add);
            Expect.equal(g.groups().size(), 2, "split by length");
            g.rule(ResultGroups.Rule.STATUS_BODY, all);
            Expect.equal(g.groups().size(), 1, "one group once the payload is ignored");
            Expect.isTrue(g.matches(g.groups().get(0).key(), all.get(1)), "a row is matched by the group key");
        });
    }
}
