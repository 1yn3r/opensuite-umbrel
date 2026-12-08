package opensuite.intruder;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Attack answers counted into groups by a rule, so the few that differ stand out.
 * Counts are kept as results arrive; changing the rule counts the rows again.
 */
final class ResultGroups {

    /** The most groups listed; the rest are only counted. */
    static final int MAX_GROUPS = 200;

    /** What makes two answers "the same". A new rule is a new constant. */
    enum Rule {
        STATUS_LENGTH("Status and length") {
            @Override String key(ResultsWindow.Result r) {
                return failure(r) != null ? failure(r) : r.status() + "|" + r.length();
            }
            @Override String label(ResultsWindow.Result r) {
                return failure(r) != null ? failure(r) : r.status() + ", " + r.length() + " bytes";
            }
        },
        STATUS_BODY("Status and body, ignoring the payload") {
            @Override String key(ResultsWindow.Result r) {
                if (failure(r) != null) return failure(r);
                String body = r.response().bodyText();
                String p = r.payload();
                if (p != null && !p.isEmpty()) body = body.replace(p, "");
                return r.status() + "|" + digest(body);
            }
            @Override String label(ResultsWindow.Result r) {
                return failure(r) != null ? failure(r) : r.status() + ", same body";
            }
        };

        private final String title;
        Rule(String title) { this.title = title; }
        String title() { return title; }
        @Override public String toString() { return title; }
        abstract String key(ResultsWindow.Result r);
        abstract String label(ResultsWindow.Result r);

        /** The error message, "no answer" for a request with neither answer nor message, or null for an answer. */
        static String failure(ResultsWindow.Result r) {
            if (r.response() != null) return null;
            return r.error() == null || r.error().isEmpty() ? "no answer" : r.error();
        }

        private static String digest(String s) {
            try {
                byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 8; i++) sb.append(String.format("%02x", d[i]));
                return sb.toString();
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** One group: how many answers, and the first of them as an example. */
    record Group(String key, String label, int count, ResultsWindow.Result example) { }

    private static final class Tally {
        final String label;
        final ResultsWindow.Result example;
        int count;
        Tally(String label, ResultsWindow.Result example) { this.label = label; this.example = example; }
    }

    private Rule rule;
    private final Map<String, Tally> tallies = new LinkedHashMap<>();

    ResultGroups(Rule rule) { this.rule = rule; }

    Rule rule() { return rule; }

    void add(ResultsWindow.Result r) {
        tallies.computeIfAbsent(rule.key(r), k -> new Tally(rule.label(r), r)).count++;
    }

    /** Use another rule and count {@code all} again. */
    void rule(Rule next, List<ResultsWindow.Result> all) {
        rule = next;
        tallies.clear();
        for (ResultsWindow.Result r : all) add(r);
    }

    /** The groups, the rarest first and equal counts in the order first seen; at most {@link #MAX_GROUPS}. */
    List<Group> groups() {
        List<Group> all = new ArrayList<>();
        for (Map.Entry<String, Tally> e : tallies.entrySet())
            all.add(new Group(e.getKey(), e.getValue().label, e.getValue().count, e.getValue().example));
        all.sort((a, b) -> Integer.compare(a.count(), b.count()));   // stable: ties keep the order first seen
        return all.size() > MAX_GROUPS ? new ArrayList<>(all.subList(0, MAX_GROUPS)) : all;
    }

    /** How many groups are left out of {@link #groups()}. */
    int hidden() { return Math.max(0, tallies.size() - MAX_GROUPS); }

    /** Whether the result belongs to the group with this key under the current rule. */
    boolean matches(String key, ResultsWindow.Result r) { return rule.key(r).equals(key); }
}
