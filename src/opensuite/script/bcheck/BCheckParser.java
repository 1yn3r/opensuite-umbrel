package opensuite.script.bcheck;

import opensuite.script.bcheck.BCheck.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Reads a BCheck file. The metadata is read line by line; the rest is cut into tokens and read
 * by recursive descent. Anything this runner cannot run yet is an error that says so, never a skip.
 */
final class BCheckParser {

    static final int MAX_SIZE = 64 * 1024, MAX_DEPTH = 16, MAX_REGEX = 1000;
    static final Set<String> FUNCTIONS = Set.of("to_lower", "to_upper", "regex_replace", "base64_encode", "base64_decode");
    private static final Set<String> NEEDS_ACTIVE = Set.of("send", "interactions", "generate_collaborator_address");
    private static final Set<String> PROPS = Set.of("name", "issue_name", "severity", "confidence", "detail", "remediation");
    private static final Set<String> SEVERITY = Set.of("info", "low", "medium", "high");
    private static final Set<String> CONFIDENCE = Set.of("certain", "firm", "tentative");
    private static final Pattern TOKEN = Pattern.compile(
            "\\s*(?:(#[^\\n]*)|\"([^\"\\\\\\n]*+(?:\\\\.[^\"\\\\\\n]*+)*+)\"|(\")|\\{([^{}\\s]*)\\}|([A-Za-z0-9_.\\-]+)|([:,()=+]))");
    private static final Pattern INTERPOLATED = Pattern.compile("\\{[A-Za-z_][A-Za-z0-9_.]*\\}");

    private static final Set<String> VARIABLES = Set.of("request.url", "request.url.host", "request.url.path", "request.url.query",
            "request.method", "request.headers", "request.body", "response.body", "response.headers", "response.status_code");

    private enum Kind { STR, VAR, WORD, PUNCT }
    private record Tok(Kind kind, String text, int line) {}

    /** Thrown to stop at the first error of the file. */
    private static final class Bad extends RuntimeException {
        Bad(int line, String message) { super("line " + line + ": " + message, null, false, false); }
    }

    private final List<Tok> toks = new ArrayList<>();
    private final Set<String> names = new java.util.HashSet<>();   // the define: values seen so far
    private int pos, depth;

    static BCheck.Parsed parse(String text) {
        if (text.length() > MAX_SIZE) return failed("line 1: the file is too large (over " + MAX_SIZE / 1024 + " KB)");
        try {
            return new BCheckParser().read(text);
        } catch (Bad e) {
            return failed(e.getMessage());
        } catch (StackOverflowError e) {
            return failed("line 1: nested too deeply");
        }
    }

    private static BCheck.Parsed failed(String error) { return new BCheck.Parsed(null, List.of(error)); }

    private BCheck.Parsed read(String text) {
        String[] lines = text.split("\r\n|\r|\n", -1);
        int split = lines.length;
        for (int i = 0; i < lines.length; i++) {
            if (lines[i].matches("\\s*(run\\s+for\\s+each|define|given)\\b.*")) { split = i; break; }
        }
        Map<String, String> meta = metadata(lines, split);
        tokenize(lines, split);
        for (Tok t : toks) {
            if (t.kind == Kind.WORD && NEEDS_ACTIVE.contains(t.text))
                throw new Bad(t.line, "needs the active runner (not built yet): `" + t.text + (t.text.equals("send") ? " request" : "") + "`");
        }
        if (peekWord("run")) throw new Bad(line(), "needs the active runner (not built yet): `run for each`");
        Map<String, Expr> defines = new LinkedHashMap<>();
        if (peekWord("define")) {
            pos++;
            expectPunct(":");
            while (pos + 1 < toks.size() && toks.get(pos).kind == Kind.WORD && !peekWord("given")) {
                String name = toks.get(pos++).text;
                expectPunct("=");
                defines.put(name, expr());
                names.add(name);
            }
        }
        if (!peekWord("given")) throw new Bad(line(), "expected `given response then`");
        pos++;
        StringBuilder scope = new StringBuilder();
        int at = line();
        while (pos < toks.size() && !peekWord("then") && !peekWord("if") && !peekWord("report")) scope.append(scope.isEmpty() ? "" : " ").append(toks.get(pos++).text);
        if (!peekWord("then")) throw new Bad(at, "expected `then` after `given " + scope + "`");
        if (!scope.toString().equals("response"))
            throw new Bad(at, "needs the active runner (not built yet): `given " + scope + "`");
        pos++;
        List<Stmt> body = statements();
        if (pos < toks.size()) throw new Bad(line(), "unexpected `" + toks.get(pos).text + "`");
        return new BCheck.Parsed(new BCheck(meta, defines, body), List.of());
    }

    private static Map<String, String> metadata(String[] lines, int end) {
        Map<String, String> meta = new LinkedHashMap<>();
        for (int i = 0; i < end; i++) {
            String s = lines[i].strip();
            int c = s.indexOf(':');
            if (s.isEmpty() || s.startsWith("#") || s.equals("metadata:") || c < 1) continue;
            String v = s.substring(c + 1).strip();
            if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"") && v.indexOf('"', 1) == v.length() - 1) v = v.substring(1, v.length() - 1);
            meta.put(s.substring(0, c).strip(), v);
        }
        return meta;
    }

    private void tokenize(String[] lines, int from) {
        for (int i = from; i < lines.length; i++) {
            String line = lines[i];
            var m = TOKEN.matcher(line);
            int at = 0;
            while (true) {
                while (at < line.length() && Character.isWhitespace(line.charAt(at))) at++;
                if (at >= line.length()) break;
                if (!m.region(at, line.length()).lookingAt()) throw new Bad(i + 1, "unexpected `" + line.charAt(at) + "`");
                at = m.end();
                if (m.group(1) != null) continue;
                if (m.group(3) != null) throw new Bad(i + 1, "the string is not closed");
                if (m.group(2) != null) toks.add(new Tok(Kind.STR, unescape(m.group(2)), i + 1));
                else if (m.group(4) != null) toks.add(new Tok(Kind.VAR, m.group(4), i + 1));
                else if (m.group(5) != null) toks.add(new Tok(Kind.WORD, m.group(5), i + 1));
                else toks.add(new Tok(Kind.PUNCT, m.group(6), i + 1));
            }
        }
    }

    private static String unescape(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\' || i + 1 == s.length()) { out.append(c); continue; }
            char n = s.charAt(++i);
            switch (n) {
                case 'n' -> out.append('\n');
                case 't' -> out.append('\t');
                case 'r' -> out.append('\r');
                case '"', '\\' -> out.append(n);
                default -> out.append('\\').append(n);   // \d and the like stay as written, for a regular expression
            }
        }
        return out.toString();
    }

    // ---- statements

    private List<Stmt> statements() {
        if (++depth > MAX_DEPTH) throw new Bad(line(), "nested too deeply (over " + MAX_DEPTH + " levels)");
        List<Stmt> out = new ArrayList<>();
        while (pos < toks.size() && !peekWord("end") && !peekWord("else")) {
            if (peekWord("if")) out.add(ifStmt());
            else if (peekWord("report")) out.add(report());
            else throw new Bad(line(), "expected `if` or `report issue`, found `" + toks.get(pos).text + "`");
        }
        depth--;
        return out;
    }

    private Stmt ifStmt() {
        List<Cond> conds = new ArrayList<>();
        List<List<Stmt>> bodies = new ArrayList<>();
        List<Stmt> otherwise = List.of();
        pos++;
        while (true) {
            conds.add(cond());
            word("then");
            bodies.add(statements());
            if (!peekWord("else")) break;
            int elseLine = toks.get(pos++).line;
            if (peekWord("if") && toks.get(pos).line == elseLine) { pos++; continue; }
            if (peekWord("then")) pos++;
            otherwise = statements();
            break;
        }
        if (!peekWord("end")) throw new Bad(line(), "the `if` is not closed: expected `end if`");
        pos++;
        word("if");
        return new If(conds, bodies, otherwise);
    }

    private Stmt report() {
        pos++;
        word("issue");
        boolean more = false;
        if (peekWord("and")) { pos++; word("continue"); more = true; }
        if (peekPunct(":")) pos++;
        Map<String, Expr> props = new LinkedHashMap<>();
        while (pos + 1 < toks.size() && toks.get(pos).kind == Kind.WORD && PROPS.contains(toks.get(pos).text)
                && toks.get(pos + 1).text.equals(":")) {
            Tok key = toks.get(pos);
            pos += 2;
            Expr value = expr();
            if (value instanceof Str s) {
                if (key.text.equals("severity") && !SEVERITY.contains(s.text()))
                    throw new Bad(key.line, "severity must be info, low, medium or high");
                if (key.text.equals("confidence") && !CONFIDENCE.contains(s.text()))
                    throw new Bad(key.line, "confidence must be certain, firm or tentative");
            }
            props.put(key.text.equals("issue_name") ? "name" : key.text, value);
        }
        return new Report(props, more);
    }

    // ---- conditions

    private Cond cond() {
        Cond c = andCond();
        while (peekWord("or")) { pos++; c = new Or(c, andCond()); }
        return c;
    }

    private Cond andCond() {
        Cond c = unary();
        while (peekWord("and")) { pos++; c = new And(c, unary()); }
        return c;
    }

    private Cond unary() {
        if (peekWord("not") && pos + 1 < toks.size() && toks.get(pos + 1).text.equals("(")) {
            pos += 2;
            Cond c = cond();
            expectPunct(")");
            return new Not(c);
        }
        if (peekPunct("(")) {
            pos++;
            Cond c = cond();
            expectPunct(")");
            return c;
        }
        Expr left = expr();
        int at = line();
        if (pos >= toks.size() || toks.get(pos).kind != Kind.WORD) throw new Bad(at, "expected `matches`, `in`, `is` or `differs from`");
        Tok t = toks.get(pos++);
        Op op = switch (t.text) {
            case "matches" -> Op.MATCHES;
            case "in" -> Op.IN;
            case "is" -> Op.IS;
            case "differs" -> { word("from"); yield Op.DIFFERS; }
            default -> throw new Bad(t.line, "expected `matches`, `in`, `is` or `differs from`, found `" + t.text + "`");
        };
        Expr right = expr();
        if (op == Op.MATCHES && right instanceof Str s && !INTERPOLATED.matcher(s.text()).find()) checkRegex(s.text(), t.line);
        return new Cmp(op, left, right);
    }

    private static void checkRegex(String regex, int line) {
        if (regex.length() > MAX_REGEX) throw new Bad(line, "the regular expression is too long (over " + MAX_REGEX + " characters)");
        try { Pattern.compile(regex); }
        catch (PatternSyntaxException e) { throw new Bad(line, "not a regular expression: " + e.getDescription()); }
    }

    // ---- values

    private Expr expr() {
        Expr e = primary();
        while (peekPunct("+")) { pos++; e = new Call("concat", List.of(e, primary())); }
        return e;
    }

    private Expr primary() {
        if (pos >= toks.size()) throw new Bad(toks.isEmpty() ? 1 : toks.get(toks.size() - 1).line, "a value is missing");
        Tok t = toks.get(pos++);
        switch (t.kind) {
            case STR:
                var holes = INTERPOLATED.matcher(t.text);
                while (holes.find()) variable(holes.group().substring(1, holes.group().length() - 1), t.line);
                return new Str(t.text);
            case VAR:
                variable(t.text, t.line);
                return new Var(t.text);
            case WORD:
                if (peekPunct("(")) {
                    if (!FUNCTIONS.contains(t.text)) throw new Bad(t.line, "unknown function `" + t.text + "`");
                    pos++;
                    List<Expr> args = new ArrayList<>();
                    while (!peekPunct(")")) {
                        args.add(expr());
                        if (peekPunct(",")) pos++; else break;
                    }
                    expectPunct(")");
                    return new Call(t.text, args);
                }
                return new Str(t.text);   // a bare word, such as the severity
            default: throw new Bad(t.line, "a value is expected, found `" + t.text + "`");
        }
    }

    /** A variable is a define: value seen before this point, or one of the request and response parts. */
    private void variable(String path, int line) {
        if (!names.contains(path) && !VARIABLES.contains(path.replaceFirst("^(latest|base)\\.", "")))
            throw new Bad(line, "unknown variable `{" + path + "}`");
    }

    // ---- token helpers

    private int line() { return pos < toks.size() ? toks.get(pos).line : toks.isEmpty() ? 1 : toks.get(toks.size() - 1).line; }
    private boolean peekWord(String w) { return pos < toks.size() && toks.get(pos).kind == Kind.WORD && toks.get(pos).text.equals(w); }
    private boolean peekPunct(String p) { return pos < toks.size() && toks.get(pos).kind == Kind.PUNCT && toks.get(pos).text.equals(p); }
    private void word(String w) { if (!peekWord(w)) throw new Bad(line(), "expected `" + w + "`"); pos++; }
    private void expectPunct(String p) { if (!peekPunct(p)) throw new Bad(line(), "expected `" + p + "`"); pos++; }
}
