package opensuite.script.bcheck;

import java.util.List;
import java.util.Map;

/**
 * A scan check written in the BCheck language: the metadata, the {@code define:} values and the
 * statements under {@code given response then}. Parsed once by {@link #parse}, run by {@link BCheckRun}.
 */
public record BCheck(Map<String, String> meta, Map<String, Expr> defines, List<Stmt> body) {

    /** A parsed file, or the errors ("line N: message") that say why it is not one. */
    public record Parsed(BCheck check, List<String> errors) {}

    public static Parsed parse(String text) { return BCheckParser.parse(text); }

    // A value: text (with {variables} filled in when it runs), a variable, or a function of values.
    public sealed interface Expr permits Str, Var, Call {}
    public record Str(String text) implements Expr {}
    public record Var(String path) implements Expr {}
    public record Call(String fn, List<Expr> args) implements Expr {}

    /** A test: two values compared by {@code matches}, {@code in}, {@code is} or {@code differs from}; or and, or, not. */
    public sealed interface Cond permits Cmp, And, Or, Not {}
    public enum Op { MATCHES, IN, IS, DIFFERS }
    public record Cmp(Op op, Expr left, Expr right) implements Cond {}
    public record And(Cond left, Cond right) implements Cond {}
    public record Or(Cond left, Cond right) implements Cond {}
    public record Not(Cond cond) implements Cond {}

    /** What a check does: choose by tests, or report an issue (and stop, unless it says {@code and continue}). */
    public sealed interface Stmt permits If, Report {}
    public record If(List<Cond> conds, List<List<Stmt>> bodies, List<Stmt> otherwise) implements Stmt {}
    public record Report(Map<String, Expr> props, boolean andContinue) implements Stmt {}
}
