package opensuite.script;

import java.util.List;

import opensuite.script.bcheck.BCheck;
import opensuite.script.bcheck.BCheckRun;

/**
 * Which language a scan check is written in, and how it is compiled: a file named {@code *.bcheck} (or one
 * that opens with {@code metadata:}) is a BCheck, anything else is Java.
 */
public final class CheckLanguage {

    public static final String EXTENSION = ".bcheck";

    private CheckLanguage() {}

    public static boolean isBCheck(String name, String source) {
        return name.endsWith(EXTENSION) || source.stripLeading().startsWith("metadata:");
    }

    /** The compiled check for a library script of this name. */
    public static Compiled<CheckFn> compile(ScriptCompiler java, String name, String source) {
        if (!isBCheck(name, source)) return java.compileCheck(source);
        BCheck.Parsed p = BCheck.parse(source);
        if (!p.errors().isEmpty()) return new Compiled<>(null, name, p.errors());
        return new Compiled<>((message, utilities) -> BCheckRun.run(p.check(), message), name, List.of());
    }
}
