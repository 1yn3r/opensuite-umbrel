package opensuite.core;

import java.io.IOException;
import java.nio.file.Path;

/**
 * The updater as the application uses it: find the newest release for the
 * channel, decide whether it is newer than the running build, and prepare a
 * verified file for the installer.
 *
 * <p>This is a thin layer over {@link Updater} so the checks a user sees can be
 * exercised in a test with an injected {@link Updater.Http}. Nothing here
 * replaces a running program: a successful {@link #prepare} leaves a verified
 * file under {@code ~/.opensuite/updates/} for an installer or restart to pick
 * up. The checksum gate lives entirely in {@link Updater#stage}.
 */
public final class UpdateService {

    private UpdateService() {}

    /** Where verified downloads are kept until an installer takes them. */
    public static Path stagingDir() {
        return Path.of(System.getProperty("user.home"), ".opensuite", "updates");
    }

    /** The result of a check, ready to show in the interface. */
    public record Check(Updater.Release release, String asset, boolean newer, String message) {}

    /**
     * Ask the release API for the channel and compare it with the running
     * build. A failure to reach the API is returned as a message, never thrown,
     * so a check cannot break the settings page.
     */
    public static Check check(Updater.Http http, String channel, String running) {
        try {
            Updater.Release r = Updater.latest(http, channel);
            if (r == null) return new Check(null, null, false, "No release was published yet.");
            String name = Updater.assetFor(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
            boolean has = name != null && r.asset(name) != null;
            boolean newer = Updater.newer(r.tag(), running);
            String message;
            if (!has) message = "Release " + r.tag() + " has no build for this computer.";
            else if (newer) message = "Version " + r.tag() + " is available (you have " + running + ").";
            else message = "You are up to date (" + running + ").";
            return new Check(r, has ? name : null, newer, message);
        } catch (IOException e) {
            return new Check(null, null, false, "Could not check for updates: " + e.getMessage());
        }
    }

    /**
     * Download and verify the chosen asset into the staging directory. Returns
     * the verified file. If the published file and the release's checksums
     * disagree, nothing is written that the caller may install.
     */
    public static Path prepare(Updater.Http http, Check check) throws IOException {
        if (check == null || check.release() == null || check.asset() == null)
            throw new IOException("There is no update prepared for this computer.");
        return Updater.stage(check.release(), check.asset(), http, stagingDir().resolve(check.release().tag()));
    }
}
