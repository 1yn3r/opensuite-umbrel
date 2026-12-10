package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/** The update check and staging service that the settings page shows. */
public final class UpdateServiceTest {

    private static String sha(String s) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (byte x : d) b.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
            return b.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private static final class Net implements Updater.Http {
        final String body;
        Net(String body) { this.body = body; }
        @Override public String get(String url) throws IOException { return body; }
        @Override public void download(String url, Path to) throws IOException { throw new IOException("not used"); }
    }

    private static String release(String tag) {
        String asset = Updater.assetFor(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
        if (asset == null) asset = Updater.WINDOWS_X64;
        String url = "https://github.com/open-web-security/open-suite/releases/download/" + tag + "/" + asset;
        return "{\"tag_name\":\"" + tag + "\",\"draft\":false,\"prerelease\":false,\"assets\":[{\"name\":\""
                + asset + "\",\"browser_download_url\":\"" + url + "\",\"digest\":\"sha256:" + sha("x") + "\"}]}";
    }

    public void run() {
        Harness.suite("update service");

        Harness.test("a check reports a newer release for this platform", () -> {
            UpdateService.Check c = UpdateService.check(new Net(release("20990101-000000")), "Stable", "20261203-190612");
            Expect.isTrue(c.newer(), "a future build is newer");
            Expect.notNull(c.asset(), "there is a build for this machine");
            Expect.isTrue(c.message().contains("20990101-000000"), "the version is named in the message");
        });

        Harness.test("a check reports an up to date build", () -> {
            UpdateService.Check c = UpdateService.check(new Net(release("20261203-190612")), "Stable", "20261210-051322");
            Expect.isFalse(c.newer(), "an older build is not new");
            Expect.isTrue(c.message().contains("up to date"), "the message says so");
        });

        Harness.test("a failed API read is reported, not thrown", () -> {
            Updater.Http broken = new Updater.Http() {
                @Override public String get(String url) throws IOException { throw new IOException("offline"); }
                @Override public void download(String url, Path to) { }
            };
            UpdateService.Check c = UpdateService.check(broken, "Stable", "20261210-051322");
            Expect.isFalse(c.newer(), "nothing is newer when the check failed");
            Expect.isTrue(c.message().contains("offline"), "the reason is shown");
        });

        Harness.test("preparing without a check is refused", () -> {
            try {
                UpdateService.prepare(new Net(""), new UpdateService.Check(null, null, false, ""));
                Expect.isTrue(false, "no check, no preparation");
            } catch (IOException expected) {
                Expect.isTrue(expected.getMessage().contains("no update"), "the failure explains why");
            }
        });
    }
}
