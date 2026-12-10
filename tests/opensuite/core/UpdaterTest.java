package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Map;

/** The release updater: where files may come from, how versions sort and how checksums gate a download. */
public final class UpdaterTest {

    private static Path temp(String name) {
        try { return Files.createTempDirectory(name); } catch (IOException e) { throw new java.io.UncheckedIOException(e); }
    }

    private static String sha(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (byte x : d) b.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
            return b.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** A fake network: a set of URL to bytes, plus a record of what was read. */
    private static final class Net implements Updater.Http {
        final Map<String, byte[]> data;
        final java.util.List<String> reads = new java.util.ArrayList<>();
        Net(Map<String, byte[]> data) { this.data = data; }
        @Override public String get(String url) throws IOException {
            reads.add(url);
            byte[] b = data.get(url);
            if (b == null) throw new IOException("no test data for " + url);
            return new String(b, StandardCharsets.UTF_8);
        }
        @Override public void download(String url, Path to) throws IOException {
            reads.add(url);
            byte[] b = data.get(url);
            if (b == null) throw new IOException("no test data for " + url);
            Files.write(to, b);
        }
    }

    private static String releaseJson(String tag, boolean pre, String[][] assets) {
        StringBuilder b = new StringBuilder();
        b.append("{\"tag_name\":\"").append(tag).append("\",\"prerelease\":").append(pre)
         .append(",\"draft\":false,\"assets\":[");
        for (int i = 0; i < assets.length; i++) {
            if (i > 0) b.append(',');
            b.append("{\"name\":\"").append(assets[i][0]).append("\",")
             .append("\"browser_download_url\":\"").append(assets[i][1]).append("\",")
             .append("\"digest\":\"").append(assets[i][2]).append("\"}");
        }
        return b.append("]}").toString();
    }

    public void run() {
        Harness.suite("release updater");

        Harness.test("only this project's GitHub release addresses are trusted", () -> {
            Expect.isTrue(Updater.official(Updater.LATEST_API), "the API endpoint");
            Expect.isTrue(Updater.official("https://github.com/open-web-security/open-suite/releases/download/20261210-051322/opensuite-x86_64.appimage"), "a release file");
            Expect.isTrue(Updater.official("https://github.com/open-web-security/open-suite/releases/latest"), "the releases page");
            Expect.isFalse(Updater.official("https://github.com/someone-else/open-suite/releases/latest"), "another owner");
            Expect.isFalse(Updater.official("https://github.com/open-web-security/other-project/releases/latest"), "another project");
            Expect.isFalse(Updater.official("http://github.com/open-web-security/open-suite/releases/latest"), "plain HTTP");
            Expect.isFalse(Updater.official("https://evil.example/open-web-security/open-suite/releases/latest"), "another host");
            Expect.isFalse(Updater.official("https://github.com@evil.example/open-web-security/open-suite/releases/latest"), "a userinfo trick");
            Expect.isFalse(Updater.official("not a url"), "garbage");
        });

        Harness.test("each platform is offered the file that is built for it", () -> {
            Expect.equal(Updater.LINUX_X64, Updater.assetFor("Linux", "amd64"), "Linux x64");
            Expect.equal(Updater.LINUX_X64, Updater.assetFor("Linux", "x86_64"), "Linux x86_64");
            Expect.equal(Updater.LINUX_ARM64, Updater.assetFor("Linux", "aarch64"), "Linux ARM64");
            Expect.equal(Updater.MAC_ARM64, Updater.assetFor("Mac OS X", "aarch64"), "macOS Apple Silicon");
            Expect.equal(Updater.MAC_X64, Updater.assetFor("Mac OS X", "x86_64"), "macOS Intel");
            Expect.equal(Updater.WINDOWS_X64, Updater.assetFor("Windows 11", "amd64"), "Windows x64");
            Expect.isNull(Updater.assetFor("Windows 11", "aarch64"), "no Windows ARM build is shipped");
        });

        Harness.test("build timestamps sort in time order, and dev is older than all", () -> {
            Expect.isTrue(Updater.newer("20261210-051322", "20261203-190612"), "a later build");
            Expect.isFalse(Updater.newer("20261203-190612", "20261210-051322"), "an earlier build");
            Expect.isFalse(Updater.newer("20261210-051322", "20261210-051322"), "the same build");
            Expect.isTrue(Updater.newer("20261210-051322", "dev"), "a release is newer than dev");
            Expect.isFalse(Updater.newer("dev", "20261210-051322"), "dev is not newer than a release");
            Expect.isTrue(Updater.compare("20261210-051322", null) > 0, "a release is newer than no version");
        });

        Harness.test("release JSON is read, and foreign asset addresses are dropped", () -> {
            String json = releaseJson("20261210-051322", false, new String[][]{
                    {"opensuite-x86_64.appimage", "https://github.com/open-web-security/open-suite/releases/download/20261210-051322/opensuite-x86_64.appimage", "sha256:" + sha("linux")},
                    {"bad.zip", "https://evil.example/bad.zip", "sha256:" + sha("bad")}
            });
            Updater.Release r = Updater.parseRelease(json);
            Expect.notNull(r, "a release was parsed");
            Expect.equal("20261210-051322", r.tag(), "the tag");
            Expect.isFalse(r.prerelease(), "not a pre-release");
            Expect.isTrue(r.asset(Updater.LINUX_X64) != null, "the real asset is kept");
            Expect.isNull(r.asset("bad.zip"), "the asset off another host is dropped");
            Expect.isNull(Updater.parseRelease("{\"draft\":true,\"tag_name\":\"x\"}"), "drafts are ignored");
        });

        Harness.test("a list of releases yields the newest, pre-releases included", () -> {
            String a = releaseJson("20261203-190612", false, new String[][]{});
            String b = releaseJson("20261210-051322", true, new String[][]{});
            Updater.Release r = Updater.parseList("[" + a + "," + b + "]");
            Expect.notNull(r, "a release was found");
            Expect.equal("20261210-051322", r.tag(), "the newer, pre-release build");
            Expect.isTrue(r.prerelease(), "the channel is preserved");
        });

        Harness.test("SHA256SUMS lines are read strictly", () -> {
            String sums = "# a comment\n" + sha("one") + "  opensuite-x86_64.appimage\n"
                    + sha("two") + "  opensuite-windows-x64.zip\n" + "not a sum\n";
            Map<String, String> m = Updater.parseSums(sums);
            Expect.equal(sha("one"), m.get(Updater.LINUX_X64), "the first file");
            Expect.equal(sha("two"), m.get(Updater.WINDOWS_X64), "the second file");
            Expect.equal(2, m.size(), "the malformed line and comment were skipped");
            Expect.equal(sha("one"), Updater.hex("SHA256:" + sha("one").toUpperCase()), "a digest with a prefix and capitals");
            Expect.isNull(Updater.hex("not-a-digest"), "a bad digest is not accepted");
        });

        Harness.test("a verified download is returned, a bad one is deleted", () -> {
            Path dir = temp("ot-updater");
            byte[] bytes = "the release file".getBytes(StandardCharsets.UTF_8);
            String url = "https://github.com/open-web-security/open-suite/releases/download/20261210-051322/opensuite-x86_64.appimage";
            Net good = new Net(Map.of(url, bytes));
            Updater.Asset a = new Updater.Asset(Updater.LINUX_X64, url, "sha256:" + sha("the release file"));
            try {
                Path got = Updater.downloadVerified(a, good, dir);
                Expect.isTrue(Files.exists(got) && java.util.Arrays.equals(bytes, Files.readAllBytes(got)), "the file was verified and kept");
                Expect.equal(1, good.reads.size(), "only the release address was read");

                Net bad = new Net(Map.of(url, "tampered".getBytes(StandardCharsets.UTF_8)));
                try {
                    Updater.downloadVerified(a, bad, dir);
                    Expect.isTrue(false, "a mismatch must fail");
                } catch (IOException expected) {
                    Expect.isTrue(expected.getMessage().contains("mismatch"), "the failure names the mismatch");
                    Expect.isFalse(Files.exists(dir.resolve(Updater.LINUX_X64)), "the bad file was deleted");
                }
            } catch (IOException e) { throw new java.io.UncheckedIOException(e); }
        });

        Harness.test("a file with no published digest is never downloaded", () -> {
            Path dir = temp("ot-updater");
            String url = "https://github.com/open-web-security/open-suite/releases/download/20261210-051322/x.zip";
            Net net = new Net(Map.of(url, "x".getBytes(StandardCharsets.UTF_8)));
            try {
                Updater.downloadVerified(new Updater.Asset("x.zip", url, null), net, dir);
                Expect.isTrue(false, "no digest must fail");
            } catch (IOException expected) {
                Expect.isTrue(net.reads.isEmpty(), "nothing was read at all");
            }
        });

        Harness.test("staging checks the asset digest against the published sums file", () -> {
            Path dir = temp("ot-updater");
            String base = "https://github.com/open-web-security/open-suite/releases/download/20261210-051322/";
            String fileUrl = base + Updater.LINUX_X64;
            String sumsUrl = base + Updater.SUMS;
            String sumsBody = sha("app") + "  " + Updater.LINUX_X64 + "\n";
            String[][] assets = {
                    {Updater.SUMS, sumsUrl, "sha256:" + sha(sumsBody)},
                    {Updater.LINUX_X64, fileUrl, "sha256:" + sha("app")}
            };
            Updater.Release r = Updater.parseRelease(releaseJson("20261210-051322", false, assets));

            Net agrees = new Net(Map.of(
                    sumsUrl, sumsBody.getBytes(StandardCharsets.UTF_8),
                    fileUrl, "app".getBytes(StandardCharsets.UTF_8)));
            try {
                Path staged = Updater.stage(r, Updater.LINUX_X64, agrees, dir);
                Expect.isTrue(Files.exists(staged), "the file was staged when both places agree");
                Expect.isTrue(agrees.reads.contains(sumsUrl), "the checksums file was read too");
            } catch (IOException e) { throw new java.io.UncheckedIOException(e); }

            String wrongSumsBody = sha("other") + "  " + Updater.LINUX_X64 + "\n";
            String[][] wrongAssets = {
                    {Updater.SUMS, sumsUrl, "sha256:" + sha(wrongSumsBody)},
                    {Updater.LINUX_X64, fileUrl, "sha256:" + sha("app")}
            };
            Updater.Release rWrong = Updater.parseRelease(releaseJson("20261210-051322", false, wrongAssets));
            Net disagrees = new Net(Map.of(
                    sumsUrl, wrongSumsBody.getBytes(StandardCharsets.UTF_8),
                    fileUrl, "app".getBytes(StandardCharsets.UTF_8)));
            try {
                Updater.stage(rWrong, Updater.LINUX_X64, disagrees, dir);
                Expect.isTrue(false, "a disagreement must fail");
            } catch (IOException expected) {
                Expect.isTrue(expected.getMessage().contains("disagrees"), "the failure names the disagreement");
            }
        });

        Harness.test("installing a verified file keeps the old one as a backup", () -> {
            Path dir = temp("ot-install");
            try {
                Path target = dir.resolve("opensuite.app");
                Files.writeString(target, "old build");
                Path verified = dir.resolve("verified-new");
                Files.writeString(verified, "new build");
                Path backup = Updater.install(verified, target);
                Expect.equal("new build", Files.readString(target), "the new file is in place");
                Expect.equal("old build", Files.readString(backup), "the old file is kept beside it");
                Expect.isFalse(Files.exists(verified), "the staged file was moved, not copied");
            } catch (IOException e) { throw new java.io.UncheckedIOException(e); }
        });

        Harness.test("the latest release is fetched from the official API only", () -> {
            Net net = new Net(Map.of(Updater.LATEST_API,
                    releaseJson("20261210-051322", false, new String[][]{}).getBytes(StandardCharsets.UTF_8)));
            try {
                Updater.Release r = Updater.latest(net, "Stable");
                Expect.equal("20261210-051322", r.tag(), "the release from the API");
                Expect.equal(Updater.LATEST_API, net.reads.get(0), "the address used");
            } catch (IOException e) { throw new java.io.UncheckedIOException(e); }
        });
    }
}
