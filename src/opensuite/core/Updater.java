package opensuite.core;

import opensuite.spider.Cdp.JsonValue;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The release updater's own work, kept apart from the interface and from the
 * network so it can be tested without either.
 *
 * <p>Two rules shape everything here. Release information and files are read
 * only from this project's own GitHub repository, at addresses checked by
 * {@link #official(String)}. No downloaded file is handed to the caller until
 * its SHA-256 has been matched against the digest published with that release,
 * in the release's asset list and again in its {@code SHA256SUMS} file when one
 * is present. A file that fails either check is deleted, never installed.
 *
 * <p>The network is reached through {@link Http} so tests can supply bytes
 * without a connection. {@link #direct()} is the implementation used by the
 * application; it follows redirects only to hosts GitHub serves release files
 * from.
 */
public final class Updater {

    private Updater() {}

    /** The one repository updates may come from. */
    public static final String OWNER = "open-web-security", REPO = "open-suite";
    public static final String REPO_URL = "https://github.com/" + OWNER + "/" + REPO;
    /** Stable asks for the latest full release; Early Adopter reads the list, newest first. */
    static final String LATEST_API = "https://api.github.com/repos/" + OWNER + "/" + REPO + "/releases/latest";
    static final String LIST_API = "https://api.github.com/repos/" + OWNER + "/" + REPO + "/releases";

    /** The published file for each platform Open Suite ships for. */
    public static final String LINUX_X64 = "opensuite-x86_64.appimage";
    public static final String LINUX_ARM64 = "opensuite-aarch64.appimage";
    public static final String MAC_ARM64 = "opensuite-macos-arm64.dmg";
    public static final String MAC_X64 = "opensuite-macos-x64.dmg";
    public static final String WINDOWS_X64 = "opensuite-windows-x64.zip";
    public static final String SUMS = "SHA256SUMS";

    /** How release bytes are obtained. Injected so the checks need no network. */
    public interface Http {
        String get(String url) throws IOException;
        void download(String url, Path to) throws IOException;
    }

    /** One release asset: its fixed name, its address and GitHub's digest of it. */
    public record Asset(String name, String url, String digest) {}

    /** A release worth offering: its tag, whether it is a pre-release, and its files. */
    public record Release(String tag, boolean prerelease, List<Asset> assets) {
        public Asset asset(String name) {
            for (Asset a : assets) if (a.name.equals(name)) return a;
            return null;
        }
    }

    // ---- reading release metadata ------------------------------------------

    /** Parse the JSON returned by the releases API. Draft releases are ignored. */
    public static Release parseRelease(String json) {
        JsonValue root = JsonValue.parse(json);
        if (root == null || !root.isObject() || root.get("draft") != null && root.get("draft").asBoolean()) return null;
        String tag = text(root.get("tag_name"));
        if (tag == null || tag.isBlank()) return null;
        boolean pre = root.get("prerelease") != null && root.get("prerelease").asBoolean();
        java.util.ArrayList<Asset> assets = new java.util.ArrayList<>();
        JsonValue list = root.get("assets");
        if (list != null && list.isArray()) {
            for (JsonValue v : list.asArray()) {
                String name = text(v.get("name"));
                String url = text(v.get("browser_download_url"));
                String digest = text(v.get("digest"));
                if (name != null && url != null && official(url)) assets.add(new Asset(name, url, digest));
            }
        }
        return new Release(tag, pre, List.copyOf(assets));
    }

    /** Parse a list of releases and return the newest non-draft one. */
    public static Release parseList(String json) {
        JsonValue root = JsonValue.parse(json);
        if (root == null || !root.isArray()) return null;
        Release newest = null;
        for (JsonValue v : root.asArray()) {
            if (v == null || !v.isObject()) continue;
            Release r = parseRelease(v.toString());
            if (r != null && (newest == null || compare(r.tag(), newest.tag()) > 0)) newest = r;
        }
        return newest;
    }

    private static String text(JsonValue v) {
        return v == null || v.isNull() ? null : v.asString();
    }

    /** Fetch the release for the chosen channel. */
    public static Release latest(Http http, String channel) throws IOException {
        String url = "Early Adopter".equals(channel) ? LIST_API : LATEST_API;
        String body = http.get(url);
        return "Early Adopter".equals(channel) ? parseList(body) : parseRelease(body);
    }

    // ---- versions and assets ------------------------------------------------

    /**
     * Compare two build tags. Tags are UTC timestamps (YYYYMMDD-HHMMSS), so they
     * sort in time order as strings. An absent or {@code dev} tag is older than
     * any release. Returns a positive number when {@code a} is the newer one.
     */
    public static int compare(String a, String b) {
        String x = key(a), y = key(b);
        return x.compareTo(y);
    }

    private static String key(String tag) {
        if (tag == null || tag.isBlank() || "dev".equalsIgnoreCase(tag.trim())) return "";
        return tag.trim();
    }

    /** Whether {@code remote} is a release newer than the running build. */
    public static boolean newer(String remote, String running) {
        return compare(remote, running) > 0;
    }

    /**
     * The published file for this platform, or null where no build is shipped.
     * Both architectures of Linux and macOS are covered; Windows ships for x64.
     */
    public static String assetFor(String os, String arch) {
        String a = arch == null ? "" : arch.toLowerCase(Locale.ROOT);
        boolean arm = a.equals("aarch64") || a.equals("arm64");
        if (os != null && os.toLowerCase(Locale.ROOT).startsWith("mac")) return arm ? MAC_ARM64 : MAC_X64;
        if (os != null && os.toLowerCase(Locale.ROOT).startsWith("windows")) return arm ? null : WINDOWS_X64;
        return arm ? LINUX_ARM64 : LINUX_X64;
    }

    /** The asset for the machine this code is running on. */
    public static String localAsset() {
        String os = System.getProperty("os.name", "");
        String arch = System.getProperty("os.arch", "");
        return assetFor(os, arch);
    }

    // ---- where a release may be read from ----------------------------------

    /**
     * Whether an address belongs to this project's releases on GitHub. API
     * metadata and release files are the only bytes the updater will read, and
     * both must live under this one repository.
     */
    public static boolean official(String url) {
        try {
            URI u = URI.create(url);
            if (!"https".equalsIgnoreCase(u.getScheme())) return false;
            if (u.getUserInfo() != null || u.getFragment() != null) return false;
            String host = u.getHost();
            String path = u.getPath();
            if (host == null || path == null) return false;
            String repo = "/" + OWNER + "/" + REPO + "/";
            if ("api.github.com".equalsIgnoreCase(host)) return path.startsWith("/repos" + repo);
            return "github.com".equalsIgnoreCase(host) && path.startsWith(repo);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    // ---- checksums ----------------------------------------------------------

    /** The 64 hex digits in a GitHub asset digest such as {@code sha256:ab...}. */
    public static String hex(String digest) {
        if (digest == null) return null;
        String d = digest.trim().toLowerCase(Locale.ROOT);
        if (d.startsWith("sha256:")) d = d.substring(7);
        return d.matches("[0-9a-f]{64}") ? d : null;
    }

    /** SHA-256 of a file, as 64 lowercase hex digits. */
    public static String sha256(Path file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            try (InputStream in = Files.newInputStream(file)) {
                for (int n; (n = in.read(buf)) >= 0; ) md.update(buf, 0, n);
            }
            return hexOf(md.digest());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 is not available", e);
        }
    }

    private static String hexOf(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        return sb.toString();
    }

    /**
     * Parse the {@code SHA256SUMS} file published with a release: one
     * {@code <hex>  <name>} line per asset. Malformed lines and comments are
     * skipped rather than trusted.
     */
    public static Map<String, String> parseSums(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null) return out;
        for (String line : text.split("\\R")) {
            String s = line.strip();
            if (s.isEmpty() || s.startsWith("#")) continue;
            String[] parts = s.split("\\s+", 2);
            if (parts.length != 2) continue;
            String h = hex(parts[0]);
            if (h != null) out.put(parts[1].strip(), h);
        }
        return out;
    }

    /**
     * Download and verify the checksums file of a release, or return an empty
     * map when that release has none. The file's own digest is checked first.
     */
    public static Map<String, String> sums(Release r, Http http, Path dir) throws IOException {
        Asset a = r.asset(SUMS);
        if (a == null) return Map.of();
        Path file = downloadVerified(a, http, dir);
        return parseSums(Files.readString(file));
    }

    /**
     * Download one asset and match it against the digest in the release.
     * Returns the verified file. A bad digest deletes the file and throws; the
     * caller therefore never receives an unverified path.
     */
    public static Path downloadVerified(Asset asset, Http http, Path dir) throws IOException {
        String want = hex(asset.digest());
        if (want == null) throw new IOException("the release gives no SHA-256 for " + asset.name());
        if (!official(asset.url())) throw new IOException("the file is not hosted by this project's release: " + asset.url());
        Files.createDirectories(dir);
        Path to = dir.resolve(asset.name());
        http.download(asset.url(), to);
        String got = sha256(to);
        if (!want.equals(got)) {
            try { Files.deleteIfExists(to); } catch (IOException ignored) { }
            throw new IOException("SHA-256 mismatch for " + asset.name()
                    + ": expected " + want + ", downloaded " + got);
        }
        return to;
    }

    /**
     * Download, verify against both published places, and stage the file for
     * the installer. Cross-checking the sums file as well as the asset digest
     * means a single wrong entry in either place cannot pass.
     */
    public static Path stage(Release r, String name, Http http, Path dir) throws IOException {
        Asset a = r.asset(name);
        if (a == null) throw new IOException("the release has no " + name);
        Map<String, String> published = sums(r, http, dir);
        Path file = downloadVerified(a, http, dir);
        String inSums = published.get(name);
        if (inSums != null && !inSums.equals(hex(a.digest())))
            throw new IOException("the release disagrees with itself about " + name);
        return file;
    }

    /**
     * Put a verified file in place of the running one, atomically where the
     * filesystem allows it. Only ever call this with a path returned from
     * {@link #stage}. A copy of the old file is kept beside it, so a failed
     * start can be undone.
     */
    public static Path install(Path verified, Path target) throws IOException {
        Path backup = target.resolveSibling(target.getFileName() + ".old");
        if (Files.exists(target)) {
            Files.copy(target, backup, StandardCopyOption.REPLACE_EXISTING);
        }
        try {
            Files.move(verified, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(verified, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return backup;
    }

    // ---- network ------------------------------------------------------------

    /** The HTTP implementation used by the application. */
    public static Http direct() {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(20))
                .followRedirects(HttpClient.Redirect.NEVER)  // redirects are checked by host below
                .build();
        return new Http() {
            @Override public String get(String url) throws IOException {
                return new String(read(url, client), java.nio.charset.StandardCharsets.UTF_8);
            }
            @Override public void download(String url, Path to) throws IOException {
                Files.copy(new java.io.ByteArrayInputStream(read(url, client)), to,
                        StandardCopyOption.REPLACE_EXISTING);
            }
        };
    }

    /** Read a URL, following redirects only to hosts GitHub uses for releases. */
    private static byte[] read(String url, HttpClient client) throws IOException {
        String at = url;
        for (int hop = 0; hop < 5; hop++) {
            if (!official(at) && !cdn(at)) throw new IOException("refusing to read from " + at);
            HttpRequest req = HttpRequest.newBuilder(URI.create(at))
                    .timeout(Duration.ofMinutes(3))
                    .header("Accept", "application/octet-stream")
                    .header("User-Agent", "Open-Suite-Updater")
                    .GET().build();
            HttpResponse<byte[]> res;
            try {
                res = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted while reading " + at, e);
            }
            int status = res.statusCode();
            if (status >= 300 && status < 400) {
                String next = res.headers().firstValue("location").orElse("");
                if (next.isEmpty()) throw new IOException("redirect without a location: " + at);
                at = URI.create(at).resolve(next).toString();
                continue;
            }
            if (status != 200) throw new IOException("HTTP " + status + " reading " + at);
            return res.body();
        }
        throw new IOException("too many redirects reading " + url);
    }

    /** Hosts that GitHub redirects release downloads to. */
    private static boolean cdn(String url) {
        try {
            URI u = URI.create(url);
            if (!"https".equalsIgnoreCase(u.getScheme()) || u.getUserInfo() != null) return false;
            String h = u.getHost();
            return h != null && (h.equalsIgnoreCase("objects.githubusercontent.com")
                    || h.toLowerCase(Locale.ROOT).endsWith(".githubusercontent.com"));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
