package opensuite.burp;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;

import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.SwingWorker;
import java.awt.Component;
import java.io.File;
import java.nio.file.Path;

/**
 * Imports a Burp Suite project's Proxy history into Open Suite's history.
 *
 * <p>Messages are recorded with the tool name {@code burp} so an import stays
 * distinguishable from traffic this suite captured itself. The exchange bytes
 * are stored exactly as Burp wrote them: no re-serialising, so a malformed
 * request in the original stays malformed here.
 *
 * <p>The host, port and TLS flag come from the service Burp stored with each
 * item. Only when an item carries no readable service does the Host header
 * stand in, and then the scheme can only be inferred from the port.
 */
public final class BurpImport {

    /** History label these entries carry. */
    public static final String TOOL = "burp";

    private BurpImport() {}

    /** Pick a project file and import it, reporting the outcome. */
    public static void dialog(SuiteContext ctx, Component parent) {
        JFileChooser fc = new opensuite.ui.FileChooser();
        fc.setDialogTitle("import a Burp project");
        fc.setFileSelectionMode(JFileChooser.FILES_ONLY);
        if (fc.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) return;

        File chosen = fc.getSelectedFile();
        if (chosen == null) return;
        importFile(ctx, parent, chosen);
    }

    /**
     * Import {@code file} on a worker thread and report the outcome. Also the
     * path a {@code .burp} named on the command line takes, so the file can be
     * opened by handing it to the app rather than only through the menu.
     */
    public static void importFile(SuiteContext ctx, Component parent, File file) {
        new SwingWorker<Integer, Void>() {
            private BurpProjectReader.Info info;

            @Override protected Integer doInBackground() throws Exception {
                info = readInfo(file.toPath());
                return importProxy(file.toPath(), ctx);
            }

            @Override protected void done() {
                try {
                    int count = get();
                    JOptionPane.showMessageDialog(parent,
                            "Imported " + count + " request/response pairs from "
                                    + file.getName() + ".\n\n"
                                    + "Burp project schema " + info.schemaCurrent()
                                    + ", name \"" + info.projectName() + "\".\n"
                                    + "They are in the history under \"" + TOOL + "\".",
                            "Burp project imported", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception e) {
                    Throwable cause = e.getCause() == null ? e : e.getCause();
                    JOptionPane.showMessageDialog(parent,
                            "Could not import " + file.getName() + ".\n\n" + cause.getMessage(),
                            "Burp project not imported", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private static BurpProjectReader.Info readInfo(Path file) throws Exception {
        try (BurpProjectReader reader = BurpProjectReader.open(file)) {
            return reader.info();
        }
    }

    /**
     * Record every Proxy history exchange in the project. Returns how many
     * entries were added; items Burp never sent (a request with no stored
     * request bytes) are skipped rather than imported as empty requests.
     *
     * <p>Streamed rather than collected first: a large engagement holds more
     * message bytes than the heap would take all at once, and the store already
     * offloads bodies as they arrive.
     */
    public static int importProxy(Path file, SuiteContext ctx) throws Exception {
        int[] added = {0};
        try (BurpProjectReader reader = BurpProjectReader.open(file)) {
            reader.stream(exchange -> {
                HttpMessage request = new HttpMessage(exchange.request());
                HttpService service = serviceOf(exchange, request);
                LogEntry entry = ctx.record(TOOL, service, request);
                if (exchange.response().length > 0) {
                    entry.setResponse(new HttpMessage(exchange.response()));
                }
                added[0]++;
            });
        }
        return added[0];
    }

    /**
     * The service Burp recorded for the exchange; the Host header only when the
     * item had none. Reading it rather than deriving it keeps an https exchange
     * on a non-443 port (8443, say) marked as https.
     */
    public static HttpService serviceOf(BurpProjectReader.Exchange exchange, HttpMessage request) {
        BurpProjectReader.Service svc = exchange.service();
        if (svc != null) return new HttpService(svc.host(), svc.port(), svc.secure());
        return serviceFromHostHeader(request);
    }

    /** Host and port come from the Host header; the scheme is inferred from the port. */
    public static HttpService serviceFromHostHeader(HttpMessage request) {
        String hostHeader = request.header("Host");
        if (hostHeader == null || hostHeader.isBlank()) {
            String target = request.path() == null ? "" : request.path();
            if (target.startsWith("http://") || target.startsWith("https://")) {
                HttpService parsed = HttpService.parse(target);
                if (parsed != null) return parsed;
            }
            return new HttpService("", 0, false);
        }
        String host = hostHeader.trim();
        int port = -1;
        // Bracketed IPv6 literal: [::1]:8080
        int close = host.lastIndexOf(']');
        int colon = host.lastIndexOf(':');
        if (colon > close && colon > -1) {
            String tail = host.substring(colon + 1);
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                port = Integer.parseInt(tail);
                host = host.substring(0, colon);
            }
        }
        if (port < 0) port = 443;
        boolean secure = port == 443;
        return new HttpService(host, port, secure);
    }
}
