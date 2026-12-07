import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.burp.BurpImport;
import opensuite.burp.BurpProjectReader;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Dev tool: read a Burp project file with BurpProjectReader and report what
 * came out, including the HttpService mapping the importer would use.
 * Not part of the app build; compile it against the app's classes:
 *
 *   javac -nowarn -d /tmp/osbuild -cp "lib/*" $(find src -name '*.java') tools/BurpDump.java
 *   java -cp "/tmp/osbuild:lib/*" BurpDump ~/PenTest/.../engagement.burp
 */
public final class BurpDump {

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: BurpDump <project.burp> [--heads N]");
            System.exit(2);
        }
        int heads = 3;
        for (int i = 1; i < args.length - 1; i++) {
            if (args[i].equals("--heads")) heads = Integer.parseInt(args[i + 1]);
        }

        Path file = Paths.get(args[0]);
        final int headLimit = heads;
        try (BurpProjectReader reader = BurpProjectReader.open(file)) {
            BurpProjectReader.Info info = reader.info();
            System.out.println("file          : " + file.getFileName());
            System.out.println("outer version : " + info.outerVersion());
            System.out.println("schema        : " + info.schemaFloor() + " (floor) / "
                    + info.schemaCurrent() + " (current)");
            System.out.println("project name  : " + info.projectName());
            System.out.println("allocation    : " + info.allocationCursor() + " bytes used of "
                    + info.fileSize() + " mapped");

            long started = System.nanoTime();
            // Streamed, not materialised: a 2.4 GB project holds more messages
            // than fit in the heap, and nothing here needs them all at once.
            Map<String, Integer> hostCounts = new LinkedHashMap<>();
            long[] totals = new long[2];
            List<String> heads0 = new ArrayList<>();
            BurpProjectReader.Stats stats = reader.stream(exchange -> {
                HttpMessage request = new HttpMessage(exchange.request());
                HttpService service = BurpImport.serviceOf(exchange, request);
                hostCounts.merge(service.url(), 1, Integer::sum);
                totals[0] += exchange.request().length;
                totals[1] += exchange.response().length;
                if (heads0.size() < headLimit) {
                    heads0.add("#" + exchange.number() + " " + startLine(exchange.request())
                            + "   [" + exchange.request().length + "/" + exchange.response().length + " bytes]");
                }
            });
            long ms = (System.nanoTime() - started) / 1_000_000;
            long requestBytes = totals[0];
            long responseBytes = totals[1];
            long withResponse = stats.withResponse();

            System.out.println();
            System.out.println("proxy history : " + stats.entries() + " entries in " + ms + " ms");
            System.out.println("  with response : " + withResponse);
            System.out.println("  streamed (no response bytes): " + stats.streamed());
            System.out.println("  request bytes : " + requestBytes);
            System.out.println("  response bytes: " + responseBytes);
            System.out.println("  services      : " + hostCounts.size() + " distinct");
            hostCounts.entrySet().stream()
                    .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                    .limit(5)
                    .forEach(en -> System.out.println("      " + en.getValue() + "x  " + en.getKey()));

            for (String head : heads0) {
                System.out.println();
                System.out.println("  " + head);
            }
        }
    }

    private static String startLine(byte[] raw) {
        int end = 0;
        while (end < raw.length && raw[end] != '\r' && raw[end] != '\n') end++;
        return new String(raw, 0, end, StandardCharsets.ISO_8859_1);
    }
}
