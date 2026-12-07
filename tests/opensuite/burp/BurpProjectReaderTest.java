package opensuite.burp;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * The Burp project reader, against a synthetically written project.
 *
 * <p>The fixture is a real object heap rather than a blob, so these tests
 * exercise the same walk the reader does on a Burp project: header, descriptor
 * tables, framed records, chunked collections and the service attached to each
 * item. No proprietary project file is needed, and none can be committed.
 */
public final class BurpProjectReaderTest {

    private static final String REQUEST =
            "GET /admin?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
    private static final String RESPONSE =
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";

    private static Path write(byte[] project) throws Exception {
        Path file = Files.createTempFile("opensuite-burp-", ".burp");
        file.toFile().deleteOnExit();
        Files.write(file, project);
        return file;
    }

    /** A project with one complete exchange and one streamed one. */
    private static byte[] sampleProject() {
        return new BurpFixture().build("fixture-engagement", List.of(
                BurpFixture.item("example.com", 443, true, REQUEST, RESPONSE),
                BurpFixture.item("stream.example.com", 8443, true,
                        "GET /events HTTP/1.1\r\nHost: stream.example.com:8443\r\n\r\n")));
    }

    public void run() {
        Harness.suite("burp project reader");

        Harness.test("the header and project name are read", () -> {
            try (BurpProjectReader reader = BurpProjectReader.open(write(sampleProject()))) {
                BurpProjectReader.Info info = reader.info();
                Expect.equal(info.schemaCurrent(), 226, "schema");
                Expect.equal(info.outerVersion(), 1, "outer storage version");
                Expect.equal(info.projectName(), "fixture-engagement", "project name");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        Harness.test("each exchange keeps its exact bytes and its service", () -> {
            try (BurpProjectReader reader = BurpProjectReader.open(write(sampleProject()))) {
                List<BurpProjectReader.Exchange> exchanges = new ArrayList<>();
                BurpProjectReader.Stats stats = reader.stream(exchanges::add);

                // Both Proxy collections point at the same items; the walk must
                // dedupe on the item address or the history would double.
                Expect.equal(stats.entries(), 2, "entries after dedupe");
                Expect.equal(exchanges.size(), 2, "delivered");

                BurpProjectReader.Exchange first = exchanges.get(0);
                Expect.equal(new String(first.request(), java.nio.charset.StandardCharsets.ISO_8859_1),
                        REQUEST, "request bytes round-trip");
                Expect.equal(new String(first.response(), java.nio.charset.StandardCharsets.ISO_8859_1),
                        RESPONSE, "response bytes round-trip");
                Expect.equal(first.service().host(), "example.com", "host");
                Expect.equal(first.service().port(), 443, "port");
                Expect.isTrue(first.service().secure(), "https");

                BurpProjectReader.Exchange second = exchanges.get(1);
                Expect.equal(second.service().host(), "stream.example.com", "host on a non-443 port");
                Expect.equal(second.service().port(), 8443, "port on a non-443 port");
                Expect.isTrue(second.service().secure(), "https on 8443, read not inferred");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        Harness.test("a streamed response is imported with no bytes, and counted", () -> {
            try (BurpProjectReader reader = BurpProjectReader.open(write(sampleProject()))) {
                List<BurpProjectReader.Exchange> exchanges = new ArrayList<>();
                BurpProjectReader.Stats stats = reader.stream(exchanges::add);
                Expect.equal(stats.withResponse(), 1, "one complete exchange");
                Expect.equal(stats.streamed(), 1, "one streamed exchange");
                Expect.equal(exchanges.get(1).response().length, 0, "streamed response is empty");
                Expect.isTrue(exchanges.get(1).request().length > 0, "its request is still there");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        Harness.test("binary bodies survive the walk unchanged", () -> {
            byte[] body = new byte[256];
            for (int i = 0; i < body.length; i++) body[i] = (byte) i;
            byte[] response = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n"
                    .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            byte[] full = new byte[response.length + body.length];
            System.arraycopy(response, 0, full, 0, response.length);
            System.arraycopy(body, 0, full, response.length, body.length);

            BurpFixture.Item item = new BurpFixture.Item("binary.example", 443, true,
                    REQUEST.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1), full);
            byte[] project = new BurpFixture().build("binary", List.of(item));

            try (BurpProjectReader reader = BurpProjectReader.open(write(project))) {
                List<BurpProjectReader.Exchange> exchanges = new ArrayList<>();
                reader.stream(exchanges::add);
                byte[] got = exchanges.get(0).response();
                Expect.equal(got.length, full.length, "length");
                boolean same = java.util.Arrays.equals(got, full);
                Expect.isTrue(same, "every byte, 0x00 through 0xff");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        Harness.test("the schema number is reported, not pinned", () -> {
            byte[] project = new BurpFixture().schema(210).build("older-project", List.of(
                    BurpFixture.item("example.com", 443, true, REQUEST, RESPONSE)));
            try (BurpProjectReader reader = BurpProjectReader.open(write(project))) {
                Expect.equal(reader.info().schemaCurrent(), 210, "schema as stored");
                List<BurpProjectReader.Exchange> exchanges = new ArrayList<>();
                Expect.equal(reader.stream(exchanges::add).entries(), 1, "still walked");
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        Harness.test("a file that is not a Burp project is refused, not guessed at", () -> {
            byte[] notAProject = new byte[256];
            notAProject[0] = 0x50;               // 'P', not the magic 0x66858280
            try (BurpProjectReader reader = BurpProjectReader.open(write(notAProject))) {
                reader.info();
                throw new AssertionError("a file with the wrong magic was accepted");
            } catch (BurpProjectReader.BurpFormatException expected) {
                Expect.isTrue(expected.getMessage().contains("magic"), "says why: " + expected.getMessage());
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        Harness.test("a truncated file is refused rather than half-read", () -> {
            byte[] project = sampleProject();
            byte[] cut = java.util.Arrays.copyOf(project, 40);   // shorter than the header
            try (BurpProjectReader reader = BurpProjectReader.open(write(cut))) {
                reader.info();
                throw new AssertionError("a 40-byte file was accepted");
            } catch (BurpProjectReader.BurpFormatException expected) {
                Expect.isTrue(expected.getMessage().contains("header"), "says why: " + expected.getMessage());
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }
}
