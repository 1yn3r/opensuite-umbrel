package opensuite.repeater;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.MessageEditor;

import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A send from Repeater carries the bytes the editor holds. Formatting a body
 * is the editor's own menu item, the user's choice, and never something a send
 * does behind their back.
 */
public final class RepeaterSendTest {

    private static Object field(Object o, String name) throws Exception {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(o);
    }

    private static void onEdt(Runnable r) throws Exception {
        SwingUtilities.invokeAndWait(r);
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) >= 0) {
            if (b == '\n') break;
            line.write(b);
        }
        if (b < 0 && line.size() == 0) throw new EOFException("the client went away");
        String s = line.toString(StandardCharsets.ISO_8859_1);
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    /** Read one request: its head, then exactly Content-Length body bytes. */
    private static byte[] readRequest(InputStream in, AtomicReference<String> head) throws IOException {
        StringBuilder text = new StringBuilder();
        int length = -1;
        while (true) {
            String line = readLine(in);
            text.append(line).append("\r\n");
            if (line.isEmpty()) break;
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase("Content-Length")) {
                length = Integer.parseInt(line.substring(colon + 1).trim());
            }
        }
        head.set(text.toString());
        if (length <= 0) return new byte[0];
        byte[] body = in.readNBytes(length);
        if (body.length != length) throw new EOFException("the body stopped short");
        return body;
    }

    public void run() {
        Harness.suite("repeater send");

        Harness.test("Send writes the editor's body byte for byte, without formatting it", () -> {
            String body = "{\"a\":1, \"b\":[2,3],  \"a\":4}";
            String request = "POST /p HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    + "Content-Type: application/json\r\nContent-Length: "
                    + body.getBytes(StandardCharsets.ISO_8859_1).length + "\r\n\r\n" + body;

            AtomicReference<byte[]> received = new AtomicReference<>();
            AtomicReference<String> head = new AtomicReference<>();
            AtomicReference<Throwable> failure = new AtomicReference<>();
            CountDownLatch read = new CountDownLatch(1);
            ServerSocket server = null;
            try {
                server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                ServerSocket listener = server;
                Thread serve = new Thread(() -> {
                    try (listener; Socket s = listener.accept()) {
                        s.setSoTimeout(8_000);
                        InputStream in = new BufferedInputStream(s.getInputStream());
                        received.set(readRequest(in, head));
                        read.countDown();
                        OutputStream out = s.getOutputStream();
                        out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                .getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                    } catch (Throwable e) {
                        failure.set(e);
                        read.countDown();
                    }
                }, "repeater-send-test-server");
                serve.setDaemon(true);
                serve.start();

                int port = server.getLocalPort();
                RepeaterTool[] tool = new RepeaterTool[1];
                onEdt(() -> {
                    tool[0] = new RepeaterTool();
                    tool[0].init(new SuiteContext());
                    tool[0].tabs();
                });
                JTabbedPane tabs = (JTabbedPane) field(tool[0], "tabs");
                Component tab = tabs.getComponentAt(0);
                onEdt(() -> {
                    try {
                        ((JTextField) field(tab, "hostField")).setText("127.0.0.1");
                        ((JTextField) field(tab, "portField")).setText(String.valueOf(port));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                });
                MessageEditor editor = (MessageEditor) field(tab, "reqEditor");
                onEdt(() -> editor.setMessage(
                        new HttpService("127.0.0.1", port, false), new HttpMessage(
                                request.getBytes(StandardCharsets.ISO_8859_1))));

                Method send = tab.getClass().getDeclaredMethod("send");
                send.setAccessible(true);
                onEdt(() -> {
                    try { send.invoke(tab); }
                    catch (Exception e) { throw new RuntimeException(e); }
                });

                Expect.isTrue(read.await(10, TimeUnit.SECONDS), "the server received the request");
                if (failure.get() != null) throw new RuntimeException(failure.get());

                Expect.isTrue(head.get().startsWith("POST /p HTTP/1.1"), "the request line is the editor's");
                Expect.equal(new String(received.get(), StandardCharsets.ISO_8859_1), body,
                        "the body is exactly what the editor holds, indentation and spacing included");

                Thread worker = (Thread) field(tab, "worker");
                if (worker != null) worker.join(10_000);
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (server != null) {
                    try { server.close(); } catch (Exception ignored) { }
                }
            }
        });
    }
}
