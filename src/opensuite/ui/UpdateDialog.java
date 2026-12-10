package opensuite.ui;

import opensuite.core.UpdateService;
import opensuite.core.Updater;

import javax.swing.*;
import java.awt.*;
import java.nio.file.Path;

/**
 * Settings &gt; Suite &gt; Updates: check the channel and prepare a verified
 * update. The check and download run off the window thread; only the result is
 * shown here. A download is kept under {@code ~/.opensuite/updates/} and is
 * never applied while the program is running. The settings page explains how
 * to install it for each platform.
 */
public final class UpdateDialog {
    private UpdateDialog() {}

    public static void show(Window owner, String channel) {
        JPanel panel = new JPanel(new BorderLayout(0, 12));
        panel.setBorder(Ui.pad(16, 18, 14, 18));
        panel.setOpaque(false);

        JLabel state = Ui.label("Checking " + channel.toLowerCase() + " release channel...");
        state.setPreferredSize(new Dimension(430, 22));
        JTextArea detail = Ui.note("");
        Ui.sizeNote(detail, 430);

        JPanel body = new JPanel(new GridBagLayout());
        body.setOpaque(false);
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0; g.gridy = 0; g.anchor = GridBagConstraints.WEST; g.weightx = 1;
        body.add(state, g);
        g.gridy = 1; body.add(detail, g);
        panel.add(body, BorderLayout.CENTER);

        JButton close = Ui.button("Close");
        JButton download = Ui.primaryButton("Download verified update", "download and check SHA-256");
        JButton page = Ui.button("Open releases page");
        download.setEnabled(false);

        UpdateService.Check[] found = new UpdateService.Check[1];
        Runnable check = () -> {
            download.setEnabled(false);
            state.setText("Checking " + channel.toLowerCase() + " release channel...");
            detail.setText("");
            new SwingWorker<UpdateService.Check, Void>() {
                @Override protected UpdateService.Check doInBackground() {
                    return UpdateService.check(Updater.direct(), channel, Main.VERSION);
                }
                @Override protected void done() {
                    try {
                        found[0] = get();
                        state.setText(found[0].message());
                        detail.setText(found[0].newer() && found[0].asset() != null
                                ? "Package for this computer: " + found[0].asset()
                                + ". Downloading checks it against the SHA-256 published with the release before keeping it."
                                : "Open the releases page to see the notes and all builds.");
                        download.setEnabled(found[0].newer() && found[0].asset() != null);
                    } catch (Exception e) {
                        state.setText("Could not check for updates.");
                        detail.setText(e.getMessage());
                    }
                }
            }.execute();
        };

        download.addActionListener(e -> {
            if (found[0] == null || !found[0].newer()) return;
            download.setEnabled(false);
            state.setText("Downloading and verifying...");
            detail.setText("Reading " + found[0].asset() + " from the project's GitHub release.");
            UpdateService.Check c = found[0];
            new SwingWorker<Path, Void>() {
                @Override protected Path doInBackground() throws Exception {
                    return UpdateService.prepare(Updater.direct(), c);
                }
                @Override protected void done() {
                    try {
                        Path file = get();
                        state.setText("Update verified and ready to install.");
                        detail.setText("Saved to " + file + " after its SHA-256 matched both published checksums.\n"
                                + "Quit Open Suite, then follow the update steps in the documentation for your platform.");
                        page.setText("Open update guide");
                    } catch (Exception ex) {
                        state.setText("The download was not kept.");
                        detail.setText(ex.getMessage());
                    } finally {
                        download.setEnabled(true);
                    }
                }
            }.execute();
        });

        page.addActionListener(e -> {
            String url = "Open update guide".equals(page.getText())
                    ? Unbuilt.DOCS_URL + "update-uninstall/" : Unbuilt.PROJECT_URL + "/releases";
            AboutDialog.open(url);
        });

        // Start before the modal dialog is shown: showMessageDialog blocks
        // until Close, so a check started afterwards would never be seen.
        check.run();
        JOptionPane.showMessageDialog(owner, panel, "Update Open Suite", JOptionPane.PLAIN_MESSAGE);
    }
}
