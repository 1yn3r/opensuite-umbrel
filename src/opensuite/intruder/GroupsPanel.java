package opensuite.intruder;

import opensuite.ui.Ui;

import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.util.List;
import java.util.function.Consumer;

/**
 * The Groups tab of an attack's results: the answers counted by a rule, the rarest first,
 * and a button that shows only the rows of the chosen group.
 */
final class GroupsPanel extends JPanel {

    private static final String INTRO = "The results of the attack, counted. The groups with the fewest results come first, because they are the ones that differ.";

    private final ResultGroups groups;
    private final java.util.function.Supplier<List<ResultsWindow.Result>> all;
    private final Consumer<ResultGroups.Group> show;
    private final Runnable showAll;
    private final JComboBox<ResultGroups.Rule> ruleBox = Ui.combo(ResultGroups.Rule.values());
    private final DefaultTableModel model = new DefaultTableModel(new Object[]{"Count", "Answer", "Example payload"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Integer.class : String.class; }
    };
    private final JTable table = new JTable(model);
    private final JButton showButton = Ui.button("Show these rows", "Show only the rows of the selected group in the results");
    private final JButton allButton = Ui.button("Show all results", "Show every row again");
    private final JTextArea note = Ui.note("");
    private final javax.swing.Timer later = new javax.swing.Timer(200, e -> refreshNow());
    private List<ResultGroups.Group> shown = List.of();

    /**
     * @param groups  the counts this panel shows
     * @param all     every result kept so far, for counting again when the rule changes
     * @param show    called with the group whose rows are wanted
     * @param showAll called to show every row again
     */
    GroupsPanel(ResultGroups groups, java.util.function.Supplier<List<ResultsWindow.Result>> all,
                Consumer<ResultGroups.Group> show, Runnable showAll) {
        super(new BorderLayout(0, 8));
        this.groups = groups;
        this.all = all;
        this.show = show;
        this.showAll = showAll;
        later.setRepeats(false);
        setBackground(opensuite.ui.Theme.BG);
        setBorder(Ui.pad(10, 20, 10, 19));

        ruleBox.setSelectedItem(groups.rule());
        ruleBox.addActionListener(e -> {
            ResultGroups.Rule r = (ResultGroups.Rule) ruleBox.getSelectedItem();
            if (r != null && r != groups.rule()) { groups.rule(r, all.get()); showAll.run(); refreshNow(); }   // a group of the old rule means nothing now
        });
        Ui.styleTable(table);
        Ui.proportionalWidths(table, 1, 3, 4);
        table.setAutoCreateRowSorter(false);
        table.getSelectionModel().addListSelectionListener(e -> showButton.setEnabled(table.getSelectedRow() >= 0));
        showButton.setEnabled(false);
        showButton.addActionListener(e -> showSelected());
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) { if (e.getClickCount() == 2) showSelected(); }
        });
        table.getInputMap(WHEN_FOCUSED).put(javax.swing.KeyStroke.getKeyStroke("ENTER"), "showGroup");
        table.getActionMap().put("showGroup", new javax.swing.AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { showSelected(); }
        });
        allButton.addActionListener(e -> showAll());
        note.setText(INTRO);

        JPanel head = Ui.vbox(note, Ui.form("Group by:", Ui.natural(ruleBox)), Ui.row(showButton, allButton));
        add(head, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
        refreshNow();
    }

    /** Something was counted: show it soon, not once for every result of a fast attack. */
    void changed() { if (!later.isRunning()) later.start(); }

    void refreshNow() {
        later.stop();
        int selected = table.getSelectedRow();
        String key = selected >= 0 && selected < shown.size() ? shown.get(selected).key() : null;
        shown = groups.groups();
        model.setRowCount(0);
        for (ResultGroups.Group g : shown) {
            ResultsWindow.Result e = g.example();
            model.addRow(new Object[]{g.count(), g.label(), e.payload() == null ? "" : e.payload()});
        }
        if (key != null)
            for (int i = 0; i < shown.size(); i++)
                if (shown.get(i).key().equals(key)) { table.setRowSelectionInterval(i, i); break; }
        note.setText(shown.isEmpty() ? "No results yet."
                : groups.hidden() > 0 ? "The " + ResultGroups.MAX_GROUPS + " groups with the fewest results are listed; " + groups.hidden() + " more are not."
                : INTRO);
    }

    void showSelected() {
        int i = table.getSelectedRow();
        if (i >= 0 && i < shown.size()) show.accept(shown.get(i));
    }

    void showAll() { showAll.run(); }

    // For tests.
    int rowCount() { return model.getRowCount(); }
    int countAt(int row) { return (Integer) model.getValueAt(row, 0); }
    void chooseRow(int row) { table.setRowSelectionInterval(row, row); }
    void chooseRule(ResultGroups.Rule r) { ruleBox.setSelectedItem(r); }
}
