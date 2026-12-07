import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Base64;

public class ResultsPanel extends JPanel {
    private final DefaultTableModel model = tableModel("Mode", "Key (bits)", "Input", "Bytes", "Runs", "Enc (ms)", "Dec (ms)", "Enc (MiB/s)", "Dec (MiB/s)");
    private final DefaultTableModel security = tableModel("Property", "ECB", "CBC", "CTR");
    private final JComboBox<String> keySize = new JComboBox<>(new String[]{"128", "192", "256", "All"});
    private final JComboBox<String> source = new JComboBox<>(new String[]{"Text", "File"});
    private final JTextArea text = new JTextArea("AES benchmark sample. ".repeat(100), 3, 30);
    private final JButton browse = new JButton("Choose file");
    private final JButton run = new JButton("Run benchmark");
    private final JLabel status = new JLabel("Ready. 30 measured runs per mode; 20 warm-up runs.");
    private final JLabel fileLabel = new JLabel("No file selected");
    private Path file;

    private static DefaultTableModel tableModel(String... columns) {
        return new DefaultTableModel(columns, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
    }

    public ResultsPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        JPanel settings = new JPanel(new BorderLayout(4, 4));
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT));
        controls.add(new JLabel("Key size (bits):")); controls.add(keySize);
        controls.add(new JLabel("Input:")); controls.add(source); controls.add(browse);
        settings.add(controls, BorderLayout.NORTH);
        text.setLineWrap(true); text.setWrapStyleWord(true);
        JScrollPane input = new JScrollPane(text);
        JPanel cards = new JPanel(new CardLayout());
        cards.add(input, "Text"); cards.add(fileLabel, "File");
        settings.add(cards, BorderLayout.CENTER);
        settings.add(new JLabel("File mode measures file contents in memory, not disk I/O."), BorderLayout.SOUTH);
        browse.setEnabled(false);
        source.addActionListener(e -> {
            String selected = (String) source.getSelectedItem();
            ((CardLayout) cards.getLayout()).show(cards, selected);
            browse.setEnabled("File".equals(selected));
        });
        browse.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                file = chooser.getSelectedFile().toPath(); fileLabel.setText(file.toString());
            }
        });
        add(settings, BorderLayout.NORTH);
        JTable timings = new JTable(model);
        timings.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        for (int i=0; i<9; i++) timings.getColumnModel().getColumn(i).setPreferredWidth(i==2?100:88);
        JTable properties = new JTable(security);
        properties.getColumnModel().getColumn(0).setPreferredWidth(240);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Performance Analysis", new JScrollPane(timings));
        JPanel securityPanel = new JPanel(new BorderLayout());
        securityPanel.add(new JScrollPane(properties), BorderLayout.CENTER);
        JTextArea note = new JTextArea("Security tests demonstrate properties, not proof of security. CBC requires an unpredictable IV; CTR requires unique counter blocks per key. None authenticates data. Use authenticated encryption (e.g. AES-GCM) in real applications.");
        note.setEditable(false); note.setLineWrap(true); note.setWrapStyleWord(true); note.setRows(4);
        securityPanel.add(note, BorderLayout.SOUTH);
        tabs.addTab("Security Analysis", securityPanel);
        add(tabs, BorderLayout.CENTER);
        JPanel bottom = new JPanel(new BorderLayout()); bottom.add(status, BorderLayout.CENTER); bottom.add(run, BorderLayout.EAST); add(bottom, BorderLayout.SOUTH);
        showProperties();
        run.addActionListener(e -> benchmark());
    }

    private void showProperties() {
        security.setRowCount(0);
        security.addRow(new Object[]{"IV / nonce", "None", "128-bit IV", "96-bit nonce + counter"});
        security.addRow(new Object[]{"Padding", "Yes", "Yes", "No"});
        security.addRow(new Object[]{"Hides repeated blocks", "No", "Yes*", "Yes*"});
        security.addRow(new Object[]{"Integrity protection", "No", "No", "No"});
        security.addRow(new Object[]{"Parallel encryption (theoretical)", "Yes", "No", "Yes"});
    }

    private void benchmark() {
        String type = (String) source.getSelectedItem();
        String selected = (String) keySize.getSelectedItem();
        String inputText = text.getText(); Path inputFile = file;
        if ("File".equals(type) && inputFile == null || "Text".equals(type) && inputText.isEmpty()) {
            status.setText("Choose a file or enter non-empty text."); return;
        }
        run.setEnabled(false); source.setEnabled(false); keySize.setEnabled(false); browse.setEnabled(false); text.setEnabled(false);
        model.setRowCount(0); showProperties(); status.setText("Running benchmark...");
        new SwingWorker<Void, Object[]>() {
            private final java.util.List<Object[]> checks = new java.util.ArrayList<>();
            protected Void doInBackground() throws Exception {
                if ("File".equals(type) && Files.size(inputFile) > 16L*1024*1024) throw new IllegalArgumentException("File limit: 16 MiB");
                byte[] data = "File".equals(type) ? Files.readAllBytes(inputFile) : inputText.getBytes(StandardCharsets.UTF_8);
                if (data.length == 0 || data.length > 16*1024*1024) throw new IllegalArgumentException("Input must be 1 byte to 16 MiB");
                int[] sizes = "All".equals(selected) ? new int[]{128,192,256} : new int[]{Integer.parseInt(selected)};
                AesMode[] modes = {new AesEcb(), new AesCbc(), new AesCtr()};
                BenchmarkService service = new BenchmarkService();
                for (int bits : sizes) {
                    byte[] key = KeyGenerator.generateKey(bits/8);
                    Object[] repeated = {"Repeated blocks (AES-"+bits+")", "", "", ""};
                    Object[] fresh = {"Same input twice (AES-"+bits+")", "", "", ""};
                    Object[] tamper = {"Modified data (AES-"+bits+")", "", "", ""};
                    for (int i=0; i<modes.length; i++) {
                        AesMode mode = modes[i];
                        var r = service.benchmark(mode, data, key, 30);
                        publish(new Object[]{r.mode(), bits, type, r.dataSize(), r.iterations(), String.format("%.4f",r.encryptionTimeMs()), String.format("%.4f",r.decryptionTimeMs()), String.format("%.2f",r.encryptionThroughput()), String.format("%.2f",r.decryptionThroughput())});
                        byte[] sample = new byte[64];
                        EncryptionResult a = mode.encrypt(sample,key), b = mode.encrypt(sample,key);
                        byte[] cipher = a.getCipherText();
                        HashSet<String> blocks = new HashSet<>();
                        for(int j=0;j<64;j+=16) blocks.add(Base64.getEncoder().encodeToString(Arrays.copyOfRange(cipher,j,j+16)));
                        repeated[i+1] = blocks.size()+" / 4 unique";
                        fresh[i+1] = Arrays.equals(cipher,b.getCipherText()) ? "Identical" : "Different";
                        cipher[0] ^= 1;
                        try {
                            byte[] changed = mode.decrypt(new EncryptionResult(mode.getName(),cipher,a.getIvOrNonce()),key);
                            tamper[i+1] = Arrays.equals(sample,changed) ? "Unchanged" : "Accepted alteration";
                        } catch(Exception ex) { tamper[i+1] = "Rejected this sample"; }
                    }
                    checks.add(repeated); checks.add(fresh); checks.add(tamper);
                }
                return null;
            }
            protected void process(java.util.List<Object[]> rows) { for(Object[] row:rows) model.addRow(row); }
            protected void done() {
                try { get(); for(Object[] row:checks) security.addRow(row); status.setText("Completed. Input: "+type+"; key size: "+selected+" bits."); }
                catch(Exception ex) { status.setText("Failed: "+ex.getCause()); }
                finally { run.setEnabled(true); source.setEnabled(true); keySize.setEnabled(true); text.setEnabled(true); browse.setEnabled("File".equals(source.getSelectedItem())); }
            }
        }.execute();
    }
}
