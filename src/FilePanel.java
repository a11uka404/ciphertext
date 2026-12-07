import javax.swing.*;
import java.awt.*;
import java.nio.file.*;

public class FilePanel extends JPanel {
    private final JTextField input = new JTextField(), output = new JTextField(), key = new JTextField();
    private final JComboBox<Integer> bits = new JComboBox<>(new Integer[]{128,192,256});
    private final JComboBox<String> mode = new JComboBox<>(new String[]{"CBC", "ECB", "CTR"});
    private final JLabel status = new JLabel("Ready");
    private final JButton encrypt = new JButton("Encrypt"), decrypt = new JButton("Decrypt");
    public FilePanel() {
        setLayout(new BorderLayout(8,8)); setBorder(BorderFactory.createEmptyBorder(12,12,12,12));
        JPanel fields = new JPanel(new GridLayout(0,1,6,6));
        fields.add(new JLabel("Keep your key. Decryption detects the mode automatically."));
        fields.add(pathRow("Input file", input, false)); fields.add(pathRow("Output file", output, true));
        fields.add(new JLabel("Mode (encryption only)")); fields.add(mode);
        fields.add(new JLabel("Educational only: ECB leaks patterns; none of these modes authenticates data."));
        fields.add(new JLabel("Key size (bits)")); fields.add(bits); fields.add(new JLabel("Key (Base64)")); fields.add(key);
        JButton generate = new JButton("Generate key"); generate.addActionListener(e -> key.setText(CryptoUtils.toBase64(KeyGenerator.generateKey((Integer)bits.getSelectedItem()/8)))); fields.add(generate);
        JPanel buttons = new JPanel(); buttons.add(encrypt); buttons.add(decrypt); fields.add(buttons);
        encrypt.addActionListener(e -> process(true)); decrypt.addActionListener(e -> process(false));
        fields.add(status); add(fields, BorderLayout.NORTH);
    }
    private JPanel pathRow(String label, JTextField field, boolean save) {
        JPanel row = new JPanel(new BorderLayout(6,6)); row.add(new JLabel(label), BorderLayout.WEST); row.add(field);
        JButton browse = new JButton("Browse"); row.add(browse, BorderLayout.EAST);
        browse.addActionListener(e -> { JFileChooser chooser = new JFileChooser(); int result = save ? chooser.showSaveDialog(this) : chooser.showOpenDialog(this); if(result == JFileChooser.APPROVE_OPTION) field.setText(chooser.getSelectedFile().getAbsolutePath()); });
        return row;
    }
    private void process(boolean enc) {
        try {
            if(input.getText().isBlank() || output.getText().isBlank()) throw new IllegalArgumentException("Choose both file paths");
            Path in = Path.of(input.getText()).toAbsolutePath().normalize(), out = Path.of(output.getText()).toAbsolutePath().normalize();
            if(in.equals(out) || (Files.exists(out) && Files.isSameFile(in,out))) throw new IllegalArgumentException("Choose a different output file");
            byte[] secret = CryptoUtils.fromBase64(key.getText().trim()); KeyGenerator.validateKey(secret);
            if(Files.exists(out) && JOptionPane.showConfirmDialog(this,"Overwrite output file?","Confirm",JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION) return;
            String selectedMode = (String) mode.getSelectedItem();
            encrypt.setEnabled(false); decrypt.setEnabled(false); status.setText("Processing...");
            new SwingWorker<String,Void>() {
                protected String doInBackground() throws Exception {
                    FileEncryptionService service = new FileEncryptionService();
                    if(enc) service.encryptFile(in,out,secret,selectedMode); else service.decryptFile(in,out,secret);
                    return "Saved: " + out;
                }
                protected void done() { try { status.setText(get()); } catch(Exception ex) { status.setText("Failed: " + ex.getCause()); } finally { encrypt.setEnabled(true); decrypt.setEnabled(true); } }
            }.execute();
        } catch(Exception ex) { JOptionPane.showMessageDialog(this,ex.toString(),"Error",JOptionPane.ERROR_MESSAGE); }
    }
}
