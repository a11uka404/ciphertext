import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;

public class EncryptionPanel extends JPanel {
    private final JComboBox<String> mode = new JComboBox<>(new String[]{"ECB", "CBC", "CTR"});
    private final JComboBox<Integer> bits = new JComboBox<>(new Integer[]{128, 192, 256});
    private final JTextField key = new JTextField();
    private final JTextField iv = new JTextField();
    private final JTextArea input = new JTextArea(6, 40);
    private final JTextArea output = new JTextArea(6, 40);
    private final JLabel status = new JLabel("Ready");

    public EncryptionPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(12,12,12,12));
        JPanel fields = new JPanel(new GridLayout(0, 2, 8, 8));
        fields.add(new JLabel("AES mode")); fields.add(mode);
        fields.add(new JLabel("Key size (bits)")); fields.add(bits);
        fields.add(new JLabel("Key (Base64)")); fields.add(key);
        JButton generate = new JButton("Generate key");
        generate.addActionListener(e -> key.setText(CryptoUtils.toBase64(KeyGenerator.generateKey((Integer) bits.getSelectedItem() / 8))));
        fields.add(new JLabel("")); fields.add(generate);
        fields.add(new JLabel("IV / Nonce + Counter (Base64)")); fields.add(iv);
        add(fields, BorderLayout.NORTH);
        mode.addActionListener(e -> iv.setEnabled(!"ECB".equals(mode.getSelectedItem())));
        mode.setSelectedItem("CBC");
        JPanel texts = new JPanel(new GridLayout(2, 1, 8, 8));
        input.setLineWrap(true); output.setLineWrap(true); output.setEditable(false);
        JScrollPane a = new JScrollPane(input); a.setBorder(BorderFactory.createTitledBorder("Input (text or Base64 ciphertext)"));
        JScrollPane b = new JScrollPane(output); b.setBorder(BorderFactory.createTitledBorder("Result"));
        texts.add(a); texts.add(b); add(texts, BorderLayout.CENTER);
        JPanel bottom = new JPanel(new BorderLayout());
        JPanel buttons = new JPanel();
        JButton encrypt = new JButton("Encrypt"), decrypt = new JButton("Decrypt"), reuse = new JButton("Use result as input");
        encrypt.addActionListener(e -> process(true)); decrypt.addActionListener(e -> process(false));
        reuse.addActionListener(e -> input.setText(output.getText()));
        buttons.add(encrypt); buttons.add(decrypt); buttons.add(reuse);
        bottom.add(buttons, BorderLayout.NORTH); bottom.add(status, BorderLayout.SOUTH); add(bottom, BorderLayout.SOUTH);
    }
    private void process(boolean encrypt) {
        try {
            byte[] secret = CryptoUtils.fromBase64(key.getText().trim());
            KeyGenerator.validateKey(secret);
            AesMode aes = switch ((String) mode.getSelectedItem()) {
                case "ECB" -> new AesEcb(); case "CBC" -> new AesCbc(); default -> new AesCtr();
            };
            long start = System.nanoTime();
            if (encrypt) {
                EncryptionResult result = aes.encrypt(input.getText().getBytes(StandardCharsets.UTF_8), secret);
                output.setText(CryptoUtils.toBase64(result.getCipherText()));
                iv.setText(CryptoUtils.toBase64(result.getIvOrNonce()));
            } else {
                byte[] vector = aes.getName().equals("ECB") ? null : CryptoUtils.fromBase64(iv.getText().trim());
                EncryptionResult result = new EncryptionResult(aes.getName(), CryptoUtils.fromBase64(input.getText().trim()), vector);
                output.setText(new String(aes.decrypt(result, secret), StandardCharsets.UTF_8));
            }
            status.setText(String.format("Completed in %.3f ms (not authenticated)", (System.nanoTime()-start)/1e6));
        } catch (Exception ex) { output.setText(""); status.setText("Operation failed"); JOptionPane.showMessageDialog(this, ex.toString(), "Error", JOptionPane.ERROR_MESSAGE); }
    }
}
