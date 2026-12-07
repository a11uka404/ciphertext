import javax.swing.*;
public class MainFrame extends JFrame {
    public MainFrame() {
        super("AES Encryption Tool");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setSize(1050, 720);
        setLocationRelativeTo(null);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Text encryption", new EncryptionPanel());
        tabs.addTab("File encryption", new FilePanel());
        tabs.addTab("Benchmark", new ResultsPanel());
        add(tabs);
    }
}
