import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;

public class ResultsPanel extends JPanel {
    private final DefaultTableModel model = new DefaultTableModel(new String[]{"Mode","Enc (ms)","Dec (ms)","Enc (MiB/s)","Dec (MiB/s)"},0) { public boolean isCellEditable(int r,int c){return false;} };
    private final JButton run = new JButton("Run benchmark");
    private final JLabel status = new JLabel("1 MiB, AES-128, 30 iterations per mode");
    public ResultsPanel() {
        setLayout(new BorderLayout(8,8)); setBorder(BorderFactory.createEmptyBorder(12,12,12,12));
        add(status,BorderLayout.NORTH); add(new JScrollPane(new JTable(model)),BorderLayout.CENTER); add(run,BorderLayout.SOUTH);
        run.addActionListener(e -> benchmark());
    }
    private void benchmark() {
        run.setEnabled(false); model.setRowCount(0); status.setText("Running benchmark...");
        new SwingWorker<BenchmarkService.BenchmarkResult[],Void>() {
            protected BenchmarkService.BenchmarkResult[] doInBackground() throws Exception {
                byte[] data = CryptoUtils.randomBytes(1024*1024), key = KeyGenerator.generateKey(16);
                AesMode[] modes = {new AesEcb(),new AesCbc(),new AesCtr()};
                BenchmarkService service = new BenchmarkService();
                BenchmarkService.BenchmarkResult[] results = new BenchmarkService.BenchmarkResult[3];
                for(int i=0;i<3;i++) results[i]=service.benchmark(modes[i],data,key,30);
                return results;
            }
            protected void done() {
                try { for(var r:get()) model.addRow(new Object[]{r.mode(),String.format("%.4f",r.encryptionTimeMs()),String.format("%.4f",r.decryptionTimeMs()),String.format("%.2f",r.encryptionThroughput()),String.format("%.2f",r.decryptionThroughput())}); status.setText("Completed: 1 MiB, AES-128, 30 iterations per mode"); }
                catch(Exception ex){status.setText("Failed: "+ex.getCause());} finally {run.setEnabled(true);}
            }
        }.execute();
    }
}
