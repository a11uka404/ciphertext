import java.util.Arrays;

public class BenchmarkService {

    private static final int WARMUP_ITERATIONS = 20;

    public record BenchmarkResult(
            String mode,
            int dataSize,
            int iterations,
            double encryptionTimeMs,
            double decryptionTimeMs,
            double encryptionThroughput,
            double decryptionThroughput
    ) {}

    public BenchmarkResult benchmark(
            AesMode mode,
            byte[] data,
            byte[] key,
            int iterations
    ) throws Exception {

        if (iterations <= 0) {
            throw new IllegalArgumentException(
                    "Iterations must be positive"
            );
        }

        for (int i = 0; i < WARMUP_ITERATIONS; i++) {
            EncryptionResult encrypted = mode.encrypt(data, key);
            mode.decrypt(encrypted, key);
        }

        long totalEncryptionTime = 0;
        long totalDecryptionTime = 0;

        for (int i = 0; i < iterations; i++) {

            long encryptionStart = System.nanoTime();

            EncryptionResult encrypted = mode.encrypt(data, key);

            long encryptionEnd = System.nanoTime();

            long decryptionStart = System.nanoTime();

            byte[] decrypted = mode.decrypt(encrypted, key);

            long decryptionEnd = System.nanoTime();

            totalEncryptionTime +=
                    encryptionEnd - encryptionStart;

            totalDecryptionTime +=
                    decryptionEnd - decryptionStart;

            if (!Arrays.equals(data, decrypted)) {
                throw new IllegalStateException(
                        mode.getName() + ": Decryption failed"
                );
            }
        }

        double avgEncryptionMs =
                totalEncryptionTime / (double) iterations / 1_000_000;

        double avgDecryptionMs =
                totalDecryptionTime / (double) iterations / 1_000_000;

        double dataSizeMB = data.length / (1024.0 * 1024.0);

        double encryptionThroughput =
                dataSizeMB / (avgEncryptionMs / 1000.0);

        double decryptionThroughput =
                dataSizeMB / (avgDecryptionMs / 1000.0);

        return new BenchmarkResult(
                mode.getName(),
                data.length,
                iterations,
                avgEncryptionMs,
                avgDecryptionMs,
                encryptionThroughput,
                decryptionThroughput
        );
    }

    public void printHeader() {

        System.out.printf(
                "%-6s %12s %12s %14s %14s %14s %14s%n",
                "Mode",
                "Bytes",
                "Iterations",
                "Enc (ms)",
                "Dec (ms)",
                "Enc (MiB/s)",
                "Dec (MiB/s)"
        );

        System.out.println("-".repeat(92));
    }

    public void printResult(BenchmarkResult result) {

        System.out.printf(
                "%-6s %12d %12d %14.4f %14.4f %14.2f %14.2f%n",
                result.mode(),
                result.dataSize(),
                result.iterations(),
                result.encryptionTimeMs(),
                result.decryptionTimeMs(),
                result.encryptionThroughput(),
                result.decryptionThroughput()
        );
    }
}