import java.util.ArrayList;
import java.util.List;

public class BenchmarkTest {

    public static void main(String[] args) throws Exception {

        BenchmarkService service = new BenchmarkService();

        byte[] key = KeyGenerator.generateKey(16);

        List<AesMode> modes = new ArrayList<>();

        modes.add(new AesEcb());

        try {
            Class<?> cbcClass = Class.forName("AesCbc");

            AesMode cbc = (AesMode) cbcClass
                    .getDeclaredConstructor()
                    .newInstance();

            modes.add(cbc);

        } catch (ClassNotFoundException e) {
            System.out.println(
                    "CBC is not available yet. Skipping CBC."
            );
        }

        modes.add(new AesCtr());

        int[] dataSizes = {
                1024,
                10240,
                102400,
                1048576
        };

        int iterations = 100;

        System.out.println("\n=== AES PERFORMANCE BENCHMARK ===");
        System.out.println("Key size: 128 bits");
        System.out.println("Iterations: " + iterations);
        System.out.println("Warm-up iterations: 20");
        System.out.println();

        for (int dataSize : dataSizes) {

            byte[] data = CryptoUtils.randomBytes(dataSize);

            System.out.println(
                    "\nData size: " + dataSize + " bytes"
            );

            service.printHeader();

            for (AesMode mode : modes) {

                BenchmarkService.BenchmarkResult result =
                        service.benchmark(
                                mode,
                                data,
                                key,
                                iterations
                        );

                service.printResult(result);
            }
        }

        System.out.println("\nBENCHMARK COMPLETED");
        System.out.println("All decryption checks passed.");
    }
}