import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class AesCtrTest {

    public static void main(String[] args) throws Exception {

        AesMode aes = new AesCtr();
        byte[] key = KeyGenerator.generateKey(16);

        String text = "AES CTR encryption test";
        byte[] plaintext = text.getBytes(StandardCharsets.UTF_8);

        EncryptionResult encrypted = aes.encrypt(plaintext, key);
        byte[] decrypted = aes.decrypt(encrypted, key);

        System.out.println("=== AES CTR TEST ===");
        System.out.println("Mode: " + aes.getName());
        System.out.println("Original: " + text);
        System.out.println("Key: " + CryptoUtils.toHex(key));
        System.out.println("Ciphertext: "
                + CryptoUtils.toHex(encrypted.getCipherText()));
        System.out.println("Nonce + Counter: "
                + CryptoUtils.toHex(encrypted.getIvOrNonce()));
        System.out.println("Decrypted: "
                + new String(decrypted, StandardCharsets.UTF_8));

        check("Encryption and decryption",
                Arrays.equals(plaintext, decrypted));

        check("Ciphertext length",
                plaintext.length == encrypted.getCipherText().length);

        check("IV length",
                encrypted.getIvOrNonce().length == 16);

        EncryptionResult second = aes.encrypt(plaintext, key);

        check("Unique nonce",
                !Arrays.equals(encrypted.getIvOrNonce(),
                        second.getIvOrNonce()));

        check("Different ciphertext",
                !Arrays.equals(encrypted.getCipherText(),
                        second.getCipherText()));

        byte[] empty = new byte[0];

        check("Empty input",
                Arrays.equals(empty,
                        aes.decrypt(aes.encrypt(empty, key), key)));

        byte[] binaryData = CryptoUtils.randomBytes(1024);

        check("Binary data",
                Arrays.equals(binaryData,
                        aes.decrypt(aes.encrypt(binaryData, key), key)));

        for (int keySize : new int[]{16, 24, 32}) {

            byte[] testKey = KeyGenerator.generateKey(keySize);

            check("AES-" + (keySize * 8),
                    Arrays.equals(plaintext,
                            aes.decrypt(
                                    aes.encrypt(plaintext, testKey),
                                    testKey)));
        }

        System.out.println("\nALL TESTS PASSED");
    }

    private static void check(String testName, boolean passed) {

        System.out.println(testName + ": "
                + (passed ? "PASSED" : "FAILED"));

        if (!passed) {
            throw new AssertionError(testName);
        }
    }
}