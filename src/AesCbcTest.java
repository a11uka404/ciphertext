
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class AesCbcTest {

    public static void main(String[] args) throws Exception {

        AesCbc aesCbc = new AesCbc();

        byte[] key = KeyGenerator.generateKey();

        // TEST 1: Обычный текст
        String message = "Hello! This is AES CBC encryption.";

        byte[] plaintext = message.getBytes(StandardCharsets.UTF_8);

        EncryptionResult encrypted = aesCbc.encrypt(plaintext, key);

        byte[] decrypted = aesCbc.decrypt(encrypted, key);

        if (!Arrays.equals(plaintext, decrypted)) {
            throw new AssertionError("Text encryption test failed");
        }

        System.out.println("TEST 1 PASSED: Text encryption");

        // TEST 2: Пустой текст
        byte[] emptyText = new byte[0];

        EncryptionResult emptyEncrypted = aesCbc.encrypt(emptyText, key);

        byte[] emptyDecrypted = aesCbc.decrypt(emptyEncrypted, key);

        if (!Arrays.equals(emptyText, emptyDecrypted)) {
            throw new AssertionError("Empty text test failed");
        }

        System.out.println("TEST 2 PASSED: Empty text");

        // TEST 3: Проверка случайного IV
        EncryptionResult first = aesCbc.encrypt(plaintext, key);
        EncryptionResult second = aesCbc.encrypt(plaintext, key);

        if (Arrays.equals(first.getIvOrNonce(), second.getIvOrNonce())) {
            throw new AssertionError("IV must be different");
        }

        System.out.println("TEST 3 PASSED: Random IV");

        // TEST 4: Неправильный ключ
        byte[] wrongKey = KeyGenerator.generateKey();

        try {
            aesCbc.decrypt(encrypted, wrongKey);

            throw new AssertionError(
                    "Wrong key should not decrypt correctly"
            );

        } catch (Exception expected) {
            System.out.println("TEST 4 PASSED: Wrong key rejected");
        }

        // TEST 5: Проверка длины IV
        if (encrypted.getIvOrNonce().length != 16) {
            throw new AssertionError("IV must contain 16 bytes");
        }

        System.out.println("TEST 5 PASSED: IV length");

        System.out.println("\nAll AES-CBC tests completed!");
    }
}