
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class FileEncryptionTest {

    public static void main(String[] args) throws Exception {

        FileEncryptionService service = new FileEncryptionService();

        byte[] key = KeyGenerator.generateKey();

        Path originalFile = Paths.get("test_original.txt");
        Path encryptedFile = Paths.get("test_encrypted.bin");
        Path decryptedFile = Paths.get("test_decrypted.txt");

        try {

            // TEST 1: Создание оригинального файла
            String message = "This is a secret file protected by AES-CBC.";

            Files.write(
                    originalFile,
                    message.getBytes(StandardCharsets.UTF_8)
            );

            System.out.println("TEST 1 PASSED: Original file created");

            // TEST 2: Шифрование файла
            service.encryptFile(
                    originalFile,
                    encryptedFile,
                    key
            );

            if (!Files.exists(encryptedFile)) {
                throw new AssertionError("Encrypted file not created");
            }

            System.out.println("TEST 2 PASSED: File encrypted");

            // TEST 3: Проверка содержимого
            byte[] originalData = Files.readAllBytes(originalFile);
            byte[] encryptedData = Files.readAllBytes(encryptedFile);

            if (Arrays.equals(originalData, encryptedData)) {
                throw new AssertionError(
                        "Encrypted data must differ from original"
                );
            }

            System.out.println("TEST 3 PASSED: Data encrypted");

            // TEST 4: Расшифрование файла
            service.decryptFile(
                    encryptedFile,
                    decryptedFile,
                    key
            );

            if (!Files.exists(decryptedFile)) {
                throw new AssertionError("Decrypted file not created");
            }

            System.out.println("TEST 4 PASSED: File decrypted");

            // TEST 5: Сравнение оригинала и восстановленного файла
            byte[] decryptedData = Files.readAllBytes(decryptedFile);

            if (!Arrays.equals(originalData, decryptedData)) {
                throw new AssertionError(
                        "Restored file differs from original"
                );
            }

            System.out.println("TEST 5 PASSED: Files match");

            // TEST 6: Пустой файл
            Path emptyFile = Paths.get("test_empty.txt");
            Path emptyEncrypted = Paths.get("test_empty_encrypted.bin");
            Path emptyDecrypted = Paths.get("test_empty_decrypted.txt");

            Files.write(emptyFile, new byte[0]);

            service.encryptFile(emptyFile, emptyEncrypted, key);
            service.decryptFile(emptyEncrypted, emptyDecrypted, key);

            if (Files.size(emptyDecrypted) != 0) {
                throw new AssertionError("Empty file test failed");
            }

            System.out.println("TEST 6 PASSED: Empty file");

            System.out.println("\nAll file encryption tests completed!");

        } finally {

            // Удаляем тестовые файлы
            Files.deleteIfExists(originalFile);
            Files.deleteIfExists(encryptedFile);
            Files.deleteIfExists(decryptedFile);

            Files.deleteIfExists(Paths.get("test_empty.txt"));
            Files.deleteIfExists(Paths.get("test_empty_encrypted.bin"));
            Files.deleteIfExists(Paths.get("test_empty_decrypted.txt"));
        }
    }
}