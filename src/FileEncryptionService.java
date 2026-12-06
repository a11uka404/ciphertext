
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class FileEncryptionService {

    private static final int IV_SIZE = 16;

    private final AesCbc aesCbc;

    public FileEncryptionService() {
        this.aesCbc = new AesCbc();
    }

    // Шифрование файла
    public EncryptionResult encryptFile(
            Path inputFile,
            Path outputFile,
            byte[] key) throws Exception {

        if (inputFile == null || outputFile == null) {
            throw new IllegalArgumentException("File path cannot be null");
        }

        if (!Files.isRegularFile(inputFile)) {
            throw new IOException("Input file does not exist");
        }

        KeyGenerator.validateKey(key);

        // Читаем оригинальный файл
        byte[] originalData = Files.readAllBytes(inputFile);

        // Шифруем содержимое
        EncryptionResult result = aesCbc.encrypt(originalData, key);

        byte[] iv = result.getIvOrNonce();
        byte[] cipherText = result.getCipherText();

        // Формат: IV + Ciphertext
        byte[] encryptedData = new byte[iv.length + cipherText.length];

        System.arraycopy(
                iv, 0,
                encryptedData, 0,
                iv.length
        );

        System.arraycopy(
                cipherText, 0,
                encryptedData, iv.length,
                cipherText.length
        );

        // Сохраняем зашифрованный файл
        Files.write(outputFile, encryptedData);

        return result;
    }

    // Расшифрование файла
    public void decryptFile(
            Path encryptedFile,
            Path outputFile,
            byte[] key) throws Exception {

        if (encryptedFile == null || outputFile == null) {
            throw new IllegalArgumentException("File path cannot be null");
        }

        if (!Files.isRegularFile(encryptedFile)) {
            throw new IOException("Encrypted file does not exist");
        }

        KeyGenerator.validateKey(key);

        // Читаем зашифрованный файл
        byte[] encryptedData = Files.readAllBytes(encryptedFile);

        // Проверяем размер
        if (encryptedData.length < IV_SIZE + 16 ||
                encryptedData.length % 16 != 0) {
            throw new IllegalArgumentException(
                    "Invalid encrypted file format"
            );
        }

        // Извлекаем IV
        byte[] iv = Arrays.copyOfRange(
                encryptedData, 0, IV_SIZE
        );

        // Извлекаем ciphertext
        byte[] cipherText = Arrays.copyOfRange(
                encryptedData, IV_SIZE, encryptedData.length
        );

        // Создаём EncryptionResult
        EncryptionResult result = new EncryptionResult(
                "CBC",
                cipherText,
                iv
        );

        // Расшифровываем данные
        byte[] originalData = aesCbc.decrypt(result, key);

        // Восстанавливаем оригинальный файл
        Files.write(outputFile, originalData);
    }
}