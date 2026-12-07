import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class FileEncryptionService {

    private static final int IV_SIZE = 16;

    private final AesCbc aesCbc;
    private final AesEcb aesEcb;
    private final AesCtr aesCtr;
    private static final byte[] MAGIC = {'A', 'E', 'S', 'F', 1};
    private static final int HEADER_SIZE = 6;

    public FileEncryptionService() {
        this.aesCbc = new AesCbc();
        this.aesEcb = new AesEcb();
        this.aesCtr = new AesCtr();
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

        // Не допускаем перезапись исходного файла
        if (inputFile.toAbsolutePath().normalize().equals(outputFile.toAbsolutePath().normalize()) ||
                (Files.exists(outputFile) && Files.isSameFile(inputFile, outputFile))) {
            throw new IllegalArgumentException("Choose a different output file");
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

    // Шифрование файла с выбором режима
    public EncryptionResult encryptFile(
            Path inputFile,
            Path outputFile,
            byte[] key, String mode) throws Exception {

        if (inputFile == null || outputFile == null) {
            throw new IllegalArgumentException("File path cannot be null");
        }

        if (!Files.isRegularFile(inputFile)) {
            throw new IOException("Input file does not exist");
        }

        // Не допускаем перезапись исходного файла
        if (inputFile.toAbsolutePath().normalize().equals(outputFile.toAbsolutePath().normalize()) ||
                (Files.exists(outputFile) && Files.isSameFile(inputFile, outputFile))) {
            throw new IllegalArgumentException("Choose a different output file");
        }

        KeyGenerator.validateKey(key);

        // Читаем оригинальный файл
        byte[] originalData = Files.readAllBytes(inputFile);

        // Шифруем содержимое
        EncryptionResult result;
        byte modeId;

        if ("ECB".equals(mode)) {
            result = aesEcb.encrypt(originalData, key);
            modeId = 1;
        } else if ("CBC".equals(mode)) {
            result = aesCbc.encrypt(originalData, key);
            modeId = 2;
        } else if ("CTR".equals(mode)) {
            result = aesCtr.encrypt(originalData, key);
            modeId = 3;
        } else {
            throw new IllegalArgumentException("Unknown AES mode");
        }

        byte[] iv = result.getIvOrNonce();
        byte[] cipherText = result.getCipherText();

        // Формат: AESF + Version + Mode + IV (если есть) + Ciphertext
        int ivLength = iv == null ? 0 : iv.length;
        byte[] encryptedData = new byte[HEADER_SIZE + ivLength + cipherText.length];

        System.arraycopy(MAGIC, 0, encryptedData, 0, MAGIC.length);
        encryptedData[5] = modeId;

        if (ivLength > 0) {
            System.arraycopy(
                    iv, 0,
                    encryptedData, HEADER_SIZE,
                    ivLength
            );
        }

        System.arraycopy(
                cipherText, 0,
                encryptedData, HEADER_SIZE + ivLength,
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

        // Не допускаем перезапись исходного файла
        if (encryptedFile.toAbsolutePath().normalize().equals(outputFile.toAbsolutePath().normalize()) ||
                (Files.exists(outputFile) && Files.isSameFile(encryptedFile, outputFile))) {
            throw new IllegalArgumentException("Choose a different output file");
        }

        KeyGenerator.validateKey(key);

        // Читаем зашифрованный файл
        byte[] encryptedData = Files.readAllBytes(encryptedFile);

        // Если файл содержит новый заголовок, определяем режим автоматически
        if (encryptedData.length >= 4 && encryptedData[0] == 'A' &&
                encryptedData[1] == 'E' && encryptedData[2] == 'S' &&
                encryptedData[3] == 'F') {
            decryptNewFormat(encryptedData, outputFile, key);
            return;
        }

        // Иначе используем оригинальный формат CBC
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

    // Расшифрование файла нового формата
    private void decryptNewFormat(
            byte[] encryptedData,
            Path outputFile,
            byte[] key) throws Exception {

        if (encryptedData.length < HEADER_SIZE || encryptedData[4] != 1) {
            throw new IllegalArgumentException("Invalid encrypted file header");
        }

        // Определяем режим по заголовку
        String mode;
        int ivLength;
        byte modeId = encryptedData[5];

        if (modeId == 1) {
            mode = "ECB";
            ivLength = 0;
        } else if (modeId == 2) {
            mode = "CBC";
            ivLength = IV_SIZE;
        } else if (modeId == 3) {
            mode = "CTR";
            ivLength = IV_SIZE;
        } else {
            throw new IllegalArgumentException("Unknown AES mode");
        }

        // Проверяем размер зашифрованных данных
        int cipherStart = HEADER_SIZE + ivLength;
        int cipherLength = encryptedData.length - cipherStart;

        if (cipherLength < 0 || (!mode.equals("CTR") &&
                (cipherLength < 16 || cipherLength % 16 != 0))) {
            throw new IllegalArgumentException("Invalid encrypted file format");
        }

        // Извлекаем IV или начальное значение счётчика
        byte[] iv = null;
        if (ivLength > 0) {
            iv = Arrays.copyOfRange(encryptedData, HEADER_SIZE, cipherStart);
        }

        // Извлекаем ciphertext
        byte[] cipherText = Arrays.copyOfRange(
                encryptedData, cipherStart, encryptedData.length
        );

        EncryptionResult result = new EncryptionResult(mode, cipherText, iv);

        // Расшифровываем данные выбранным режимом
        byte[] originalData;
        if (mode.equals("ECB")) {
            originalData = aesEcb.decrypt(result, key);
        } else if (mode.equals("CBC")) {
            originalData = aesCbc.decrypt(result, key);
        } else {
            originalData = aesCtr.decrypt(result, key);
        }

        // Восстанавливаем оригинальный файл
        Files.write(outputFile, originalData);
    }
}
