
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class AesCbc implements AesMode {

    private static final String MODE_NAME = "CBC";
    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";

    @Override
    public String getName() {
        return MODE_NAME;
    }

    // Шифрование данных
    @Override
    public EncryptionResult encrypt(byte[] plaintext, byte[] key) throws Exception {

        if (plaintext == null) {
            throw new IllegalArgumentException("Plaintext cannot be null");
        }

        KeyGenerator.validateKey(key);

        // Генерируем случайный IV размером 16 байт
        byte[] iv = CryptoUtils.randomBytes(CryptoUtils.AES_BLOCK_SIZE);

        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        IvParameterSpec ivParameter = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        cipher.init(
                Cipher.ENCRYPT_MODE,
                secretKey,
                ivParameter
        );

        byte[] cipherText = cipher.doFinal(plaintext);

        return new EncryptionResult(MODE_NAME, cipherText, iv);
    }

    // Расшифрование данных
    @Override
    public byte[] decrypt(EncryptionResult result, byte[] key) throws Exception {

        if (result == null) {
            throw new IllegalArgumentException("EncryptionResult cannot be null");
        }

        if (!MODE_NAME.equals(result.getModeName())) {
            throw new IllegalArgumentException("Incorrect encryption mode");
        }

        KeyGenerator.validateKey(key);

        byte[] iv = result.getIvOrNonce();

        if (iv == null || iv.length != CryptoUtils.AES_BLOCK_SIZE) {
            throw new IllegalArgumentException("Invalid IV");
        }

        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        IvParameterSpec ivParameter = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);

        cipher.init(
                Cipher.DECRYPT_MODE,
                secretKey,
                ivParameter
        );

        return cipher.doFinal(result.getCipherText());
    }
}