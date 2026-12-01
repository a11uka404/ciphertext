import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class AesCtr implements AesMode {

    private static final String MODE_NAME = "CTR";
    private static final String TRANSFORMATION = "AES/CTR/NoPadding";

    private static final int NONCE_SIZE = 12;
    private static final int COUNTER_SIZE = 4;

    @Override
    public String getName() {
        return MODE_NAME;
    }

    @Override
    public EncryptionResult encrypt(byte[] plaintext, byte[] key)
            throws Exception {

        if (plaintext == null) {
            throw new IllegalArgumentException("Plaintext cannot be null");
        }

        KeyGenerator.validateKey(key);

        byte[] nonce = CryptoUtils.randomBytes(NONCE_SIZE);
        byte[] counter = new byte[COUNTER_SIZE];

        byte[] iv = new byte[CryptoUtils.AES_BLOCK_SIZE];

        System.arraycopy(nonce, 0, iv, 0, NONCE_SIZE);
        System.arraycopy(counter, 0, iv, NONCE_SIZE, COUNTER_SIZE);

        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);

        byte[] cipherText = cipher.doFinal(plaintext);

        return new EncryptionResult(MODE_NAME, cipherText, iv);
    }

    @Override
    public byte[] decrypt(EncryptionResult result, byte[] key)
            throws Exception {

        if (result == null) {
            throw new IllegalArgumentException(
                    "Encryption result cannot be null"
            );
        }

        if (!MODE_NAME.equals(result.getModeName())) {
            throw new IllegalArgumentException("Invalid encryption mode");
        }

        KeyGenerator.validateKey(key);

        byte[] iv = result.getIvOrNonce();

        if (iv == null || iv.length != CryptoUtils.AES_BLOCK_SIZE) {
            throw new IllegalArgumentException("Invalid CTR IV");
        }

        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);

        return cipher.doFinal(result.getCipherText());
    }
}