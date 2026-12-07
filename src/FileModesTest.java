import java.nio.file.*;
import java.util.Arrays;
import java.util.Random;

public class FileModesTest {
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("aes-file-test");
        Path in = dir.resolve("original"), enc = dir.resolve("encrypted"), out = dir.resolve("restored");
        FileEncryptionService service = new FileEncryptionService();
        int count = 0;
        try {
            for (String mode : new String[]{"ECB", "CBC", "CTR"}) {
                for (int bits : new int[]{128,192,256}) {
                    byte[] key = KeyGenerator.generateKey(bits / 8);
                    for (int size : new int[]{0,1,15,16,17,1024,65537}) {
                        byte[] original = new byte[size];
                        new Random(42).nextBytes(original);
                        Files.write(in, original);
                        service.encryptFile(in, enc, key, mode);
                        service.decryptFile(enc, out, key);
                        if (!Arrays.equals(original, Files.readAllBytes(out))) throw new AssertionError(mode + " " + bits + " " + size);
                        count++;
                    }
                }
            }
            byte[] key = KeyGenerator.generateKey();
            byte[] original = {1,2,3};
            EncryptionResult old = new AesCbc().encrypt(original, key);
            byte[] legacy = new byte[16 + old.getCipherText().length];
            System.arraycopy(old.getIvOrNonce(),0,legacy,0,16);
            System.arraycopy(old.getCipherText(),0,legacy,16,old.getCipherText().length);
            Files.write(enc,legacy);
            service.decryptFile(enc,out,key);
            if (!Arrays.equals(original, Files.readAllBytes(out))) throw new AssertionError("Legacy CBC");
            System.out.println(count + " round trips and legacy CBC passed");
        } finally {
            Files.deleteIfExists(in); Files.deleteIfExists(enc); Files.deleteIfExists(out); Files.deleteIfExists(dir);
        }
    }
}
