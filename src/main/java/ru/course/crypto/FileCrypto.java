package ru.course.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Контейнер шифрованного файла: CBC + PKCS#7, Encrypt-then-MAC (HMAC-SHA-256).
 * Формат пакета: MAGIC | algLen | alg | ivLen | iv | macLen | mac | ciphertext
 */
public final class FileCrypto {

    private static final byte[] MAGIC = {'V', 'L', 'T', '1'};
    private static final SecureRandom RANDOM = new SecureRandom();

    private FileCrypto() {}

    public static byte[] encrypt(byte[] plain, String algorithm, byte[] key) throws Exception {
        BlockCipher cipher = createCipher(algorithm, key);
        int bs = cipher.blockSize();

        byte[] iv = new byte[bs];
        RANDOM.nextBytes(iv);

        int pad = bs - (plain.length % bs);
        byte[] padded = Arrays.copyOf(plain, plain.length + pad);
        Arrays.fill(padded, plain.length, padded.length, (byte) pad);

        byte[] encrypted = new byte[padded.length];
        byte[] prev = iv.clone();
        for (int off = 0; off < padded.length; off += bs) {
            byte[] block = Arrays.copyOfRange(padded, off, off + bs);
            for (int i = 0; i < bs; i++) {
                block[i] ^= prev[i];
            }
            byte[] enc = cipher.encryptBlock(block);
            System.arraycopy(enc, 0, encrypted, off, bs);
            prev = enc;
        }

        byte[] algBytes = algorithm.toUpperCase().getBytes(StandardCharsets.US_ASCII);
        byte[] mac = hmac(macKey(key), concat(algBytes, iv, encrypted));

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(MAGIC);
        out.write(algBytes.length);
        out.write(algBytes);
        out.write(iv.length);
        out.write(iv);
        out.write(mac.length);
        out.write(mac);
        out.write(encrypted);
        return out.toByteArray();
    }

    public static byte[] decrypt(byte[] packageBytes, byte[] key) throws Exception {
        ByteBuffer buf = ByteBuffer.wrap(packageBytes);

        byte[] magic = new byte[4];
        buf.get(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new SecurityException("Неизвестный формат файла");
        }

        int algLen = buf.get() & 0xFF;
        if (algLen < 1 || algLen > 16) {
            throw new SecurityException("Некорректный алгоритм");
        }
        byte[] algBytes = new byte[algLen];
        buf.get(algBytes);
        String alg = new String(algBytes, StandardCharsets.US_ASCII);
        BlockCipher cipher = createCipher(alg, key);

        int ivLen = buf.get() & 0xFF;
        if (ivLen != cipher.blockSize()) {
            throw new SecurityException("Некорректный IV");
        }
        byte[] iv = new byte[ivLen];
        buf.get(iv);

        int macLen = buf.get() & 0xFF;
        if (macLen != 32 || buf.remaining() <= 0 || buf.remaining() % cipher.blockSize() != 0) {
            throw new SecurityException("Повреждённый пакет");
        }
        byte[] mac = new byte[macLen];
        buf.get(mac);
        byte[] encrypted = new byte[buf.remaining()];
        buf.get(encrypted);

        byte[] expected = hmac(macKey(key), concat(algBytes, iv, encrypted));
        if (!MessageDigest.isEqual(mac, expected)) {
            throw new SecurityException("Проверка целостности не пройдена: неверный ключ или файл изменён");
        }

        byte[] plain = new byte[encrypted.length];
        byte[] prev = iv.clone();
        int bs = cipher.blockSize();
        for (int off = 0; off < encrypted.length; off += bs) {
            byte[] block = Arrays.copyOfRange(encrypted, off, off + bs);
            byte[] dec = cipher.decryptBlock(block);
            for (int i = 0; i < dec.length; i++) {
                plain[off + i] = (byte) (dec[i] ^ prev[i]);
            }
            prev = block;
        }

        int pad = plain[plain.length - 1] & 0xFF;
        if (pad < 1 || pad > bs) {
            throw new SecurityException("Некорректное дополнение");
        }
        int bad = 0;
        for (int i = plain.length - pad; i < plain.length; i++) {
            bad |= (plain[i] & 0xFF) ^ pad;
        }
        if (bad != 0) {
            throw new SecurityException("Некорректное дополнение");
        }
        return Arrays.copyOf(plain, plain.length - pad);
    }

    private static BlockCipher createCipher(String name, byte[] key) {
        return switch (name.toUpperCase()) {
            case "CAMELLIA" -> new Camellia(key);
            case "RC5" -> new RC5(key);
            default -> throw new IllegalArgumentException("Поддерживаются Camellia и RC5");
        };
    }

    private static byte[] macKey(byte[] key) throws Exception {
        return MessageDigest.getInstance("SHA-256")
                .digest(concat(key, "vault-integrity".getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    private static byte[] concat(byte[]... parts) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.write(p);
        }
        return out.toByteArray();
    }
}
