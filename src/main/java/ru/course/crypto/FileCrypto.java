package ru.course.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.function.LongConsumer;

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

    /* ===== Потоковая обработка файлов: тот же формат контейнера, память не зависит от размера ===== */

    private static final int CHUNK = 64 * 1024;

    /** Шифрует файл in в контейнер out. progress получает число обработанных байт и может прервать работу исключением. */
    public static void encryptFile(Path in, Path out, String algorithm, byte[] key, LongConsumer progress) throws Exception {
        BlockCipher cipher = createCipher(algorithm, key);
        int bs = cipher.blockSize();
        byte[] iv = new byte[bs];
        RANDOM.nextBytes(iv);
        byte[] algBytes = algorithm.toUpperCase().getBytes(StandardCharsets.US_ASCII);
        Mac mac = newMac(key);
        mac.update(algBytes);
        mac.update(iv);

        try (InputStream is = Files.newInputStream(in);
             RandomAccessFile os = new RandomAccessFile(out.toFile(), "rw")) {
            os.setLength(0);
            os.write(MAGIC);
            os.write(algBytes.length);
            os.write(algBytes);
            os.write(iv.length);
            os.write(iv);
            os.write(32);
            long macOffset = os.getFilePointer();
            os.write(new byte[32]); // место под MAC, заполняется в конце

            byte[] buf = new byte[CHUNK + bs];
            byte[] prev = iv;
            long done = 0;
            boolean last;
            do {
                int n = is.readNBytes(buf, 0, CHUNK);
                done += n;
                last = n < CHUNK;
                if (last) { // дополнение PKCS#7
                    int pad = bs - (n % bs);
                    Arrays.fill(buf, n, n + pad, (byte) pad);
                    n += pad;
                }
                for (int off = 0; off < n; off += bs) {
                    byte[] block = Arrays.copyOfRange(buf, off, off + bs);
                    for (int i = 0; i < bs; i++) block[i] ^= prev[i];
                    prev = cipher.encryptBlock(block);
                    System.arraycopy(prev, 0, buf, off, bs);
                }
                mac.update(buf, 0, n);
                os.write(buf, 0, n);
                progress.accept(done);
            } while (!last);

            os.seek(macOffset);
            os.write(mac.doFinal());
        }
    }

    /** Проверяет HMAC всего контейнера и только после этого расшифровывает его в out. */
    public static void decryptFile(Path in, Path out, byte[] key, LongConsumer progress) throws Exception {
        String alg;
        byte[] iv, mac;
        long bodyOffset, bodyLength;
        BlockCipher cipher;
        try (RandomAccessFile f = new RandomAccessFile(in.toFile(), "r")) {
            byte[] magic = new byte[4];
            f.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) throw new SecurityException("Неизвестный формат файла");
            int algLen = f.readUnsignedByte();
            if (algLen < 1 || algLen > 16) throw new SecurityException("Некорректный алгоритм");
            byte[] algBytes = new byte[algLen];
            f.readFully(algBytes);
            alg = new String(algBytes, StandardCharsets.US_ASCII);
            cipher = createCipher(alg, key);
            if (f.readUnsignedByte() != cipher.blockSize()) throw new SecurityException("Некорректный IV");
            iv = new byte[cipher.blockSize()];
            f.readFully(iv);
            if (f.readUnsignedByte() != 32) throw new SecurityException("Повреждённый пакет");
            mac = new byte[32];
            f.readFully(mac);
            bodyOffset = f.getFilePointer();
            bodyLength = f.length() - bodyOffset;
        }
        int bs = cipher.blockSize();
        if (bodyLength <= 0 || bodyLength % bs != 0) throw new SecurityException("Повреждённый пакет");

        byte[] buf = new byte[CHUNK];
        Mac check = newMac(key);
        check.update(alg.getBytes(StandardCharsets.US_ASCII));
        check.update(iv);
        try (InputStream is = Files.newInputStream(in)) {
            is.skipNBytes(bodyOffset);
            for (int n; (n = is.readNBytes(buf, 0, CHUNK)) > 0; ) {
                check.update(buf, 0, n);
                progress.accept(0);
            }
        }
        if (!MessageDigest.isEqual(mac, check.doFinal())) {
            throw new SecurityException("Проверка целостности не пройдена: неверный ключ или файл изменён");
        }

        try (InputStream is = Files.newInputStream(in); OutputStream os = Files.newOutputStream(out)) {
            is.skipNBytes(bodyOffset);
            byte[] prev = iv;
            long done = 0;
            for (int n; (n = is.readNBytes(buf, 0, CHUNK)) > 0; ) {
                for (int off = 0; off < n; off += bs) {
                    byte[] block = Arrays.copyOfRange(buf, off, off + bs);
                    byte[] dec = cipher.decryptBlock(block);
                    for (int i = 0; i < bs; i++) buf[off + i] = (byte) (dec[i] ^ prev[i]);
                    prev = block;
                }
                done += n;
                int len = n;
                if (done == bodyLength) { // снять дополнение с последнего блока
                    int pad = buf[n - 1] & 0xFF;
                    if (pad < 1 || pad > bs) throw new SecurityException("Некорректное дополнение");
                    for (int i = n - pad; i < n; i++) {
                        if ((buf[i] & 0xFF) != pad) throw new SecurityException("Некорректное дополнение");
                    }
                    len -= pad;
                }
                os.write(buf, 0, len);
                progress.accept(done);
            }
        }
    }

    private static Mac newMac(byte[] key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey(key), "HmacSHA256"));
        return mac;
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
