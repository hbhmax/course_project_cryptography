package ru.course.crypto;

/** Минимальный интерфейс блочного симметричного шифра. */
public interface BlockCipher {
    int blockSize();
    byte[] encryptBlock(byte[] block);
    byte[] decryptBlock(byte[] block);
    String name();
}
