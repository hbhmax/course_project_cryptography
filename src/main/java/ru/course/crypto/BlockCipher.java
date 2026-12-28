package ru.course.crypto;

public interface BlockCipher {
    int blockSize();
    byte[] encryptBlock(byte[] block);
    byte[] decryptBlock(byte[] block);
    String name();
}
