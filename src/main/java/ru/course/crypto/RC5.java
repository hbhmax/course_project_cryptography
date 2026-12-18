package ru.course.crypto;

/** Самостоятельная реализация RC5-32/12/16 (32-битное слово, 12 раундов, ключ 16 байт). */
public final class RC5 implements BlockCipher {
    private static final long MASK = 0xffff_ffffL;
    private static final long P = 0xB7E15163L, Q = 0x9E3779B9L;
    private final long[] s;

    public RC5(byte[] key) {
        if (key == null || key.length != 16) throw new IllegalArgumentException("RC5-32/12/16 требует ключ 16 байт");
        int c = 4, t = 2 * (12 + 1);
        long[] l = new long[c];
        for (int i = key.length - 1; i >= 0; i--) l[i / 4] = ((l[i / 4] << 8) + (key[i] & 255)) & MASK;
        s = new long[t]; s[0] = P;
        for (int i = 1; i < t; i++) s[i] = (s[i - 1] + Q) & MASK;
        long a = 0, b = 0; int i = 0, j = 0;
        for (int k = 0; k < 3 * Math.max(t, c); k++) {
            a = s[i] = Integer.toUnsignedLong(Integer.rotateLeft((int)((s[i] + a + b) & MASK), 3));
            b = l[j] = Integer.toUnsignedLong(Integer.rotateLeft((int)((l[j] + a + b) & MASK), (int)((a + b) & 31)));
            i = (i + 1) % t; j = (j + 1) % c;
        }
    }
    public int blockSize() { return 8; }
    public String name() { return "RC5"; }
    public byte[] encryptBlock(byte[] in) {
        check(in); long a = get32(in,0), b = get32(in,4);
        a = (a + s[0]) & MASK; b = (b + s[1]) & MASK;
        for (int i=1;i<=12;i++) { a = (Integer.rotateLeft((int)(a ^ b),(int)(b&31)) + s[2*i]) & MASK; b = (Integer.rotateLeft((int)(b ^ a),(int)(a&31)) + s[2*i+1]) & MASK; }
        byte[] out=new byte[8]; put32(out,0,a); put32(out,4,b); return out;
    }
    public byte[] decryptBlock(byte[] in) {
        check(in); long a=get32(in,0), b=get32(in,4);
        for(int i=12;i>=1;i--){ b=Integer.toUnsignedLong(Integer.rotateRight((int)((b-s[2*i+1])&MASK),(int)(a&31))) ^ a; a=Integer.toUnsignedLong(Integer.rotateRight((int)((a-s[2*i])&MASK),(int)(b&31))) ^ b; }
        b=(b-s[1])&MASK; a=(a-s[0])&MASK;
        byte[] out=new byte[8]; put32(out,0,a); put32(out,4,b); return out;
    }
    private static long get32(byte[] b,int o){return ((long)b[o]&255)|(((long)b[o+1]&255)<<8)|(((long)b[o+2]&255)<<16)|(((long)b[o+3]&255)<<24);}
    private static void put32(byte[] b,int o,long v){for(int i=0;i<4;i++)b[o+i]=(byte)(v >>> (8*i));}
    private static void check(byte[] b){if(b==null||b.length!=8)throw new IllegalArgumentException("Блок RC5 должен содержать 8 байт");}
}
