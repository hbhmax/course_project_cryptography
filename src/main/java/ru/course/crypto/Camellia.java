package ru.course.crypto;

import java.math.BigInteger;

/** Camellia-128: 128-битный блок, 128-битный ключ, 18 раундов. Реализация по RFC 3713. */
public final class Camellia implements BlockCipher {
    private static final int[] S1 = {
112,130,44,236,179,39,192,229,228,133,87,53,234,12,174,65,35,239,107,147,69,25,165,33,237,14,79,78,29,101,146,189,
134,184,175,143,124,235,31,206,62,48,220,95,94,197,11,26,166,225,57,202,213,71,93,61,217,1,90,214,81,86,108,77,
139,13,154,102,251,204,176,45,116,18,43,32,240,177,132,153,223,76,203,194,52,126,118,5,109,183,169,49,209,23,4,215,
20,88,58,97,222,27,17,28,50,15,156,22,83,24,242,34,254,68,207,178,195,181,122,145,36,8,232,168,96,252,105,80,
170,208,160,125,161,137,98,151,84,91,30,149,224,255,100,210,16,196,0,72,163,247,117,219,138,3,230,218,9,63,221,148,
135,92,131,2,205,74,144,51,115,103,246,243,157,127,191,226,82,155,216,38,200,55,198,59,129,150,111,75,19,190,99,46,
233,121,167,140,159,110,188,142,41,245,249,182,47,253,180,89,120,152,6,106,231,70,113,186,212,37,171,66,136,162,141,250,
114,7,185,85,248,238,172,10,54,73,42,104,60,56,241,164,64,40,211,123,187,201,67,193,21,227,173,244,119,199,128,158};
    private static final long[] SIGMA = {0xA09E667F3BCC908BL,0xB67AE8584CAA73B2L,0xC6EF372FE94F82BEL,0x54FF53A5F1D36F1CL,0x10E527FADE682D1DL,0xB05688C2B3E6C1FDL};
    private final long[] k = new long[18];
    private final long kw1,kw2,kw3,kw4,ke1,ke2,ke3,ke4;
    private static final BigInteger MASK128=BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);

    public Camellia(byte[] key) {
        if(key==null||key.length!=16) throw new IllegalArgumentException("Camellia-128 требует ключ 16 байт");
        BigInteger kl=new BigInteger(1,key), ka;
        long d1=kl.shiftRight(64).longValue(), d2=kl.longValue();
        d2 ^= f(d1,SIGMA[0]); d1 ^= f(d2,SIGMA[1]);
        d1 ^= kl.shiftRight(64).longValue(); d2 ^= kl.longValue();
        d2 ^= f(d1,SIGMA[2]); d1 ^= f(d2,SIGMA[3]);
        ka=BigInteger.valueOf(d1).and(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)).shiftLeft(64).or(unsigned(d2));
        kw1=half(kl,0); kw2=half(kl,0,true);
        setPair(0,ka,0); setPair(2,kl,15); setPair(4,ka,15);
        long[] p30=pair(ka,30); ke1=p30[0]; ke2=p30[1];
        setPair(6,kl,45); k[8]=half(ka,45); k[9]=half(kl,60); k[10]=half(ka,60); k[11]=half(ka,60,true);
        long[] p77=pair(kl,77); ke3=p77[0]; ke4=p77[1];
        setPair(12,kl,94); setPair(14,ka,94); setPair(16,kl,111);
        long[] p111=pair(ka,111); kw3=p111[0]; kw4=p111[1];
        // k[0..17] are k1..k18; RFC 3713's k10 is low half of KL<<<60.
        k[9]=half(kl,60,true); k[10]=half(ka,60); k[11]=half(ka,60,true);
    }
    private static BigInteger unsigned(long x){byte[] b=new byte[9];for(int i=0;i<8;i++)b[8-i]=(byte)(x >>> (8*i));return new BigInteger(b);}
    private static BigInteger rot(BigInteger x,int n){return x.shiftLeft(n).or(x.shiftRight(128-n)).and(MASK128);}
    private static long half(BigInteger x,int n){return rot(x,n).shiftRight(64).longValue();}
    private static long half(BigInteger x,int n,boolean low){return rot(x,n).longValue();}
    private static long[] pair(BigInteger x,int n){BigInteger r=rot(x,n);return new long[]{r.shiftRight(64).longValue(),r.longValue()};}
    private void setPair(int i,BigInteger x,int n){long[] p=pair(x,n);k[i]=p[0];k[i+1]=p[1];}
    public int blockSize(){return 16;} public String name(){return "Camellia";}
    public byte[] encryptBlock(byte[] in){check(in);long l=read(in,0)^kw1,r=read(in,8)^kw2;
        for(int i=0;i<18;i++){if((i&1)==0)r^=f(l,k[i]);else l^=f(r,k[i]);if(i==5){l=fl(l,ke1);r=flInv(r,ke2);}if(i==11){l=fl(l,ke3);r=flInv(r,ke4);}}
        byte[] out=new byte[16];write(out,0,r^kw3);write(out,8,l^kw4);return out;}
    public byte[] decryptBlock(byte[] in){check(in);long r=read(in,0)^kw3,l=read(in,8)^kw4;
        for(int i=17;i>=0;i--){if((i&1)==1)l^=f(r,k[i]);else r^=f(l,k[i]);if(i==12){l=flInv(l,ke3);r=fl(r,ke4);}if(i==6){l=flInv(l,ke1);r=fl(r,ke2);}}
        byte[] out=new byte[16];write(out,0,l^kw1);write(out,8,r^kw2);return out;}
    private static long f(long x,long key){long v=x^key;int[] t=new int[8];for(int i=0;i<8;i++){int b=(int)(v >>> (56-8*i))&255;int s;if(i==0||i==7)s=S1[b];else if(i==1||i==4)s=((S1[b]<<1)|(S1[b]>>>7))&255;else if(i==2||i==5)s=((S1[b]>>>1)|(S1[b]<<7))&255;else s=S1[((b<<1)|(b>>>7))&255];t[i]=s;}
        int[] y={t[0]^t[2]^t[3]^t[5]^t[6]^t[7],t[0]^t[1]^t[3]^t[4]^t[6]^t[7],t[0]^t[1]^t[2]^t[4]^t[5]^t[7],t[1]^t[2]^t[3]^t[4]^t[5]^t[6],t[0]^t[1]^t[5]^t[6]^t[7],t[1]^t[2]^t[4]^t[6]^t[7],t[2]^t[3]^t[4]^t[5]^t[7],t[0]^t[3]^t[4]^t[5]^t[6]};long out=0;for(int b:y)out=(out<<8)|(b&255L);return out;}
    private static long fl(long x,long key){int x1=(int)(x>>>32),x2=(int)x,k1=(int)(key>>>32),k2=(int)key;x2^=Integer.rotateLeft(x1&k1,1);x1^=x2|k2;return ((long)x1<<32)|(x2&0xffffffffL);}
    private static long flInv(long x,long key){int y1=(int)(x>>>32),y2=(int)x,k1=(int)(key>>>32),k2=(int)key;y1^=y2|k2;y2^=Integer.rotateLeft(y1&k1,1);return ((long)y1<<32)|(y2&0xffffffffL);}
    private static long read(byte[] b,int o){long x=0;for(int i=0;i<8;i++)x=(x<<8)|(b[o+i]&255L);return x;}
    private static void write(byte[] b,int o,long x){for(int i=7;i>=0;i--){b[o+i]=(byte)x;x>>>=8;}}
    private static void check(byte[] b){if(b==null||b.length!=16)throw new IllegalArgumentException("Блок Camellia должен содержать 16 байт");}
}
