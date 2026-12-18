package ru.course.crypto;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class CryptoTest {
 @Test void rc5KnownVector(){byte[] k=new byte[16],p=new byte[8];assertEquals("21a5dbee154b8f6d",java.util.HexFormat.of().formatHex(new RC5(k).encryptBlock(p)));}
 @Test void camelliaRfcVector(){byte[] k=java.util.HexFormat.of().parseHex("0123456789abcdeffedcba9876543210");assertEquals("67673138549669730857065648eabe43",java.util.HexFormat.of().formatHex(new Camellia(k).encryptBlock(k)));}
 @Test void rc5RoundTrip(){byte[] k=new byte[16],p=new byte[8];for(int i=0;i<k.length;i++)k[i]=(byte)i;for(int i=0;i<p.length;i++)p[i]=(byte)(i*3);RC5 c=new RC5(k);assertArrayEquals(p,c.decryptBlock(c.encryptBlock(p)));}
 @Test void camelliaRoundTrip(){byte[] k=new byte[16],p=new byte[16];for(int i=0;i<16;i++){k[i]=(byte)i;p[i]=(byte)(15-i);}Camellia c=new Camellia(k);assertArrayEquals(p,c.decryptBlock(c.encryptBlock(p)));}
 @Test void filePackageRoundTrip()throws Exception{byte[] k=new byte[16],p="Тестовый файл".getBytes(java.nio.charset.StandardCharsets.UTF_8);assertArrayEquals(p,FileCrypto.decrypt(FileCrypto.encrypt(p,"RC5",k),k));assertArrayEquals(p,FileCrypto.decrypt(FileCrypto.encrypt(p,"Camellia",k),k));}
 @Test void tamperingDetected()throws Exception{byte[] k=new byte[16],x=FileCrypto.encrypt(new byte[]{1,2,3},"RC5",k);x[x.length-1]^=1;assertThrows(SecurityException.class,()->FileCrypto.decrypt(x,k));}
}
