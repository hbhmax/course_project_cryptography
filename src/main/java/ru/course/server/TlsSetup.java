package ru.course.server;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.Base64;

final class TlsSetup {
    private TlsSetup() { }

    static SSLContext load(Path dataDir) throws Exception {
        Files.createDirectories(dataDir);
        Path store = dataDir.resolve("server.p12");
        char[] password = System.getenv().getOrDefault("VAULT_KEYSTORE_PASSWORD", "vault-local").toCharArray();
        if (!Files.exists(store)) generate(store, new String(password));

        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, password);
        }
        Certificate certificate = keys.getCertificate("vault");
        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n";
        Path exported = dataDir.resolve("server.crt");
        Files.writeString(exported, pem);
        System.out.println("Сертификат для клиентов: " + exported.toAbsolutePath());

        KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(keys, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(factory.getKeyManagers(), null, null);
        return context;
    }

    private static void generate(Path store, String password) throws IOException, InterruptedException {
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        int code = new ProcessBuilder(keytool, "-genkeypair", "-alias", "vault",
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "825",
                "-dname", "CN=CryptoVault", "-ext", "SAN=dns:localhost,ip:127.0.0.1",
                "-storetype", "PKCS12", "-keystore", store.toString(),
                "-storepass", password, "-keypass", password)
                .inheritIO().start().waitFor();
        if (code != 0) throw new IOException("keytool завершился с кодом " + code);
    }
}
