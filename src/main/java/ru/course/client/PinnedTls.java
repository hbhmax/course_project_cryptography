package ru.course.client;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;

final class PinnedTls {
    private PinnedTls() { }

    static SSLContext context() throws Exception {
        Path file = findCertificate();
        X509Certificate pinned;
        try (InputStream in = Files.newInputStream(file)) {
            pinned = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[]{new PinnedTrustManager(pinned)}, null);
        return context;
    }

    private static Path findCertificate() throws IOException {
        for (String candidate : new String[]{
                System.getProperty("vault.cert"), "server.crt", "vault-data/server.crt"}) {
            if (candidate != null && Files.isRegularFile(Path.of(candidate))) return Path.of(candidate);
        }
        throw new IOException("Не найден сертификат server.crt. Запустите сервер и скопируйте "
                + "vault-data/server.crt в папку проекта на этом компьютере");
    }

    private static final class PinnedTrustManager extends X509ExtendedTrustManager {
        private final X509Certificate pinned;

        PinnedTrustManager(X509Certificate pinned) {
            this.pinned = pinned;
        }

        private void check(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0
                    || !Arrays.equals(chain[0].getEncoded(), pinned.getEncoded())) {
                throw new CertificateException("Сертификат сервера не совпадает с server.crt");
            }
            chain[0].checkValidity();
        }

        @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { check(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { check(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { check(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { deny(); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { deny(); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { deny(); }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }

        private static void deny() throws CertificateException {
            throw new CertificateException("Клиентские сертификаты не используются");
        }
    }
}
