package ru.course.server;

import com.google.gson.*;
import com.sun.net.httpserver.*;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/**
 * Асинхронный REST-сервер защищённого файлового хранилища.
 * Хранит только зашифрованные пакеты; пароли — в виде PBKDF2-хеша.
 */
public final class VaultServer {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final int PBKDF2_ITERATIONS = 210_000;

    private final Path root;
    private final Map<String, User> users = new ConcurrentHashMap<>();
    private final Map<String, String> tokens = new ConcurrentHashMap<>();
    // пул растёт по нагрузке: медленная передача одного клиента не блокирует остальных
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private HttpServer server;

    private record User(String salt, String hash) {}
    private record FileMeta(String id, String name, String algorithm, long size, String created) {}

    public VaultServer(Path root) {
        this.root = root.toAbsolutePath().normalize();
    }

    public void start(int port) throws Exception {
        Files.createDirectories(root.resolve("users"));
        loadUsers();
        server = HttpServer.create(new InetSocketAddress(port), 0); // сначала занять порт
        cleanupIncomplete();
        server.setExecutor(pool);
        server.createContext("/api/", this::dispatch);
        server.start();
        System.out.println("Vault server listening on http://localhost:" + port);
        System.out.println("Data directory: " + root);
    }

    private void dispatch(HttpExchange exchange) {
        CompletableFuture.runAsync(() -> {
            try {
                handle(exchange);
            } catch (Exception e) {
                try {
                    sendJson(exchange, 400, obj("error", safe(e.getMessage())));
                } catch (Exception ignored) {
                }
            } finally {
                exchange.close();
            }
        }, pool);
    }

    private void handle(HttpExchange x) throws Exception {
        String method = x.getRequestMethod();
        String path = x.getRequestURI().getPath();

        // --- registration ---
        if (path.equals("/api/register") && method.equals("POST")) {
            JsonObject j = bodyJson(x);
            String login = required(j, "login");
            String pass = required(j, "password");
            if (!login.matches("[A-Za-z0-9_.-]{3,40}") || pass.length() < 8) {
                sendJson(x, 400, obj("error", "Логин: 3–40 символов [A-Za-z0-9_.-]; пароль: не менее 8 символов"));
                return;
            }
            if (users.containsKey(login)) {
                sendJson(x, 409, obj("error", "Логин уже занят"));
                return;
            }
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            User u = new User(
                    Base64.getEncoder().encodeToString(salt),
                    hash(pass.toCharArray(), salt));
            if (users.putIfAbsent(login, u) != null) {
                sendJson(x, 409, obj("error", "Логин уже занят"));
                return;
            }
            saveUsers();
            Files.createDirectories(userDir(login));
            sendJson(x, 201, obj("message", "Пользователь зарегистрирован"));
            return;
        }

        // --- login ---
        if (path.equals("/api/login") && method.equals("POST")) {
            JsonObject j = bodyJson(x);
            String login = required(j, "login");
            String pass = required(j, "password");
            User u = users.get(login);
            if (u == null) {
                sendJson(x, 401, obj("error", "Неверный логин или пароль"));
                return;
            }
            byte[] expected = Base64.getDecoder().decode(u.hash);
            byte[] actual = Base64.getDecoder().decode(hash(pass.toCharArray(), Base64.getDecoder().decode(u.salt)));
            if (!MessageDigest.isEqual(expected, actual)) {
                sendJson(x, 401, obj("error", "Неверный логин или пароль"));
                return;
            }
            String token = UUID.randomUUID() + UUID.randomUUID().toString();
            tokens.put(token, login);
            sendJson(x, 200, obj("token", token));
            return;
        }

        // --- authenticated endpoints ---
        String login = authenticated(x);
        if (login == null) {
            sendJson(x, 401, obj("error", "Требуется действительный токен авторизации"));
            return;
        }

        // list files
        if (path.equals("/api/files") && method.equals("GET")) {
            JsonArray arr = new JsonArray();
            Path dir = userDir(login);
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "*.json")) {
                for (Path p : ds) {
                    FileMeta m;
                    try {
                        m = GSON.fromJson(Files.readString(p), FileMeta.class);
                    } catch (NoSuchFileException | JsonParseException e) {
                        continue; // файл только что удалён другим клиентом или повреждён
                    }
                    if (m == null) continue;
                    JsonObject o = GSON.toJsonTree(m).getAsJsonObject();
                    o.addProperty("absoluteDirectory", dir.toAbsolutePath().toString());
                    arr.add(o);
                }
            }
            sendJson(x, 200, obj("files", arr));
            return;
        }

        // upload
        if (path.equals("/api/files") && method.equals("POST")) {
            String name = new String(
                    Base64.getUrlDecoder().decode(requiredHeader(x, "X-Filename")),
                    StandardCharsets.UTF_8);
            String alg = requiredHeader(x, "X-Algorithm");
            if (!alg.equals("CAMELLIA") && !alg.equals("RC5")) {
                sendJson(x, 400, obj("error", "Неизвестный алгоритм (ожидается CAMELLIA или RC5)"));
                return;
            }
            String declared = x.getRequestHeaders().getFirst("Content-Length");
            long length = declared == null ? -1 : Long.parseLong(declared);
            if (length < 20) {
                sendJson(x, 400, obj("error", "Некорректный пакет файла"));
                return;
            }
            String id = UUID.randomUUID().toString();
            Path dir = userDir(login);
            Path part = dir.resolve(id + ".part");
            try {
                long received;
                try (OutputStream out = Files.newOutputStream(part, StandardOpenOption.CREATE_NEW)) {
                    received = x.getRequestBody().transferTo(out);
                }
                if (received != length) {
                    throw new IOException("Загрузка прервана клиентом");
                }
                Files.move(part, dir.resolve(id + ".vlt"), StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(part); // недокачанные данные не сохраняются
            }
            FileMeta meta = new FileMeta(
                    id,
                    Paths.get(name).getFileName().toString(),
                    alg,
                    length,
                    Instant.now().toString());
            writeAtomically(dir.resolve(id + ".json"), GSON.toJson(meta));
            sendJson(x, 201, obj("id", id, "message", "Зашифрованный файл сохранён"));
            return;
        }

        // download / delete by id
        if (path.startsWith("/api/files/")) {
            String id = path.substring("/api/files/".length());
            if (!id.matches("[0-9a-fA-F-]{36}")) {
                sendJson(x, 404, obj("error", "Файл не найден"));
                return;
            }
            Path dir = userDir(login);
            Path bin = dir.resolve(id + ".vlt");
            Path metaPath = dir.resolve(id + ".json");
            if (!Files.exists(metaPath) || !Files.exists(bin)) {
                sendJson(x, 404, obj("error", "Файл не найден"));
                return;
            }

            if (method.equals("GET")) {
                try (InputStream in = Files.newInputStream(bin)) {
                    long size = Files.size(bin);
                    x.getResponseHeaders().set("Content-Type", "application/octet-stream");
                    x.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + id + ".vlt\"");
                    x.sendResponseHeaders(200, size);
                    in.transferTo(x.getResponseBody());
                } catch (NoSuchFileException e) {
                    sendJson(x, 404, obj("error", "Файл не найден"));
                }
                return;
            }

            if (method.equals("DELETE")) {
                Files.deleteIfExists(metaPath); // сначала убрать из списка
                Files.deleteIfExists(bin);
                sendJson(x, 200, obj("message", "Файл удалён"));
                return;
            }
        }

        sendJson(x, 404, obj("error", "Маршрут не найден"));
    }

    private String authenticated(HttpExchange x) {
        String h = x.getRequestHeaders().getFirst("Authorization");
        if (h == null || !h.startsWith("Bearer ")) {
            return null;
        }
        return tokens.get(h.substring(7));
    }

    private Path userDir(String login) throws IOException {
        try {
            String id = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256")
                            .digest(login.getBytes(StandardCharsets.UTF_8)));
            Path p = root.resolve("users").resolve(id).normalize();
            if (!p.startsWith(root)) {
                throw new SecurityException("Path traversal blocked");
            }
            Files.createDirectories(p);
            return p;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void loadUsers() throws IOException {
        Path p = root.resolve("users.json");
        if (Files.exists(p)) {
            JsonObject o = JsonParser.parseString(Files.readString(p)).getAsJsonObject();
            for (String k : o.keySet()) {
                users.put(k, GSON.fromJson(o.get(k), User.class));
            }
        }
    }

    private synchronized void saveUsers() throws IOException {
        JsonObject o = new JsonObject();
        users.forEach((k, v) -> o.add(k, GSON.toJsonTree(v)));
        writeAtomically(root.resolve("users.json"), GSON.toJson(o));
    }

    private static void writeAtomically(Path target, String text) throws IOException {
        Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
        Files.writeString(tmp, text);
        Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    /** Удаляет остатки загрузок, прерванных аварийной остановкой сервера. */
    private void cleanupIncomplete() throws IOException {
        try (var paths = Files.walk(root.resolve("users"))) {
            for (Path p : paths.filter(Files::isRegularFile).toList()) {
                String n = p.getFileName().toString();
                boolean orphan = n.endsWith(".vlt")
                        && !Files.exists(p.resolveSibling(n.substring(0, n.length() - 4) + ".json"));
                if (n.endsWith(".part") || n.endsWith(".tmp") || orphan) Files.delete(p);
            }
        }
    }

    private static String hash(char[] pass, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(pass, salt, PBKDF2_ITERATIONS, 256);
            byte[] b = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            spec.clearPassword();
            Arrays.fill(pass, '\0');
            return Base64.getEncoder().encodeToString(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static JsonObject bodyJson(HttpExchange x) throws IOException {
        return JsonParser.parseString(
                new String(x.getRequestBody().readNBytes(64 * 1024), StandardCharsets.UTF_8)
        ).getAsJsonObject();
    }

    private static String required(JsonObject j, String k) {
        if (!j.has(k) || j.get(k).isJsonNull()) {
            throw new IllegalArgumentException("Отсутствует поле " + k);
        }
        return j.get(k).getAsString();
    }

    private static String requiredHeader(HttpExchange x, String k) {
        String v = x.getRequestHeaders().getFirst(k);
        if (v == null) {
            throw new IllegalArgumentException("Отсутствует заголовок " + k);
        }
        return v;
    }

    private static JsonObject obj(Object... kv) {
        JsonObject o = new JsonObject();
        for (int i = 0; i < kv.length; i += 2) {
            Object v = kv[i + 1];
            o.add(String.valueOf(kv[i]),
                    v instanceof JsonElement ? (JsonElement) v : new Gson().toJsonTree(v));
        }
        return o;
    }

    private static String safe(String s) {
        return s == null ? "Ошибка запроса" : s;
    }

    private static void sendJson(HttpExchange x, int status, JsonObject o) throws IOException {
        byte[] b = GSON.toJson(o).getBytes(StandardCharsets.UTF_8);
        if (status >= 400) { // дочитать тело, иначе клиент получит обрыв соединения вместо ответа
            x.getRequestBody().transferTo(OutputStream.nullOutputStream());
        }
        x.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        x.sendResponseHeaders(status, b.length);
        x.getResponseBody().write(b);
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        Path data = args.length > 1 ? Path.of(args[1]) : Path.of("vault-data");
        new VaultServer(data).start(port);
    }
}
