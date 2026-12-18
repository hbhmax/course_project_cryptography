package ru.course.client;

import com.google.gson.*;
import ru.course.crypto.FileCrypto;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.plaf.basic.BasicComboBoxUI;
import javax.swing.table.*;
import java.awt.*;
import java.awt.event.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;

/**
 * Графический клиент: экран входа/регистрации → после авторизации хранилище.
 * Сетевые операции асинхронные; шифрование только на клиенте.
 */
public final class VaultClient extends JFrame {

    // Палитра
    private static final Color C_BG        = Color.decode("#1E1E11");
    private static final Color C_PANEL     = Color.decode("#3D4541");
    private static final Color C_PANEL2    = Color.decode("#3B433F");
    private static final Color C_ACCENT    = Color.decode("#788C89");
    private static final Color C_LIGHT     = Color.decode("#9FA8AB");
    private static final Color C_TEXT      = Color.decode("#E8ECEB");
    private static final Color C_MUTED     = Color.decode("#9FA8AB");
    private static final Color C_SUCCESS   = new Color(0x6B, 0xA3, 0x6B);
    private static final Color C_ERROR     = new Color(0xB0, 0x55, 0x55);
    private static final Color C_INPUT_BG  = Color.decode("#2A302C");
    private static final Color C_ROW_ALT   = Color.decode("#343C38");
    private static final Color C_SELECTION = Color.decode("#788C89");
    private static final Color C_BTN_BORDER = Color.decode("#5A6A66");

    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .build();

    private final CardLayout cards = new CardLayout();
    private final JPanel root = new JPanel(cards);

    // --- login screen fields ---
    private final JTextField loginServerField = field("http://localhost:8080", 28);
    private final JTextField loginField = field("", 20);
    private final JPasswordField passwordField = new JPasswordField(20);
    private final JLabel loginStatus = new JLabel(" ");

    // --- vault screen fields ---
    private final JTextField keyField = field("00112233445566778899AABBCCDDEEFF", 34);
    private final JComboBox<String> algorithmBox = new JComboBox<>(new String[]{"Camellia", "RC5"});
    private final DefaultTableModel tableModel = new DefaultTableModel(
            new Object[]{"ID", "Имя файла", "Алгоритм", "Размер (байт)", "Каталог данных", "Дата"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JTable table = new JTable(tableModel);
    private final JLabel statusLabel = new JLabel(" ");
    private final JLabel userLabel = new JLabel(" ");

    private String token;
    private String currentLogin;
    private String serverBase = "http://localhost:8080";

    public VaultClient() {
        super("Защищённое файловое хранилище · вариант 5 (Camellia + RC5)");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(480, 520));
        setSize(520, 560);
        setLocationRelativeTo(null);
        applyTheme();

        root.setBackground(C_BG);
        root.add(buildLoginScreen(), "login");
        root.add(buildVaultScreen(), "vault");
        setContentPane(root);
        cards.show(root, "login");
    }

    /* ===================== LOGIN SCREEN ===================== */

    private JPanel buildLoginScreen() {
        JPanel page = new JPanel(new BorderLayout());
        page.setBackground(C_BG);
        page.setBorder(new EmptyBorder(28, 36, 24, 36));

        // Header
        JPanel header = new JPanel();
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));
        header.setOpaque(false);

        JLabel title = new JLabel("Secure File Vault");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 26f));
        title.setForeground(C_LIGHT);
        title.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel subtitle = new JLabel("Вариант 5 · Camellia + RC5");
        subtitle.setFont(subtitle.getFont().deriveFont(13f));
        subtitle.setForeground(C_MUTED);
        subtitle.setAlignmentX(Component.CENTER_ALIGNMENT);

        JLabel hint = new JLabel("Войдите или зарегистрируйтесь, чтобы открыть хранилище");
        hint.setFont(hint.getFont().deriveFont(12f));
        hint.setForeground(C_BTN_BORDER);
        hint.setAlignmentX(Component.CENTER_ALIGNMENT);

        header.add(title);
        header.add(Box.createVerticalStrut(6));
        header.add(subtitle);
        header.add(Box.createVerticalStrut(10));
        header.add(hint);
        page.add(header, BorderLayout.NORTH);

        // Form card
        JPanel form = card();
        form.setLayout(new GridBagLayout());
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(8, 10, 8, 10);
        gc.anchor = GridBagConstraints.WEST;
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.gridx = 0;
        gc.weightx = 1;

        int row = 0;
        gc.gridy = row++; form.add(label("Адрес сервера"), gc);
        gc.gridy = row++; form.add(loginServerField, gc);

        gc.gridy = row++; form.add(label("Логин"), gc);
        gc.gridy = row++; form.add(loginField, gc);

        gc.gridy = row++; form.add(label("Пароль (не менее 8 символов)"), gc);
        stylePassword(passwordField);
        gc.gridy = row++; form.add(passwordField, gc);

        // Buttons
        JPanel btns = new JPanel(new GridLayout(1, 2, 12, 0));
        btns.setOpaque(false);
        JButton regBtn = secondaryButton("Регистрация");
        JButton loginBtn = primaryButton("Войти");
        regBtn.setPreferredSize(new Dimension(140, 40));
        loginBtn.setPreferredSize(new Dimension(140, 40));
        regBtn.addActionListener(e -> doRegister());
        loginBtn.addActionListener(e -> doLogin());
        passwordField.addActionListener(e -> doLogin());
        btns.add(regBtn);
        btns.add(loginBtn);

        gc.gridy = row++;
        gc.insets = new Insets(18, 10, 8, 10);
        form.add(btns, gc);

        loginStatus.setFont(loginStatus.getFont().deriveFont(12f));
        loginStatus.setForeground(C_MUTED);
        loginStatus.setHorizontalAlignment(SwingConstants.CENTER);
        gc.gridy = row;
        gc.insets = new Insets(4, 10, 4, 10);
        form.add(loginStatus, gc);

        JPanel centerWrap = new JPanel(new GridBagLayout());
        centerWrap.setOpaque(false);
        centerWrap.add(form);
        page.add(centerWrap, BorderLayout.CENTER);

        JLabel foot = new JLabel("Ключ шифрования хранится только у вас · сервер видит только шифротекст");
        foot.setFont(foot.getFont().deriveFont(11f));
        foot.setForeground(C_BTN_BORDER);
        foot.setHorizontalAlignment(SwingConstants.CENTER);
        page.add(foot, BorderLayout.SOUTH);

        return page;
    }

    /* ===================== VAULT SCREEN ===================== */

    private JPanel buildVaultScreen() {
        JPanel page = new JPanel(new BorderLayout(0, 10));
        page.setBackground(C_BG);
        page.setBorder(new EmptyBorder(12, 14, 10, 14));

        // Top bar
        JPanel top = new JPanel(new BorderLayout(10, 8));
        top.setOpaque(false);

        JPanel titles = new JPanel();
        titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));
        titles.setOpaque(false);
        JLabel title = new JLabel("Хранилище файлов");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        title.setForeground(C_LIGHT);
        JLabel sub = new JLabel("Шифрование на клиенте · Camellia / RC5");
        sub.setFont(sub.getFont().deriveFont(12f));
        sub.setForeground(C_MUTED);
        titles.add(title);
        titles.add(Box.createVerticalStrut(2));
        titles.add(sub);
        top.add(titles, BorderLayout.WEST);

        JPanel rightTop = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        rightTop.setOpaque(false);
        userLabel.setForeground(C_SUCCESS);
        userLabel.setFont(userLabel.getFont().deriveFont(Font.BOLD, 13f));
        JButton logoutBtn = secondaryButton("Выйти");
        logoutBtn.setPreferredSize(new Dimension(100, 32));
        logoutBtn.addActionListener(e -> doLogout());
        rightTop.add(userLabel);
        rightTop.add(logoutBtn);
        top.add(rightTop, BorderLayout.EAST);

        // Actions card
        JPanel actions = card();
        actions.setLayout(new GridBagLayout());
        GridBagConstraints ac = new GridBagConstraints();
        ac.insets = new Insets(4, 6, 4, 6);
        ac.anchor = GridBagConstraints.WEST;
        ac.fill = GridBagConstraints.HORIZONTAL;

        ac.gridy = 0;
        ac.gridx = 0; ac.weightx = 0; actions.add(label("Алгоритм"), ac);
        styleCombo(algorithmBox);
        algorithmBox.setPreferredSize(new Dimension(120, 30));
        ac.gridx = 1; ac.weightx = 0; ac.fill = GridBagConstraints.NONE; actions.add(algorithmBox, ac);
        ac.gridx = 2; ac.weightx = 0; ac.fill = GridBagConstraints.HORIZONTAL; actions.add(label("Ключ (32 hex)"), ac);
        ac.gridx = 3; ac.weightx = 1; actions.add(keyField, ac);

        ac.gridy = 1;
        ac.fill = GridBagConstraints.HORIZONTAL;
        ac.weightx = 1;
        JButton uploadBtn = accentButton("Загрузить файл");
        JButton downloadBtn = accentButton("Скачать и расшифровать");
        JButton deleteBtn = dangerButton("Удалить");
        JButton refreshBtn = secondaryButton("Обновить список");
        uploadBtn.addActionListener(e -> doUpload());
        downloadBtn.addActionListener(e -> doDownload());
        deleteBtn.addActionListener(e -> doDelete());
        refreshBtn.addActionListener(e -> doRefresh());
        ac.gridx = 0; actions.add(uploadBtn, ac);
        ac.gridx = 1; actions.add(downloadBtn, ac);
        ac.gridx = 2; actions.add(deleteBtn, ac);
        ac.gridx = 3; actions.add(refreshBtn, ac);

        JPanel north = new JPanel();
        north.setLayout(new BoxLayout(north, BoxLayout.Y_AXIS));
        north.setOpaque(false);
        north.add(top);
        north.add(Box.createVerticalStrut(10));
        north.add(actions);
        page.add(north, BorderLayout.NORTH);

        // Table
        styleTable(table);
        table.setRowHeight(28);
        table.getColumnModel().getColumn(0).setPreferredWidth(90);
        table.getColumnModel().getColumn(0).setMaxWidth(140);
        table.getColumnModel().getColumn(1).setPreferredWidth(180);
        table.getColumnModel().getColumn(2).setPreferredWidth(90);
        table.getColumnModel().getColumn(3).setPreferredWidth(110);
        table.getColumnModel().getColumn(4).setPreferredWidth(280);
        table.getColumnModel().getColumn(5).setPreferredWidth(160);

        JScrollPane scroll = new JScrollPane(table);
        scroll.setBorder(new LineBorder(C_PANEL, 1));
        scroll.getViewport().setBackground(C_PANEL2);
        scroll.setBackground(C_PANEL2);
        page.add(scroll, BorderLayout.CENTER);

        // Footer
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        footer.setBorder(new EmptyBorder(6, 2, 0, 2));
        statusLabel.setFont(statusLabel.getFont().deriveFont(12f));
        statusLabel.setForeground(C_MUTED);
        footer.add(statusLabel, BorderLayout.WEST);
        JLabel tip = new JLabel("Выберите файл в таблице для скачивания или удаления");
        tip.setForeground(C_BTN_BORDER);
        tip.setFont(tip.getFont().deriveFont(11f));
        footer.add(tip, BorderLayout.EAST);
        page.add(footer, BorderLayout.SOUTH);

        return page;
    }

    /* ===================== Auth actions ===================== */

    private void doRegister() {
        serverBase = loginServerField.getText().trim().replaceAll("/$", "");
        JsonObject body = credentials();
        setLoginStatus("Регистрация…", false, false);
        requestJson("/api/register", "POST", body)
                .thenAccept(o -> {
                    if (o.has("error")) {
                        setLoginStatus(o.get("error").getAsString(), true, false);
                    } else {
                        String msg = o.has("message") ? o.get("message").getAsString() : "Зарегистрирован";
                        setLoginStatus(msg + ". Теперь нажмите «Войти».", false, true);
                    }
                });
    }

    private void doLogin() {
        serverBase = loginServerField.getText().trim().replaceAll("/$", "");
        JsonObject body = credentials();
        setLoginStatus("Вход…", false, false);
        requestJson("/api/login", "POST", body)
                .thenAccept(o -> {
                    if (o.has("token")) {
                        token = o.get("token").getAsString();
                        currentLogin = loginField.getText().trim();
                        SwingUtilities.invokeLater(this::enterVault);
                    } else {
                        String err = o.has("error") ? o.get("error").getAsString() : "Ошибка входа";
                        setLoginStatus(err, true, false);
                    }
                });
    }

    private void enterVault() {
        userLabel.setText("●  " + currentLogin);
        setLoginStatus(" ", false, false);
        // enlarge window for vault
        setMinimumSize(new Dimension(1020, 680));
        setSize(1120, 720);
        setLocationRelativeTo(null);
        cards.show(root, "vault");
        setStatusInfo("Добро пожаловать, " + currentLogin);
        doRefresh();
    }

    private void doLogout() {
        token = null;
        currentLogin = null;
        tableModel.setRowCount(0);
        userLabel.setText(" ");
        passwordField.setText("");
        setLoginStatus("Вы вышли из системы", false, false);
        setMinimumSize(new Dimension(480, 520));
        setSize(520, 560);
        setLocationRelativeTo(null);
        cards.show(root, "login");
    }

    private JsonObject credentials() {
        JsonObject j = new JsonObject();
        j.addProperty("login", loginField.getText().trim());
        j.addProperty("password", new String(passwordField.getPassword()));
        return j;
    }

    private void setLoginStatus(String text, boolean error, boolean ok) {
        SwingUtilities.invokeLater(() -> {
            loginStatus.setText(text);
            if (error) loginStatus.setForeground(C_ERROR);
            else if (ok) loginStatus.setForeground(C_SUCCESS);
            else loginStatus.setForeground(C_MUTED);
        });
    }

    /* ===================== Vault actions ===================== */

    private String baseUrl() {
        return serverBase;
    }

    private void setStatus(String text, boolean ok) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText(" " + text);
            statusLabel.setForeground(ok ? C_SUCCESS : C_ERROR);
        });
    }

    private void setStatusInfo(String text) {
        SwingUtilities.invokeLater(() -> {
            statusLabel.setText(" " + text);
            statusLabel.setForeground(C_MUTED);
        });
    }

    private void doRefresh() {
        if (!ensureAuth()) return;
        setStatusInfo("Загрузка списка файлов…");
        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl() + "/api/files"))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();
        http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                .thenAccept(r -> {
                    if (r.statusCode() == 401) {
                        setStatus("Сессия истекла — войдите снова", false);
                        SwingUtilities.invokeLater(this::doLogout);
                        return;
                    }
                    if (r.statusCode() != 200) {
                        setStatus("Не удалось получить список: HTTP " + r.statusCode(), false);
                        return;
                    }
                    try {
                        JsonArray arr = JsonParser.parseString(r.body()).getAsJsonObject().getAsJsonArray("files");
                        SwingUtilities.invokeLater(() -> {
                            tableModel.setRowCount(0);
                            for (JsonElement el : arr) {
                                JsonObject f = el.getAsJsonObject();
                                String absDir = f.has("absoluteDirectory")
                                        ? f.get("absoluteDirectory").getAsString() : "—";
                                tableModel.addRow(new Object[]{
                                        f.get("id").getAsString(),
                                        f.get("name").getAsString(),
                                        f.get("algorithm").getAsString(),
                                        f.get("size").getAsLong(),
                                        absDir,
                                        f.get("created").getAsString()
                                });
                            }
                            setStatus("Файлов на сервере: " + arr.size(), true);
                        });
                    } catch (Exception ex) {
                        setStatus("Ошибка разбора ответа: " + ex.getMessage(), false);
                    }
                })
                .exceptionally(ex -> {
                    setStatus("Сеть: " + rootMessage(ex), false);
                    return null;
                });
    }

    private void doUpload() {
        if (!ensureAuth()) return;
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Выберите файл для шифрования и загрузки");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path path = fc.getSelectedFile().toPath();
        setStatusInfo("Шифрование и загрузка «" + path.getFileName() + "»…");

        CompletableFuture.runAsync(() -> {
            try {
                byte[] key = parseKey();
                String alg = ((String) algorithmBox.getSelectedItem()).toUpperCase();
                byte[] plain = Files.readAllBytes(path);
                byte[] encrypted = FileCrypto.encrypt(plain, alg, key);
                String encodedName = Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(path.getFileName().toString().getBytes(StandardCharsets.UTF_8));

                HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl() + "/api/files"))
                        .header("Authorization", "Bearer " + token)
                        .header("X-Filename", encodedName)
                        .header("X-Algorithm", alg)
                        .header("Content-Type", "application/octet-stream")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(encrypted))
                        .build();

                http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                        .thenAccept(r -> {
                            if (r.statusCode() == 201) {
                                setStatus("Файл загружен (зашифрован на клиенте)", true);
                                doRefresh();
                            } else {
                                setStatus("Ошибка загрузки: HTTP " + r.statusCode(), false);
                                notifyUser("Загрузка", r.body(), false);
                            }
                        })
                        .exceptionally(ex -> {
                            setStatus("Сеть: " + rootMessage(ex), false);
                            return null;
                        });
            } catch (Exception ex) {
                setStatus("Ошибка шифрования: " + ex.getMessage(), false);
                notifyUser("Ошибка шифрования", ex.getMessage(), false);
            }
        });
    }

    private void doDownload() {
        if (!ensureAuth()) return;
        String id = selectedId();
        if (id == null) return;
        int row = table.getSelectedRow();
        String originalName = String.valueOf(tableModel.getValueAt(row, 1));

        setStatusInfo("Скачивание и расшифрование…");
        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl() + "/api/files/" + id))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();

        http.sendAsync(req, HttpResponse.BodyHandlers.ofByteArray())
                .thenAccept(r -> {
                    if (r.statusCode() != 200) {
                        setStatus("Скачивание не удалось: HTTP " + r.statusCode(), false);
                        return;
                    }
                    try {
                        byte[] plain = FileCrypto.decrypt(r.body(), parseKey());
                        SwingUtilities.invokeLater(() -> {
                            JFileChooser fc = new JFileChooser();
                            fc.setDialogTitle("Сохранить расшифрованный файл");
                            fc.setSelectedFile(new java.io.File(originalName));
                            if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                                try {
                                    Files.write(fc.getSelectedFile().toPath(), plain);
                                    setStatus("Файл расшифрован и сохранён: " + fc.getSelectedFile().getName(), true);
                                    notifyUser("Готово", "Файл успешно расшифрован и сохранён.", true);
                                } catch (Exception ex) {
                                    setStatus("Ошибка записи: " + ex.getMessage(), false);
                                    notifyUser("Ошибка записи", ex.getMessage(), false);
                                }
                            } else {
                                setStatusInfo("Сохранение отменено");
                            }
                        });
                    } catch (Exception ex) {
                        setStatus("Ошибка расшифрования: " + ex.getMessage(), false);
                        notifyUser("Ошибка расшифрования",
                                ex.getMessage() + "\n\nПроверьте, что ключ и алгоритм те же, что при загрузке.", false);
                    }
                })
                .exceptionally(ex -> {
                    setStatus("Сеть: " + rootMessage(ex), false);
                    return null;
                });
    }

    private void doDelete() {
        if (!ensureAuth()) return;
        String id = selectedId();
        if (id == null) return;
        int yes = JOptionPane.showConfirmDialog(this,
                "Удалить выбранный файл с сервера безвозвратно?",
                "Подтверждение удаления",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (yes != JOptionPane.YES_OPTION) return;

        setStatusInfo("Удаление…");
        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl() + "/api/files/" + id))
                .header("Authorization", "Bearer " + token)
                .DELETE()
                .build();
        http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                .thenAccept(r -> {
                    if (r.statusCode() == 200) {
                        setStatus("Файл удалён", true);
                        doRefresh();
                    } else {
                        setStatus("Ошибка удаления: HTTP " + r.statusCode(), false);
                    }
                })
                .exceptionally(ex -> {
                    setStatus("Сеть: " + rootMessage(ex), false);
                    return null;
                });
    }

    private String selectedId() {
        int row = table.getSelectedRow();
        if (row < 0) {
            notifyUser("Выбор файла", "Сначала выберите файл в таблице.", false);
            return null;
        }
        return String.valueOf(tableModel.getValueAt(row, 0));
    }

    private boolean ensureAuth() {
        if (token == null || token.isBlank()) {
            notifyUser("Авторизация", "Сессия не активна. Войдите снова.", false);
            SwingUtilities.invokeLater(this::doLogout);
            return false;
        }
        return true;
    }

    private byte[] parseKey() {
        String s = keyField.getText().trim().replaceAll("\\s", "");
        if (!s.matches("(?i)[0-9a-f]{32}")) {
            throw new IllegalArgumentException(
                    "Введите ключ из 32 шестнадцатеричных символов (16 байт / 128 бит)");
        }
        return HexFormat.of().parseHex(s);
    }

    private CompletableFuture<JsonObject> requestJson(String path, String method, JsonObject body) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(baseUrl() + path))
                .header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(body.toString()));
        return http.sendAsync(b.build(), HttpResponse.BodyHandlers.ofString())
                .thenApply(r -> {
                    try {
                        return JsonParser.parseString(r.body()).getAsJsonObject();
                    } catch (Exception e) {
                        JsonObject err = new JsonObject();
                        err.addProperty("error", "Некорректный ответ сервера (HTTP " + r.statusCode() + ")");
                        return err;
                    }
                })
                .exceptionally(ex -> {
                    JsonObject err = new JsonObject();
                    err.addProperty("error", "Сеть: " + rootMessage(ex) + " — проверьте, что сервер запущен");
                    return err;
                });
    }

    private void notifyUser(String title, String message, boolean ok) {
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                this, message, title,
                ok ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.ERROR_MESSAGE));
    }

    private static String rootMessage(Throwable t) {
        Throwable c = t;
        while (c.getCause() != null) c = c.getCause();
        return c.getMessage() != null ? c.getMessage() : c.toString();
    }

    /* ===================== Styling ===================== */

    private void applyTheme() {
        UIManager.put("Panel.background", C_BG);
        UIManager.put("OptionPane.background", C_PANEL);
        UIManager.put("OptionPane.messageForeground", C_TEXT);
        UIManager.put("Button.background", C_ACCENT);
        UIManager.put("Button.foreground", C_BG);
        UIManager.put("Button.focus", new Color(0, 0, 0, 0));
        UIManager.put("TextField.background", C_INPUT_BG);
        UIManager.put("TextField.foreground", C_TEXT);
        UIManager.put("TextField.caretForeground", C_TEXT);
        UIManager.put("PasswordField.background", C_INPUT_BG);
        UIManager.put("PasswordField.foreground", C_TEXT);
        UIManager.put("PasswordField.caretForeground", C_TEXT);
        UIManager.put("ComboBox.background", C_INPUT_BG);
        UIManager.put("ComboBox.foreground", C_TEXT);
        UIManager.put("ComboBox.selectionBackground", C_ACCENT);
        UIManager.put("ComboBox.selectionForeground", C_BG);
        UIManager.put("Label.foreground", C_TEXT);
        UIManager.put("Table.background", C_PANEL2);
        UIManager.put("Table.foreground", C_TEXT);
        UIManager.put("Table.selectionBackground", C_SELECTION);
        UIManager.put("Table.selectionForeground", C_BG);
        UIManager.put("TableHeader.background", C_PANEL);
        UIManager.put("TableHeader.foreground", C_LIGHT);
        getContentPane().setBackground(C_BG);
    }

    private static JPanel card() {
        JPanel p = new JPanel();
        p.setBackground(C_PANEL);
        p.setBorder(new CompoundBorder(
                new LineBorder(C_PANEL2, 1, true),
                new EmptyBorder(16, 18, 16, 18)
        ));
        return p;
    }

    private static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(C_LIGHT);
        l.setFont(l.getFont().deriveFont(12f));
        return l;
    }

    private static JTextField field(String text, int cols) {
        JTextField f = new JTextField(text, cols);
        f.setBackground(C_INPUT_BG);
        f.setForeground(C_TEXT);
        f.setCaretColor(C_TEXT);
        f.setBorder(new CompoundBorder(
                new LineBorder(C_BTN_BORDER, 1, true),
                new EmptyBorder(7, 10, 7, 10)
        ));
        f.setFont(f.getFont().deriveFont(13f));
        return f;
    }

    private static void stylePassword(JPasswordField f) {
        f.setBackground(C_INPUT_BG);
        f.setForeground(C_TEXT);
        f.setCaretColor(C_TEXT);
        f.setBorder(new CompoundBorder(
                new LineBorder(C_BTN_BORDER, 1, true),
                new EmptyBorder(7, 10, 7, 10)
        ));
        f.setFont(f.getFont().deriveFont(13f));
    }

    private static void styleCombo(JComboBox<String> box) {
        box.setBackground(C_INPUT_BG);
        box.setForeground(C_TEXT);
        box.setFont(box.getFont().deriveFont(13f));
        box.setBorder(new LineBorder(C_BTN_BORDER, 1, true));
        box.setOpaque(true);
        box.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value,
                                                          int index, boolean isSelected, boolean cellHasFocus) {
                Component c = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                if (isSelected) {
                    c.setBackground(C_ACCENT);
                    c.setForeground(C_BG);
                } else {
                    c.setBackground(C_INPUT_BG);
                    c.setForeground(C_TEXT);
                }
                if (c instanceof JComponent jc) {
                    jc.setBorder(new EmptyBorder(4, 8, 4, 8));
                    jc.setOpaque(true);
                }
                return c;
            }
        });
        try {
            box.setUI(new BasicComboBoxUI() {
                @Override
                protected JButton createArrowButton() {
                    JButton b = new JButton("▾");
                    b.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                    b.setBackground(C_PANEL2);
                    b.setForeground(C_LIGHT);
                    b.setFocusable(false);
                    b.setContentAreaFilled(true);
                    b.setOpaque(true);
                    return b;
                }
            });
        } catch (Exception ignored) { }
    }

    private static void styleTable(JTable t) {
        t.setBackground(C_PANEL2);
        t.setForeground(C_TEXT);
        t.setSelectionBackground(C_SELECTION);
        t.setSelectionForeground(C_BG);
        t.setGridColor(C_PANEL);
        t.setShowHorizontalLines(true);
        t.setShowVerticalLines(false);
        t.setIntercellSpacing(new Dimension(0, 1));
        t.setFillsViewportHeight(true);
        t.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        t.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        t.setFont(t.getFont().deriveFont(12.5f));

        JTableHeader header = t.getTableHeader();
        header.setBackground(C_PANEL);
        header.setForeground(C_LIGHT);
        header.setFont(header.getFont().deriveFont(Font.BOLD, 12f));
        header.setReorderingAllowed(false);
        header.setBorder(new MatteBorder(0, 0, 1, 0, C_ACCENT));

        t.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                                                           boolean isSelected, boolean hasFocus,
                                                           int row, int column) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
                if (!isSelected) {
                    c.setBackground(row % 2 == 0 ? C_PANEL2 : C_ROW_ALT);
                    c.setForeground(C_TEXT);
                }
                setBorder(new EmptyBorder(0, 8, 0, 8));
                return c;
            }
        });
    }

    private static JButton primaryButton(String text) {
        return styledButton(text, C_ACCENT, C_BG);
    }

    private static JButton accentButton(String text) {
        return styledButton(text, C_ACCENT, C_BG);
    }

    private static JButton secondaryButton(String text) {
        return styledButton(text, C_PANEL2, C_LIGHT);
    }

    private static JButton dangerButton(String text) {
        return styledButton(text, new Color(0x9E, 0x3B, 0x3B), Color.WHITE);
    }

    private static JButton styledButton(String text, Color bg, Color fg) {
        JButton b = new JButton(text);
        b.setBackground(bg);
        b.setForeground(fg);
        b.setFocusPainted(false);
        b.setBorderPainted(true);
        b.setOpaque(true);
        b.setContentAreaFilled(true);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setFont(b.getFont().deriveFont(Font.BOLD, 12.5f));
        b.setBorder(new CompoundBorder(
                new LineBorder(bg.darker(), 1, true),
                new EmptyBorder(8, 12, 8, 12)
        ));
        b.setMinimumSize(new Dimension(120, 34));
        Color hover = brighter(bg, 1.18f);
        b.addMouseListener(new MouseAdapter() {
            @Override public void mouseEntered(MouseEvent e) { b.setBackground(hover); }
            @Override public void mouseExited(MouseEvent e)  { b.setBackground(bg); }
        });
        return b;
    }

    private static Color brighter(Color c, float factor) {
        int r = Math.min(255, Math.round(c.getRed() * factor));
        int g = Math.min(255, Math.round(c.getGreen() * factor));
        int b = Math.min(255, Math.round(c.getBlue() * factor));
        return new Color(r, g, b);
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
        } catch (Exception ignored) { }
        SwingUtilities.invokeLater(() -> new VaultClient().setVisible(true));
    }
}
