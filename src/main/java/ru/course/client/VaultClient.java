package ru.course.client;

import com.google.gson.*;
import ru.course.crypto.FileCrypto;

import javax.swing.*;
import javax.swing.border.*;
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
 * Графический клиент защищённого файлового хранилища (вариант 5).
 * Сетевые операции — асинхронные (HttpClient.sendAsync).
 * Шифрование/дешифрование выполняется только на стороне клиента.
 */
public final class VaultClient extends JFrame {

    // Палитра из задания
    private static final Color C_BG        = Color.decode("#1E1E11");
    private static final Color C_PANEL     = Color.decode("#3D4541");
    private static final Color C_PANEL2    = Color.decode("#3B433F");
    private static final Color C_ACCENT    = Color.decode("#788C89");
    private static final Color C_LIGHT     = Color.decode("#9FA8AB");
    private static final Color C_TEXT      = Color.decode("#E8ECEB");
    private static final Color C_MUTED     = Color.decode("#9FA8AB");
    private static final Color C_SUCCESS   = new Color(0x6B, 0xA3, 0x6B);
    private static final Color C_ERROR     = new Color(0xC0, 0x5C, 0x5C);
    private static final Color C_INPUT_BG  = Color.decode("#2A302C");
    private static final Color C_ROW_ALT   = Color.decode("#343C38");
    private static final Color C_SELECTION = Color.decode("#788C89");

    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .build();

    private final JTextField serverField = field("http://localhost:8080", 28);
    private final JTextField loginField  = field("", 16);
    private final JPasswordField passwordField = new JPasswordField(16);
    private final JTextField keyField = field("00112233445566778899AABBCCDDEEFF", 36);
    private final JComboBox<String> algorithmBox = new JComboBox<>(new String[]{"Camellia", "RC5"});

    private final DefaultTableModel tableModel = new DefaultTableModel(
            new Object[]{"ID", "Имя файла", "Алгоритм", "Размер (байт)", "Каталог данных", "Дата"}, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JTable table = new JTable(tableModel);
    private final JLabel statusLabel = new JLabel(" Не авторизован  ·  подключите сервер и войдите");
    private final JLabel userLabel = new JLabel(" ");

    private String token;
    private String currentLogin;

    public VaultClient() {
        super("Защищённое файловое хранилище  ·  вариант 5 (Camellia + RC5)");
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(980, 640));
        setSize(1100, 700);
        setLocationRelativeTo(null);
        applyTheme();
        buildUi();
    }

    /* ===================== UI ===================== */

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
        UIManager.put("Label.foreground", C_TEXT);
        UIManager.put("ScrollPane.background", C_PANEL);
        UIManager.put("Table.background", C_PANEL2);
        UIManager.put("Table.foreground", C_TEXT);
        UIManager.put("Table.selectionBackground", C_SELECTION);
        UIManager.put("Table.selectionForeground", C_BG);
        UIManager.put("Table.gridColor", C_PANEL);
        UIManager.put("TableHeader.background", C_PANEL);
        UIManager.put("TableHeader.foreground", C_LIGHT);
        getContentPane().setBackground(C_BG);
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(0, 0));
        root.setBackground(C_BG);
        root.setBorder(new EmptyBorder(12, 14, 10, 14));

        root.add(buildHeader(), BorderLayout.NORTH);
        root.add(buildCenter(), BorderLayout.CENTER);
        root.add(buildFooter(), BorderLayout.SOUTH);

        setContentPane(root);
    }

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(10, 8));
        header.setOpaque(false);

        // Title
        JPanel titleRow = new JPanel(new BorderLayout());
        titleRow.setOpaque(false);
        JLabel title = new JLabel("Secure File Vault");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 20f));
        title.setForeground(C_LIGHT);
        JLabel subtitle = new JLabel("Клиент  ·  шифрование на стороне клиента  ·  Camellia / RC5");
        subtitle.setFont(subtitle.getFont().deriveFont(12f));
        subtitle.setForeground(C_MUTED);
        JPanel titles = new JPanel();
        titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));
        titles.setOpaque(false);
        titles.add(title);
        titles.add(Box.createVerticalStrut(2));
        titles.add(subtitle);
        titleRow.add(titles, BorderLayout.WEST);
        titleRow.add(userLabel, BorderLayout.EAST);
        userLabel.setForeground(C_ACCENT);
        userLabel.setFont(userLabel.getFont().deriveFont(Font.BOLD, 13f));
        header.add(titleRow, BorderLayout.NORTH);

        // Auth card
        JPanel authCard = card();
        authCard.setLayout(new GridBagLayout());
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(4, 6, 4, 6);
        gc.anchor = GridBagConstraints.WEST;
        gc.fill = GridBagConstraints.HORIZONTAL;

        int col = 0;
        gc.gridx = col++; gc.gridy = 0; gc.weightx = 0; authCard.add(label("Сервер"), gc);
        gc.gridx = col++; gc.weightx = 1; authCard.add(serverField, gc);
        gc.gridx = col++; gc.weightx = 0; authCard.add(label("Логин"), gc);
        gc.gridx = col++; gc.weightx = 0.4; authCard.add(loginField, gc);
        gc.gridx = col++; gc.weightx = 0; authCard.add(label("Пароль"), gc);
        stylePassword(passwordField);
        gc.gridx = col++; gc.weightx = 0.4; authCard.add(passwordField, gc);

        JButton regBtn = primaryButton("Регистрация");
        JButton loginBtn = primaryButton("Войти");
        regBtn.addActionListener(e -> doRegister());
        loginBtn.addActionListener(e -> doLogin());
        gc.gridx = col++; gc.weightx = 0; authCard.add(regBtn, gc);
        gc.gridx = col; authCard.add(loginBtn, gc);

        header.add(authCard, BorderLayout.CENTER);
        return header;
    }

    private JPanel buildCenter() {
        JPanel center = new JPanel(new BorderLayout(0, 10));
        center.setOpaque(false);

        // Crypto / actions card
        JPanel actionsCard = card();
        actionsCard.setLayout(new FlowLayout(FlowLayout.LEFT, 10, 8));

        actionsCard.add(label("Алгоритм"));
        styleCombo(algorithmBox);
        actionsCard.add(algorithmBox);

        actionsCard.add(label("Ключ (32 hex)"));
        keyField.setColumns(34);
        actionsCard.add(keyField);

        JButton uploadBtn = accentButton("Загрузить файл");
        JButton downloadBtn = accentButton("Скачать и расшифровать");
        JButton deleteBtn = dangerButton("Удалить");
        JButton refreshBtn = secondaryButton("Обновить список");

        uploadBtn.addActionListener(e -> doUpload());
        downloadBtn.addActionListener(e -> doDownload());
        deleteBtn.addActionListener(e -> doDelete());
        refreshBtn.addActionListener(e -> doRefresh());

        actionsCard.add(uploadBtn);
        actionsCard.add(downloadBtn);
        actionsCard.add(deleteBtn);
        actionsCard.add(refreshBtn);

        center.add(actionsCard, BorderLayout.NORTH);

        // Table
        styleTable(table);
        table.setRowHeight(28);
        table.getColumnModel().getColumn(0).setPreferredWidth(80);
        table.getColumnModel().getColumn(0).setMinWidth(60);
        table.getColumnModel().getColumn(1).setPreferredWidth(180);
        table.getColumnModel().getColumn(2).setPreferredWidth(90);
        table.getColumnModel().getColumn(3).setPreferredWidth(110);
        table.getColumnModel().getColumn(4).setPreferredWidth(280);
        table.getColumnModel().getColumn(5).setPreferredWidth(160);
        // hide full UUID a bit narrower visually
        table.getColumnModel().getColumn(0).setMaxWidth(120);

        JScrollPane scroll = new JScrollPane(table);
        scroll.setBorder(new LineBorder(C_PANEL, 1));
        scroll.getViewport().setBackground(C_PANEL2);
        scroll.setBackground(C_PANEL2);
        center.add(scroll, BorderLayout.CENTER);

        return center;
    }

    private JPanel buildFooter() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setOpaque(false);
        footer.setBorder(new EmptyBorder(6, 2, 0, 2));
        statusLabel.setFont(statusLabel.getFont().deriveFont(12f));
        statusLabel.setForeground(C_MUTED);
        footer.add(statusLabel, BorderLayout.WEST);
        JLabel hint = new JLabel("Ключ хранится только у вас · сервер видит только шифротекст");
        hint.setForeground(C_PANEL);
        hint.setFont(hint.getFont().deriveFont(11f));
        footer.add(hint, BorderLayout.EAST);
        return footer;
    }

    /* ===================== Styling helpers ===================== */

    private static JPanel card() {
        JPanel p = new JPanel();
        p.setBackground(C_PANEL);
        p.setBorder(new CompoundBorder(
                new LineBorder(C_PANEL2, 1, true),
                new EmptyBorder(10, 12, 10, 12)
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
                new LineBorder(C_ACCENT.darker(), 1, true),
                new EmptyBorder(5, 8, 5, 8)
        ));
        f.setFont(f.getFont().deriveFont(13f));
        return f;
    }

    private static void stylePassword(JPasswordField f) {
        f.setBackground(C_INPUT_BG);
        f.setForeground(C_TEXT);
        f.setCaretColor(C_TEXT);
        f.setBorder(new CompoundBorder(
                new LineBorder(C_ACCENT.darker(), 1, true),
                new EmptyBorder(5, 8, 5, 8)
        ));
        f.setFont(f.getFont().deriveFont(13f));
    }

    private static void styleCombo(JComboBox<?> box) {
        box.setBackground(C_INPUT_BG);
        box.setForeground(C_TEXT);
        box.setBorder(new LineBorder(C_ACCENT.darker(), 1, true));
        box.setFont(box.getFont().deriveFont(13f));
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
        return styledButton(text, C_ACCENT, C_BG, true);
    }

    private static JButton accentButton(String text) {
        return styledButton(text, C_ACCENT, C_BG, true);
    }

    private static JButton secondaryButton(String text) {
        return styledButton(text, C_PANEL2, C_LIGHT, false);
    }

    private static JButton dangerButton(String text) {
        return styledButton(text, C_ERROR.darker(), C_TEXT, true);
    }

    private static JButton styledButton(String text, Color bg, Color fg, boolean bold) {
        JButton b = new JButton(text);
        b.setBackground(bg);
        b.setForeground(fg);
        b.setFocusPainted(false);
        b.setBorderPainted(false);
        b.setOpaque(true);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.setFont(b.getFont().deriveFont(bold ? Font.BOLD : Font.PLAIN, 12.5f));
        b.setBorder(new EmptyBorder(7, 14, 7, 14));
        b.addMouseListener(new MouseAdapter() {
            @Override public void mouseEntered(MouseEvent e) {
                b.setBackground(bg.brighter());
            }
            @Override public void mouseExited(MouseEvent e) {
                b.setBackground(bg);
            }
        });
        return b;
    }

    /* ===================== Network / business logic ===================== */

    private String baseUrl() {
        return serverField.getText().trim().replaceAll("/$", "");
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

    private void doRegister() {
        JsonObject body = credentials();
        setStatusInfo("Регистрация…");
        requestJson("/api/register", "POST", body, false)
                .thenAccept(o -> {
                    if (o.has("error")) {
                        setStatus("Ошибка регистрации: " + o.get("error").getAsString(), false);
                        notifyUser("Регистрация", o.get("error").getAsString(), false);
                    } else {
                        String msg = o.has("message") ? o.get("message").getAsString() : "OK";
                        setStatus(msg, true);
                        notifyUser("Регистрация", msg, true);
                    }
                });
    }

    private void doLogin() {
        JsonObject body = credentials();
        setStatusInfo("Авторизация…");
        requestJson("/api/login", "POST", body, false)
                .thenAccept(o -> {
                    if (o.has("token")) {
                        token = o.get("token").getAsString();
                        currentLogin = loginField.getText().trim();
                        SwingUtilities.invokeLater(() -> {
                            userLabel.setText("●  " + currentLogin + "  ");
                            userLabel.setForeground(C_SUCCESS);
                        });
                        setStatus("Вход выполнен как «" + currentLogin + "»", true);
                        doRefresh();
                    } else {
                        String err = o.has("error") ? o.get("error").getAsString() : o.toString();
                        setStatus("Ошибка входа: " + err, false);
                        notifyUser("Авторизация", err, false);
                    }
                });
    }

    private JsonObject credentials() {
        JsonObject j = new JsonObject();
        j.addProperty("login", loginField.getText().trim());
        j.addProperty("password", new String(passwordField.getPassword()));
        return j;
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
                                        ? f.get("absoluteDirectory").getAsString()
                                        : "—";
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
                                String body = r.body();
                                setStatus("Ошибка загрузки: HTTP " + r.statusCode(), false);
                                notifyUser("Загрузка", body, false);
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
                                ex.getMessage() + "\n\nПроверьте ключ и алгоритм.", false);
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
            notifyUser("Авторизация", "Сначала войдите в систему.", false);
            setStatus("Требуется авторизация", false);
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

    private CompletableFuture<JsonObject> requestJson(String path, String method,
                                                      JsonObject body, boolean auth) {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(baseUrl() + path))
                .header("Content-Type", "application/json");
        if (auth && token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        b.method(method, HttpRequest.BodyPublishers.ofString(body.toString()));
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
                    err.addProperty("error", "Сеть: " + rootMessage(ex));
                    setStatus("Сеть: " + rootMessage(ex), false);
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

    public static void main(String[] args) {
        // Системный L&F даёт более предсказуемое поведение на разных ОС
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) { }
        SwingUtilities.invokeLater(() -> new VaultClient().setVisible(true));
    }
}
