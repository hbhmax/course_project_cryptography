# Защищённое файловое хранилище — вариант 5 (Java)

Учебный курсовой проект по основам криптографии (оценка «хорошо»).

Собственные реализации **Camellia-128** и **RC5-32/12/16**, REST-сервер по HTTPS и графический Swing-клиент.

## Возможности

- Регистрация / авторизация (пароли хранятся как PBKDF2-HMAC-SHA-256, 210 000 итераций)
- Загрузка файла: шифрование **на клиенте** выбранным алгоритмом, на сервер уходит только шифротекст
- Скачивание файла: клиент проверяет HMAC, расшифровывает и сохраняет
- Список файлов с **абсолютным путём** каталога данных пользователя и размером в байтах
- Удаление файла по токену
- Асинхронное взаимодействие (HttpClient.sendAsync / ExecutorService на сервере)

## Требования

- JDK 17 или новее
- Apache Maven 3.8+

## Сборка и тесты

```bash
mvn clean test package
```

Тесты проверяют известные тестовые векторы Camellia (RFC 3713) и RC5, round-trip и обнаружение порчи пакета.

## Запуск

### Linux / macOS

Сервер и клиент запускаются в разных терминалах.

```bash
chmod +x run-server.sh run-client.sh
./run-server.sh

./run-client.sh
```

### Windows

```bat
run-server.bat
run-client.bat
```

### Вручную

```bash
mvn -q dependency:copy-dependencies -DincludeScope=compile
java -cp "target/classes:target/dependency/*" ru.course.server.VaultServer 8080 vault-data
java -cp "target/classes:target/dependency/*" ru.course.client.VaultClient
```

## HTTPS

При первом запуске сервер создаёт в `vault-data` закрытый ключ `server.p12` и сертификат `server.crt`.
Клиент доверяет только этому сертификату.

- Клиент и сервер на одном компьютере из папки проекта: настраивать ничего не нужно.
- Клиент на другом компьютере: скопируйте `vault-data/server.crt` в корень проекта клиента
  и укажите адрес `https://IP-сервера:8080`.
- `server.p12` никому не передавайте и не выкладывайте в репозиторий.

## Использование

1. Запустите сервер и клиент.
2. Зарегистрируйте пользователя (логин 3–40 символов `[A-Za-z0-9_.-]`, пароль ≥ 8 символов).
3. Войдите — появится токен сессии.
4. Выберите алгоритм (Camellia или RC5) и введите 128-битный ключ как **32 hex-символа**.
5. «Загрузить файл» — файл шифруется на клиенте (CBC + PKCS#7 + HMAC-SHA-256) и отправляется на сервер.
6. Выберите файл в таблице → «Скачать и расшифровать» — введите **тот же ключ**, сохраните результат.
7. «Удалить» удаляет файл с сервера.

## REST API

| Метод | Путь | Описание |
|-------|------|----------|
| `POST` | `/api/register` | JSON `{ "login", "password" }` |
| `POST` | `/api/login` | те же поля → `{ "token" }` |
| `GET` | `/api/files` | `Authorization: Bearer <token>` → список с `absoluteDirectory`, `size` |
| `POST` | `/api/files` | бинарный пакет; заголовки `Authorization`, `X-Filename` (Base64 URL-safe), `X-Algorithm` |
| `GET` | `/api/files/{uuid}` | получить зашифрованный пакет |
| `DELETE` | `/api/files/{uuid}` | удалить файл |

## Криптографические параметры

| Параметр | Значение |
|----------|----------|
| Camellia | 128-битный ключ, 128-битный блок, 18 раундов (RFC 3713) |
| RC5 | RC5-32/12/16 (слово 32 бит, 12 раундов, ключ 128 бит) |
| Режим | CBC + PKCS#7 |
| Целостность | Encrypt-then-MAC, HMAC-SHA-256 |
| MAC-ключ | SHA-256(userKey \|\| `"vault-integrity"`) |
| Пароли | PBKDF2-HMAC-SHA-256, 210 000 итераций, случайная соль 16 байт |

## Структура проекта

```
src/main/java/ru/course/
  crypto/     — BlockCipher, Camellia, RC5, FileCrypto
  server/     — VaultServer (REST)
  client/     — VaultClient (Swing GUI)
src/test/     — модульные тесты
docs/         — пояснительная записка
```

## Вариант задания

Вариант **5**: Camellia + RC5.
