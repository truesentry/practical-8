# Ручна перевірка

Команди для Bash. Для показу результатів без виведення секретів виконайте `npm run demo`. Ручні команди нижче виводять токени. Зберігайте їх і cookie-файли лише локально.

```bash
curl -i -X POST http://localhost:3000/api/auth/register \
  -H 'Content-Type: application/json' -H 'X-CSRF-Protection: 1' \
  -d '{"email":"student@example.com","password":"A long student passphrase"}'

curl -i -c cookies.txt -X POST http://localhost:3000/api/auth/login \
  -H 'Content-Type: application/json' -H 'X-CSRF-Protection: 1' \
  -d '{"email":"student@example.com","password":"A long student passphrase"}'
```

Скопіюйте accessToken із JSON у змінну ACCESS локально. Не публікуйте його.

```bash
curl -i http://localhost:3000/api/auth/me -H "Authorization: Bearer $ACCESS"
curl -i http://localhost:3000/api/auth/sessions -H "Authorization: Bearer $ACCESS"

# Без JWT очікується 401.
curl -i http://localhost:3000/api/auth/sessions

cp cookies.txt old-cookies.txt
curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:3000/api/auth/refresh \
  -H 'X-CSRF-Protection: 1'

# Старий token повторно: 401 і revoke всієї цієї сесії.
curl -i -b old-cookies.txt -X POST http://localhost:3000/api/auth/refresh \
  -H 'X-CSRF-Protection: 1'

# Новий token після replay теж відхиляється.
curl -i -b cookies.txt -X POST http://localhost:3000/api/auth/refresh \
  -H 'X-CSRF-Protection: 1'
```

Для окремої перевірки logout виконайте login знову та оновіть `ACCESS` із цієї відповіді.

```bash
curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:3000/api/auth/logout \
  -H 'X-CSRF-Protection: 1'
curl -i http://localhost:3000/api/auth/me -H "Authorization: Bearer $ACCESS"
```

Очікується 204 без тіла. Старий access теж повертає 401 на /me. Видаліть cookie-файли після роботи.
