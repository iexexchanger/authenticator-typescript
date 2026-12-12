# iEX Authenticator для TypeScript

Пакет предназначен для серверных приложений на Node.js 24 и новее.
Для установки нужен доступ к [приватному релизу](https://github.com/iexexchanger/authenticator-typescript/releases/tag/v0.1.0).
В каталоге приложения скачайте архив через GitHub CLI и проверьте контрольную сумму.

```sh
gh release download v0.1.0 --repo iexexchanger/authenticator-typescript \
    --pattern 'iexexchanger-authenticator-0.1.0.tgz*'
shasum -a 256 -c iexexchanger-authenticator-0.1.0.tgz.sha256
npm install ./iexexchanger-authenticator-0.1.0.tgz
```

Для сборки из исходников выберите версию Node.js из `.nvmrc`, затем выполните
`corepack pnpm install --frozen-lockfile` и `corepack pnpm check` в папке SDK.
Архив и файл контрольной суммы появятся в `artifacts/`.

## Регистрация

```ts
import { Authenticator } from '@iexexchanger/authenticator'

const totp = Authenticator.totp()
const registration = totp.enroll({
    issuer: 'Example',
    accountName: 'demo@example.test',
})
const manualKey = registration.secret.revealBase32()
const setupUri = registration.uri.reveal()
```

Покажите пользователю ручной ключ или QR-код по защищённому каналу.
Для PNG дополнительно установите `qrcode@^1.5.4` и вызовите
`await Authenticator.qr().renderPng(registration.uri)`.
Сохраните ключ с настройками профиля и проверьте первый код перед активацией устройства.
Повторный вызов `enroll()` создаёт новый ключ.

## Вход

В примере используются публичные тестовые данные. В приложении передавайте сохранённый
ключ, введённую строку, доверенное время в секундах и последний принятый шаг устройства.

```ts
import { Authenticator } from '@iexexchanger/authenticator'

const secret = Authenticator.secrets().fromBase32(
    'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA',
)
const match = Authenticator.totp().verify({
    secret,
    code: '46119246',
    unixSeconds: 59,
    lastAcceptedStep: 0n,
})

if (match !== null) {
    console.log(match.matchedStep.toString())
}
```

При несовпадении возвращается `null`. Перед входом атомарно сохраните новый шаг,
проверив, что он ещё не принят. Для HOTP передавайте `expectedCounter` и сохраняйте
`nextCounter` только при совпадении прежнего счётчика. Значения шагов, счётчиков и границ
интервала имеют тип `bigint`. В JSON передавайте их десятичными строками.

При передаче ожидаемого профиля в `enrollmentUris().parse(uri, profile)` TypeScript
уточняет тип результата. У HOTP поле `initialCounter` имеет тип `bigint`, у Scan поле
`serviceId` имеет тип `string`. Некорректные параметры вызывают исключения семейства
`AuthenticatorError`. Отдельно обрабатывайте отказ проверки кода и ошибку настройки.

## Выбор профиля

- `Authenticator.totp()` выбирает iEX, SHA-256, 8 цифр, 30 секунд, ключ ровно 32 байта.
- Для шестизначных SHA-1 кодов с периодом 30 секунд используйте `Authenticator.totp(TotpProfile.compatible())`.
- Для другого устройства передайте исходные настройки через `TotpProfile.custom(...)`.
- `module.import(uri)` проверяет соответствие выбранному профилю. Метод `Authenticator.enrollmentUris().parseBatch(links)` принимает от 1 до 64 ссылок общим размером до 256 КиБ.
- Для подтверждений Scan храните исходную строку `revealPayload()` с операцией. Сумму передавайте строкой с исходной точностью. Приложение отвечает за срок действия и однократное исполнение.

Полное описание API приведено в [README](../README.md). В исходном проекте
`corepack pnpm examples` запускает десять примеров без обращения к внешним сервисам.
