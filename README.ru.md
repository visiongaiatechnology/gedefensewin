<div align="center">

<img width="256" alt="GeDefense Titan" src="branding/gedefense-logo-v1.png" />

# VGT GeDefense Titan

### Суверенный центр безопасности конечных точек &amp; Kinetic Threat Fabric

[English](README.md) · [Deutsch](README.de.md) · **Русский** · [中文](README.zh.md)

[![Лицензия](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](LICENSE)
[![Версия](https://img.shields.io/badge/Version-6.3.0-orange?style=for-the-badge)](https://github.com/visiongaiatechnology/gedefensewin/releases/tag/v6.3.0)
[![Статус](https://img.shields.io/badge/Status-Public_Beta-yellow?style=for-the-badge)](#public-beta-advisory)
[![Платформа](https://img.shields.io/badge/Platform-Windows_11_x64-lightgrey?style=for-the-badge&logo=windows)](#system-requirements)
[![Плоскость управления](https://img.shields.io/badge/Control_Plane-Local%2FSovereign-brightgreen?style=for-the-badge)](#local-sovereignty-and-privacy)
[![Архитектура](https://img.shields.io/badge/Architecture-Zero_Go_Dependencies-blue?style=for-the-badge)](#architecture)
[![Доказательства](https://img.shields.io/badge/Evidence-HMAC--SHA256_Ledger-gold?style=for-the-badge)](#what-is-geodefense-titan)
[![Подпись](https://img.shields.io/badge/Signing-Self--Signed_Beta_Only-lightgrey?style=for-the-badge)](#verification-and-trust)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://visiongaiatechnology.de)

**DEFENDER · WFP FIREWALL · ASR · APP CONTROL · KINETIC DEFENSE · MHX EDR/XDR · TITAN INTEGRITY · NATIVE TRAFFIC · GEOIP/ASN**

<br />

[Установка и релизы](https://github.com/visiongaiatechnology/gedefensewin/releases) · [Архитектура](ARCHITECTURE.md) · [Концепция Titan](docs/TITAN.md) · [Руководство по сборке](docs/BUILDING.md) · [Эксплуатация](docs/OPERATIONS.md) · [Политика безопасности](SECURITY.md)

</div>

---

<img width="1536" height="1024" alt="GeDefense_ Real Security, Many Feathers" src="https://github.com/user-attachments/assets/68406427-a185-4fa5-b06a-af874a747dcb" />

> [!IMPORTANT]
> **GeDefense Windows 6.3.0 (`v6.3.0`):** Переводит периодическую проверку политик и аудит усиления на **нативные WinAPI/COM** (устранены ~92 периодических запуска PowerShell в час; проверки за `~30–90 мс`), добавляет основу собственного Rust **AMSI-провайдера** + DACL-защищённого брокера (живая подпись внешне заблокирована), интеграцию **ETW-Ti**, **PPL** и подготовку ядра **ELAM / `VgtShield.sys`** (`USER_MODE_ONLY` без драйверов, подписанных WDK/MVI), а также новый фирменный логотип **GeDefense Titan** в трее, окне Center, веб-интерфейсе (`TITAN 6.3`) и Inno Setup `7.1.1`.
>
> **[Скачать установщик GeDefense Windows 6.3.0 (x64)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v6.3.0/GeDefense-Setup-Inno-x64-v6.3.0.exe)** · **[SHA-256](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v6.3.0/GeDefense-Setup-Inno-x64-v6.3.0.exe.sha256)** · **[Исходный архив (v6.3.0)](https://github.com/visiongaiatechnology/gedefensewin/releases/download/v6.3.0/VGT_GeDefense_Windows_6.3.0_Source.zip)**

## 🌐 Вселенная GeDefense

GeDefense — единая локальная security-fabric для Linux, Windows, Android и WordPress. Все родственные проекты разделяют одну философию: локальный контроль, честная видимость, никакой скрытой телеметрии.

| Проект | Направление |
| --- | --- |
| [![Android TV](https://img.shields.io/badge/Android_TV-3DDC84?style=flat-square&logo=android&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefense_androidtv) **GeDefense TV** | Консоль безопасности для Android TV / Google TV: loopback-VPN, карта трафика, XDR-Light и обратимое сдерживание Kinetic-Lite. |
| [![Linux](https://img.shields.io/badge/Linux-D4AF37?style=flat-square&logo=linux&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefense) **GeDefense Linux** | Сетевая защита на уровне ядра: применение eBPF/XDP, L7-WAF, host-XDR с подписанными доказательствами и обратимое усиление (Rust/Go, полностью локально). |
| [![Windows](https://img.shields.io/badge/Windows-8B5CF6?style=flat-square&logo=windows&logoColor=ffffff)](https://github.com/visiongaiatechnology/gedefensewin) **GeDefense Windows** *(этот репозиторий)* | Локальная суверенная консоль безопасности Windows 11: Defender/ASR/WFP/App Control, усиление, MHX EDR/XDR, локальный threat intelligence и HMAC-цепочка доказательств. |
| [![Android](https://img.shields.io/badge/Android-22D3EE?style=flat-square&logo=android&logoColor=0B1220)](https://github.com/visiongaiatechnology/gedefenseandroid) **GeDefense Android** | Нативная платформа безопасности Android: локальное VPN-принуждение, телеметрия конечных точек, корреляция XDR/EDR, threat intelligence, анализ рисков приложений и зашифрованные доказательства. |
| [![WordPress](https://img.shields.io/badge/WordPress-1F8FFF?style=flat-square&logo=wordpress&logoColor=ffffff)](https://github.com/visiongaiatechnology/gedefensewp) **GeDefense WordPress** | Open-core набор AGPL-3.0 для WordPress: ZEUS WAF, глубокая проверка пакетов AEGIS, TRINITY XDR, блокировка ThroneGuard и маскировка админки HADES. |


<a id="public-beta-advisory"></a>

## ⚠️ Предупреждение о публичной бета-версии

> [!IMPORTANT]
> **Статус: публичная бета-версия — GeDefense Windows 6.3.0 (независимый внешний аудит не проводился).**
>
> GeDefense Titan находится в активной разработке и **на данный момент не проходил независимый внешний аудит безопасности**. **Эта бета-версия может содержать ошибки, в том числе дефекты безопасности.** Мы непрерывно работаем над усилением защиты, тестированием и исправлениями и приветствуем каждое воспроизводимое сообщение.
>
> - Используйте бета-версию сначала на тестовых системах, сохраняйте резервные копии и не полагайтесь на неё как на единственный механизм безопасности продуктивной среды.
> - Сообщайте об ошибках, проблемах безопасности и пожеланиях к функциональности через [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues) или ответственно через [SECURITY.md](SECURITY.md).
> - Этот выпуск **подписан самоподписанным сертификатом** и **не имеет доверия публичного CA**; пока отсутствуют метка времени RFC 3161, механизм отзыва CRL/OCSP и внешне закреплённый канал защиты от отката. По этим причинам 6.3.0 **не является публично доверенным выпуском**. См. [Проверка, тесты и цепочка поставок](#verification-and-trust).
> - Набор тестов Go (`205` файлов `*_test.go`, `1 137` тестовых/benchmark/fuzz-функций) успешно проходит локально; релизные шлюзы проверяют `go vet`, `govulncheck`, CycloneDX SBOM и provenance. Реальную установку и изменения политик безопасности по-прежнему следует выполнять на изолированной тестовой виртуальной машине.

---

## 01 · Быстрая навигация

| Раздел | Содержание | Ссылка |
|---|---|---|
| **GeDefense Titan** | Слой управления Windows, MHX EDR/XDR, Kinetic Defense и Titan | [Обзор](#what-is-geodefense-titan) |
| **Новое в `6.3.0`** | Нативная плоскость WinAPI/COM, база AMSI, подготовка ETW-Ti/PPL/ELAM | [Что нового в 6.3.0](#что-нового-в-630-changelogmd) |
| **Архитектура и модель угроз** | Loopback-служба, границы доверия и явные не-цели (Non-Goals) | [Архитектура](#архитектура) |
| **Требования и установка** | Windows 11 x64, проверка SHA-256, первый запуск и эксплуатация | [Установка](#установка) |
| **Локальный суверенитет и приватность** | Отсутствие облака, локальный GeoIP/ASN CSV, границы фидов | [Конфиденциальность](#local-sovereignty-and-privacy) |
| **Проверка и цепочка поставок** | `1 137` тестов Go, `go vet`/`govulncheck`, SHA-256 vs. подпись vs. provenance | [Проверка и доверие](#verification-and-trust) |
| **Лицензии и атрибуция** | `AGPL-3.0-only`, сторонние компоненты и условия CLA | [Лицензии](#licenses-and-attribution) |
| **Сборка из исходников** | Воспроизводимая сборка Go `1.27.5` и участие в разработке | [Сборка из исходного кода](#сборка-из-исходного-кода) |

---

<a id="what-is-geodefense-titan"></a>

## Что такое GeDefense Titan?

GeDefense Titan — это локальная суверенная консоль безопасности для Windows 11. Она объединяет уровни безопасности Windows в единую поверхность для оператора и добавляет собственный слой авторизации, доказательств и целостности:

- **Слой управления Windows:** Defender, ASR, Windows Firewall/WFP, App Control, политика аудита, параметры SMB/RDP/LSA/UAC и компоненты усиления защиты измеряются, сравниваются с эталоном и могут применяться идемпотентно с доказательствами.
- **MHX EDR/XDR:** встроенная корреляция процессов, Defender и сетевой активности, цепочки родительских процессов, определение владеющего PID, обнаружение закодированных команд и защищённые действия реагирования.
- **Threat Intelligence:** курируемые фиды, проверенная авторитетность каждого фида, генерация блокировок WFP и строгие ограничения жизненного цикла.
- **Kinetic Defense:** корреляция всплесков для реальных входящих событий блокировки WFP (по умолчанию OBSERVE_ONLY; ARMED требует явного подтверждения оператора и проверенной активной телеметрии).
- **Встроенная сетевая телеметрия и локальная карта GeoIP/ASN:** счётчики интерфейсов RX/TX и локальное определение страны/ASN по CSV для фактически наблюдаемых источников — без внешних IP-запросов и без выдуманных местоположений узлов.
- **Titan:** уровень целостности, авторизации и доказательств, описанный ниже.
- **Локальная плоскость управления:** служба прослушивает loopback (`127.0.0.1:17831`). Облачной плоскости управления нет, как нет и скрытой телеметрии третьим сторонам.

### Titan — суверенная целостность конечных точек

Titan отвечает на вопрос, который классические антивирусные средства часто размывают: *было ли это изменение разрешено владельцем?* Каждое изменение классифицируется как `AUTHORIZED`, `TOLERATED`, `UNEXPECTED` или `COMPROMISED` на основе сохранённой политики владельца — а не на том основании, что процесс подписан или что его запустил администратор.

Titan объединяет:

- встроенный сенсор Windows (`ReadDirectoryChangesW` с overlapped I/O) для защищённых путей системы, автозагрузки, драйверов, задач и пользовательского входа;
- доказательства SHA-256, идентификаторы зон, встроенные списки процессов, контекст TCP и временную корреляцию процессов и сети — без выдуманного сопоставления файлов с PID;
- инвентаризацию механизмов закрепления и безопасности (службы, ключи Run/RunOnce, элементы управления журналированием Defender/брандмауэра/LSA/UAC/SMB/RDP/PowerShell, состояние безопасной загрузки) с эталонами, которые продвигаются только после успешной записи доказательств;
- журнал доказательств только для добавления, связанный цепочкой HMAC/SHA-256, с контрольными точками, подписанными Ed25519, проверкой целостности и подписанными архивами хранения;
- хранилище карантина AES-256-GCM с ограничением размера файлов, проверкой SHA-256, прослеживаемостью исходного пути и контролируемым восстановлением, которое никогда не перезаписывает существующую цель;
- политику владельца (`OBSERVE`, `CONTAIN`, `STRICT`), разрешения владельца, маркеры деревьев разработки, решения о проверке и встроенные уведомления Windows о блокировке.

**Честные ограничения:** никаких заявлений о полной атрибуции, никакой защиты от полной компрометации ядра/прошивки, никакой аттестации измеренной загрузки через TPM и никакой блокировки исполнения на основе minifilter на этом этапе. Эти ограничения описаны в интерфейсе и в [`docs/TITAN.md`](docs/TITAN.md).

---


## Что нового в 6.3.0 ([CHANGELOG.md](CHANGELOG.md))

- **Нативная плоскость управления WinAPI (0 периодических запусков PowerShell в простое):** 1-минутная верификация allowlist (`Set-VgtMhxApplicationAllow.ps1`), 10-минутный reconcile и read-only аудит `Audit()` переведены на нативный COM брандмауэра Windows (`INetFwPolicy2`/`INetFwRules`, идемпотентный diff с проверкой read-back + SHA-256, `~50–65 мс`), нативное чтение Registry/SCM/Authenticode-проверенной `MpClient.dll` (`~30–90 мс`, честные `UnverifiedFields`) и квитанции `ProtectionReceipt`. *(Явные действия оператора и 12-часовая синхронизация угроз `Sync-VgtMhxFirewall.ps1` остаются подписанными транзакциями PowerShell.)*
- **Основа собственного AMSI-провайдера (`src/GeDefense/amsi-provider/` + `internal/amsi/`):** Независимая Rust `cdylib` (`IAntimalwareProvider`, бюджет 45 мс, fail-open) с проверкой токена `LocalSystem` (`S-1-5-18`) и DACL-защищённым Go Named-Pipe брокером (`\\.\pipe\vgt-gedefense-amsi`). *(Пока не входит в активный beta-payload; живая активация ожидает публичной EV-подписи.)*
- **ETW-Ti, PPL и подготовка ядра (`USER_MODE_ONLY`):** Потребитель `Microsoft-Windows-Threat-Intelligence` (`VGTGeDefenseV6ETW`), API защиты службы PPL (`SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`) и исходники `VgtElam` / `VgtShield.sys` с boot circuit-breaker (сборка драйверов внешне заблокирована до получения WDK, MVI и EV-подписи).
- **Новый фирменный стиль GeDefense Titan:** Единый новый щит-логотип в системном трее, окне и панели задач Center, веб-интерфейсе (`TITAN 6.3`), нативном установщике, Inno Setup `7.1.1` и всех README.
- **База 6.1.0 / 6.2.0 в составе:** Anti-Spyware Wave 0–3, Defender Deep Symbiosis (16 Event IDs, Titan Artifact Oracle, `FairScorer`), обратимое сдерживание `NtSuspendProcess` и офлайн-`AGENTS.md`.

## Для критических сценариев

GeDefense Windows 6.3.0 создан для конечных точек Windows 11, где оператор должен сохранять контроль в изолированных, регулируемых или офлайн-средах: локальная плоскость управления, отсутствие облачной зависимости, проверяемые доказательства, ограниченные ресурсы и явные границы реагирования. Это **не** заявление о полной защите: компрометация ядра/прошивки, вредоносный локальный администратор и полная компрометация цепочки поставок остаются вне границы продукта; сборка самоподписанная и остаётся публичной бетой.

## Архитектура

```text
GeDefenseCenter.exe / GeDefenseTray.exe        operator surfaces (unprivileged)
        │  operator broker session (Windows process token verified)
        ▼
127.0.0.1:17831                                authenticated loopback API
        │
        ▼
VGTGeDefense Windows Service (LocalSystem)     sovereign control plane
        ├── Defender / ASR / Firewall / WFP / App Control / Hardening
        ├── MHX EDR/XDR process and network correlation
        ├── Threat Intelligence feeds and WFP generation
        ├── Kinetic Defense burst correlation
        ├── Native traffic + local GeoIP/ASN map
        ├── Titan sensor, quarantine, owner policy and signed evidence
        └── HMAC/SHA-256 evidence ledger + Ed25519 checkpoints
```

- **Ноль внешних модулей Go.** Только стандартная библиотека Go и небольшие внутренние обёртки Win32.
- **Локальный интерфейс хоста.** Встроенный веб-интерфейс обслуживается локально; нативный хост Win32 запускает установленный браузер Chromium в режиме киоска (внешний рендерер, без встроенного WebView2).
- **Без CDN во время выполнения.** Все ресурсы интерфейса, геометрия карты и CSV GeoIP/ASN находятся локально.

### Модель угроз и явные не-цели (Non-Goals)

| Граница | Статус / область действия |
|---|---|
| **В зоне ответственности (In-Scope)** | Служба (`LocalSystem`), loopback API (`127.0.0.1:17831`), брокер оператора, Center/Tray, установщик Inno, MHX, сенсор целостности Titan, усиление и валидация фидов/доказательств. |
| **Внешние блокеры (Beta)** | Живая регистрация провайдера `AMSI` и принуждение на уровне ядра `VgtShield.sys` (`ELAM` / `PPL`) остаются в режиме `USER_MODE_ONLY` до получения внешней EV/MVI-подписи кода и проверки WDK. |
| **Явные не-цели (Non-Goals)** | Нет защиты при уже скомпрометированном ядре/прошивке, против вредоносного локального администратора (компрометация `SYSTEM`) или полной компрометации цепочки поставок; на данном этапе нет аттестации TPM measured-boot и блокировки исполнения через minifilter. |

---

<a id="system-requirements"></a>

## Системные требования

- Windows 11 x64 (рекомендуется сборка 22621 или новее).
- Права локального администратора для установки и настройки политик. Center и Tray работают в непривилегированном пользовательском контексте оператора.
- Windows PowerShell 5.1 x64.
- Локально установленный браузер Chromium (Edge, Chrome или Brave) для интерфейса Center.
- Необязательно: локальный CSV GeoIP/ASN (`data/geoip.csv` плюс `.sha256`) для карты; без него карта сообщает «не загружено», а остальная часть продукта продолжает работать.

<a id="installation"></a>

## Установка

1. Скачайте `GeDefense-Setup-Inno-x64-v6.3.0.exe` со [страницы релизов](https://github.com/visiongaiatechnology/gedefensewin/releases).
2. Измерьте и проверьте артефакт:

   ```powershell
   Get-FileHash -Algorithm SHA256 .\GeDefense-Setup-Inno-x64-v6.3.0.exe
   Get-AuthenticodeSignature .\GeDefense-Setup-Inno-x64-v6.3.0.exe
   ```

   Установщик сейчас **самоподписанный**. `Get-AuthenticodeSignature` сообщает `Valid` только на хостах, которые уже доверяют сертификату VGT; для всех остальных ожидаемое состояние — `NotTrusted`/`UnknownError`. Измеренный SHA-256 должен совпадать с `SHA256SUMS.txt` и sidecar-файлом `.sha256` этого выпуска.
3. Запустите установщик от имени администратора. Он устанавливает службу, Center, Tray, ресурсы усиления защиты/XDR и корень данных среды выполнения доказательств/Titan.
4. Запустите Center. Center и Tray получают краткоживущие сеансы оператора через loopback-брокер; долгоживущий мастер-токен — это аварийный доступ (break-glass), доступный только SYSTEM/Administrators.
5. Откройте **Protection Center** и следуйте рекомендациям по готовности. Защитное значение по умолчанию — `OBSERVE_ONLY`; агрессивная корреляция Kinetic (`ARMED_TI_CORRELATION`) требует явного подтверждения оператора.

### Первый запуск

При первом запуске Center после установки или обновления открывается **мастер первого запуска**, пока настройка не завершена на сервере. Он проводит оператора через четыре шага: сценарий, рекомендация, активация и проверка:

1. **Сценарий:** личный ПК, бизнес/офис, сервер/высокий риск или разработка/сборка.
2. **Рекомендация:** **Enterprise Balanced** — по умолчанию для личного и бизнес-использования; **Isolation** дополнительно отключает USB-накопители и RDP и подходит только для соответствующих серверных/высокорисковых сред. Таблица уровней защиты объясняет `OBSERVE`, `BALANCED` и `ISOLATION`.
3. **Активация:** профиль усиления, монитор целостности, политика Titan и согласование политики MHX применяются через существующие операторские API. Мастер показывает ошибки и отклонённые предпосылки; он никогда не имитирует успешное применение.
4. **Проверка:** настройка завершается только после фактической проверки Defender, ASR (11/11 blocking), Controlled Folder Access, брандмауэра, политики защиты и монитора целостности.

Маркер завершения хранится на сервере и аутентифицирован. Другой браузер, машина или сеанс его не сбрасывают; новая версия программы может запросить настройку повторно. Мастер не является обходом авторизации: изменения по-прежнему привязаны к локальному сеансу оператора и серверным фразам подтверждения.

### Важные замечания по эксплуатации

1. **Локальный суверенитет:** плоскость управления работает только на loopback; нет облачной плоскости управления и нет скрытой телеметрии третьим сторонам.
2. **Защитный режим по умолчанию:** Kinetic Defense запускается в режиме только наблюдения.
3. **Политика аудита Windows:** входящая телеметрия блокировок WFP (идентификатор события 5157) требует включённой политики аудита Windows Filtering Platform.
4. **Удаление:** сначала экспортирует соответствующие доказательства, затем удаляет управляемые политики защиты в той мере, в какой они настроены.

### Языки интерфейса

Интерфейс Center доступен на **немецком, английском, русском и упрощённом китайском**. Язык определяется автоматически по языку системы/браузера и может быть изменён в любой момент через переключатель языка в заголовке. Выбор запоминается локально (cookie, без внешнего сервиса). README доступен на тех же четырёх языках.

---

<a id="local-sovereignty-and-privacy"></a>

## Локальный суверенитет и конфиденциальность

- Нет внешней облачной плоскости управления.
- Нет скрытой телеметрии третьим сторонам.
- Фиды threat intelligence загружаются из задокументированных вышестоящих источников; содержимое фидов никуда больше не отправляется.
- Определение GeoIP/ASN основано на локальном CSV; IP-адреса не отправляются во внешние геосервисы.
- Данные доказательств и карантина остаются на локальном хосте и защищены ACL; экспорт доказательств выполняется явными действиями оператора.

---

<a id="verification-and-trust"></a>

## Проверка и доверие

- **Автоматические тесты (`VERIFIED`):** `go test ./...` проходит по всем Windows-пакетам Go без ошибок (`205` файлов `*_test.go`, `35 655` строк, `1 137` функций `Test`/`Benchmark`/`Fuzz`).
- **Релизные шлюзы:** набор Go race (включая `vgt_bundle`), Go vet, `govulncheck -mode=binary` (0 достижимых уязвимостей), четыре сборки Windows, разбор PowerShell 5.1, инварианты безопасности фронтенда, гигиена дистрибутива, безопасность установщика, гигиена канала выпуска, привязка sidecar и офлайн-проверка публикации.
- **Чёткое разделение целостности, подлинности и provenance:**
  - **Целостность (`SHA-256`):** `SHA256SUMS.txt` и sidecar-файлы `.sha256` проверяют байты файлов относительно опубликованных хэшей.
  - **Подлинность (только самоподписанная бета):** текущий установщик подписан **локальной самоподписанной идентичностью** (без публичного CA, без метки времени RFC 3161, без онлайн-отзыва). **Публичное доверие не заявляется**, и проект **не проходил внешний аудит**.
  - **Provenance сборки и SBOM:** CycloneDX SBOM и намеренно **локально неподписанный provenance** подтверждают входные данные/хэши сборки и воспроизводимость архива исходников (не удалённую аттестацию).
- **CI:** `.github/workflows/security-gate.yml` запускает релизный шлюз на Windows-раннере, когда репозиторий помечен тегом и CI доступен.

---

<a id="licenses-and-attribution"></a>

## Лицензии и атрибуция

### Лицензия на программное обеспечение

Исходный код и документация GeDefense Windows лицензированы под **GNU Affero General Public License v3.0 only (AGPL-3.0-only)** — см. [LICENSE](LICENSE). Названия, логотипы и визуальные брендовые ресурсы регулируются [TRADEMARKS.md](TRADEMARKS.md); сторонние компоненты перечислены ниже и в [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), [LICENSE-MATRIX.md](LICENSE-MATRIX.md) и [DEPENDENCIES.md](DEPENDENCIES.md).

### Геометрия мировой карты — jsVectorMap (MIT)

Входящая в комплект локальная геометрия мировой карты (`src/GeDefense/windows/internal/server/web/world-merc.js`, `world-merc.js`) взята из проекта с открытым исходным кодом **jsVectorMap** и соответствует его мировой карте Меркатора версии **1.7.0**:

- Проект: [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap)
- Файл карты: [world-merc.js 1.7.0](https://cdn.jsdelivr.net/npm/jsvectormap@1.7.0/dist/maps/world-merc.js)
- Лицензия: [MIT License](https://github.com/themustafaomar/jsvectormap/blob/main/LICENSE) · Copyright © 2020 Mustafa Omar
- Полный текст лицензии: [LICENSES/jsVectorMap-LICENSE](LICENSES/jsVectorMap-LICENSE)

Локальный файл обёрнут как ES-модуль; сама библиотека времени выполнения jsVectorMap не используется.

### Данные GeoIP/ASN — iplocate и DB-IP (требуется атрибуция)

Необязательный локальный CSV (`data/geoip.csv`, поставляемый в полезной нагрузке установщика, а не в публичном Git) объединяет публичные данные о соответствии IP-адресов странам и ASN. Атрибуция обязательна при распространении и создании производных работ:

- **Данные ASN:** [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) — публичные базы соответствия IP-адресов странам и ASN, лицензированные под **CC BY-SA 4.0** ([лицензия](https://creativecommons.org/licenses/by-sa/4.0/)). Конкретный пример: сеть `1.0.4.0/22` указана с ASN `38803` и организацией `Gtelecom Pty Ltd`, что совпадает с входящим в комплект CSV. Атрибуция источника: © iplocate/ip-address-databases contributors, CC BY-SA 4.0.
- **Данные геолокации (предыдущая/объединённая база):** DB-IP Lite — [DB-IP](https://db-ip.com), **CC BY 4.0** ([лицензия](https://creativecommons.org/licenses/by/4.0/)).
- **Статус:** точная дата снимка вышестоящего источника и полнота входящего в комплект CSV независимо не подтверждены; sidecar-файл SHA-256 скорректирован по фактическим байтам. Подробности: [GEOIP_LICENSE_AND_DEPLOYMENT.md](GEOIP_LICENSE_AND_DEPLOYMENT.md).
- Данные не дают полномочий на принудительные действия; страна/ASN описывают приблизительное происхождение регистрации сети, а не физическое местоположение человека.

### Прочие сторонние материалы

- Стандартная библиотека и инструментарий Go: лицензия Go/BSD; закреплённый хэш инструментария в [TOOLCHAINS.lock](TOOLCHAINS.lock), не распространяется.
- Microsoft Windows, Defender, Firewall/WFP и App Control: лицензия Microsoft; не являются частью репозитория.
- Фиды threat intelligence (Feodo Tracker, Spamhaus DROP, FireHOL, CINS, blocklist.de, Emerging Threats, IPsum, выходные узлы Tor): применяются условия провайдеров; снимки не входят в комплект. См. [docs/THREAT-INTELLIGENCE.md](docs/THREAT-INTELLIGENCE.md).
- Windows PowerShell 5.1: компонент платформы Microsoft, не распространяется.

---

## Сборка из исходного кода

Требования: Windows 11 x64, Windows PowerShell 5.1 x64, Go **1.27.5** (см. `TOOLCHAINS.lock`) и компилятор C, подходящий для детектора гонок Go.

```powershell
$env:GOTOOLCHAIN = 'go1.27.5'
# 1) deterministic source archive + SOURCE-MANIFEST
& .\build\Build-SourceRelease.ps1
# 2) full release gate + signed payload/installer + SBOM/provenance/sidecar/SHA256SUMS
& .\build\Build-GeDefenseStandalone.ps1
# 3) offline publish verification (no Git/VCS required with the explicit override)
& .\build\Publish-GitHubRelease.ps1 -VerifyOnly -AllowMissingVcs
```

Идентичность подписи должна быть подготовлена в хранилище сертификатов учётной записи сборки (закрытый ключ, EKU подписи кода); `certificates/release-thumbprint.txt` ссылается на неё только по отпечатку. Закрытые ключи никогда не коммитятся. См. [docs/BUILDING.md](docs/BUILDING.md).

---

## Обратная связь и участие

- Сообщения об ошибках, ложных срабатываниях и пожелания к функциональности: [GitHub Issues](https://github.com/visiongaiatechnology/gedefensewin/issues).
- Раскрытие информации о безопасности: следуйте [SECURITY.md](SECURITY.md) — не публикуйте эксплуатируемые подробности до появления исправления.
- Участие: см. [CONTRIBUTING.md](CONTRIBUTING.md) и [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Действует [Contributor License Agreement](CONTRIBUTOR-LICENSE-AGREEMENT.md) (контрибьюторы сохраняют авторские права и предоставляют VGT бессрочную, безотзывную лицензию с правом сублицензирования, включая коммерческое/двойное лицензирование наряду с `AGPL-3.0-only`).

**Спасибо за тестирование бета-версии GeDefense Titan.** Воспроизводимая обратная связь — включая честные отчёты о сбоях — делает следующий выпуск лучше.
