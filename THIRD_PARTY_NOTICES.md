# Уведомления о сторонних компонентах — KIT Cascade V1.0

Русский перевод для удобства чтения. Англоязычный исходный текст приведён ниже без изменений; дополнительные собранные лицензии находятся в [лицензионном приложении](licenses/supplement/README.md).

**Исходное уведомление подготовлено для проверки и само по себе не подтверждает выполнение всех условий распространения.** Лицензия MIT в `LICENSE` относится только к собственному коду и документации KIT, Copyright (c) 2026 Kulikov Tech. Сторонние компоненты сохраняют свои лицензии и уведомления об авторских правах. KIT не предоставляет новых прав на сторонние компоненты.

## Xray-core v26.11.9 (Linux amd64)

Официальный проект: https://github.com/XTLS/Xray-core . Релиз и соответствующие исходники: https://github.com/XTLS/Xray-core/releases/tag/v26.11.9 ; https://github.com/XTLS/Xray-core/tree/v26.11.9 ; https://github.com/XTLS/Xray-core/archive/refs/tags/v26.11.9.tar.gz . Сценарий сборки: https://github.com/XTLS/Xray-core/blob/v26.11.9/.github/workflows/release.yml . Оригинальный архив: https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip .

SHA256 архива: `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` (совпадение с опубликованной суммой проверено 10.12.2026). Лицензия MPL 2.0 сохранена внутри оригинального архива и в [licenses/Xray-core-MPL-2.0.txt](licenses/Xray-core-MPL-2.0.txt). Архив вместе с README встроен без изменений. Перечень связанных Go-модулей извлечён из метаданных без запуска Xray: [Xray-linked-modules.tsv](licenses/Xray-linked-modules.tsv). Версия Go по метаданным — go1.27.3. Перечень не равнозначен полной проверке всех лицензий и атрибуций; применимые уведомления должны сохраняться. Дополнительно собраны корневые лицензии 44 модулей.

## GeoIP и GeoSite

Сценарий обновления ресурсов Xray указывает XTLS/Xray-rules-dat как источник GeoIP Lite и GeoSite Standard. Он получает обновляемые ресурсы веток релизов, поэтому точная историческая ревизия баз не определяется только тегом Xray.

- Сценарий: https://github.com/XTLS/Xray-core/blob/v26.11.9/.github/workflows/scheduled-assets-update.yml
- Проект, авторство и история: https://github.com/XTLS/Xray-rules-dat ; https://github.com/XTLS/Xray-rules-dat/releases
- Исходные данные и сборка: https://github.com/XTLS/Xray-rules-dat/tree/geoip ; https://github.com/XTLS/Xray-rules-dat/tree/geosite
- Лицензии проекта: https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE ; https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE-GeoSite ; https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE-GeoSite-inherit
- Атрибуция IPinfo Lite (где применимо): IP address data powered by IPinfo (https://ipinfo.io). CC BY-SA 4.0: https://creativecommons.org/licenses/by-sa/4.0/ ; https://ipinfo.io/developers/ipinfo-lite-database .

SHA256 встроенных файлов:

- `geoip.dat`: `283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4`
- `geosite.dat`: `daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7`
- `xray`: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`

Точное соответствие исторических исходных ревизий, доступность исходных данных, лицензии всех включённых данных и полнота атрибуций не подтверждены. Текущая документация указывает GPL-3.0, MIT и унаследованные условия данных, но не доказывает применение MIT или GPL к каждой исторической базе. Нельзя считать исходное уведомление само по себе достаточным основанием для распространения бинарного комплекта.

## Системные зависимости и сохранение сборки

APT-пакеты не встроены в установщик и сохраняют собственные лицензии. Исторический `NOTICE.md` является входным файлом сборки и сохранён побайтно, в том числе внутри KIT-Cascade.run. Сопроводительные уведомления размещаются отдельно. См. также [лицензионное приложение](licenses/supplement/README.md).

---

# Third-party notices — KIT Cascade V1.0

**Draft for review — not yet a redistribution clearance.**

The MIT license in `LICENSE` covers original KIT Cascade code and documentation only.
Copyright (c) 2026 Kulikov Tech. Third-party components retain their
own licenses and copyright notices. No license grant for third-party components
is made by KIT Cascade.

## Xray-core v26.11.9 (Linux amd64)

- Upstream: https://github.com/XTLS/Xray-core
- Release: https://github.com/XTLS/Xray-core/releases/tag/v26.11.9
- Corresponding tagged source: https://github.com/XTLS/Xray-core/tree/v26.11.9
- Source archive: https://github.com/XTLS/Xray-core/archive/refs/tags/v26.11.9.tar.gz
- Upstream build workflow: https://github.com/XTLS/Xray-core/blob/v26.11.9/.github/workflows/release.yml
- Original binary archive: https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
- SHA-256: `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` (matches official release asset digest checked 2026-12-10).
- License: Mozilla Public License 2.0; original text retained inside the upstream archive and copied unchanged to `licenses/Xray-core-MPL-2.0.txt`.
- The upstream archive, including its README, is embedded without modification in the accepted installer.
- Linked Go modules: see `licenses/Xray-linked-modules.tsv`, extracted from binary build metadata without executing Xray. This inventory is not a complete license/attribution review. Go toolchain reported by metadata: go1.27.3. Preserve all applicable upstream dependency notices before redistribution.

## GeoIP and GeoSite

The tagged upstream asset-update workflow identifies XTLS/Xray-rules-dat as the source of GeoIP Lite and GeoSite Standard. It downloads moving release-branch assets, so the exact historical data revision cannot be inferred solely from the Xray tag.

- Workflow: https://github.com/XTLS/Xray-core/blob/v26.11.9/.github/workflows/scheduled-assets-update.yml
- Project and credits: https://github.com/XTLS/Xray-rules-dat
- Historical releases: https://github.com/XTLS/Xray-rules-dat/releases
- GeoIP sources/build instructions: https://github.com/XTLS/Xray-rules-dat/tree/geoip
- GeoSite sources/build instructions: https://github.com/XTLS/Xray-rules-dat/tree/geosite
- Project licenses: https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE ; https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE-GeoSite ; https://github.com/XTLS/Xray-rules-dat/blob/main/LICENSE-GeoSite-inherit
- IPinfo Lite attribution (where applicable): IP address data powered by IPinfo (https://ipinfo.io). CC BY-SA 4.0: https://creativecommons.org/licenses/by-sa/4.0/ . See https://ipinfo.io/developers/ipinfo-lite-database .

Actual embedded hashes:

- `geoip.dat`: `283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4`
- `geosite.dat`: `daaae9760ab5e687845817967257a6e9883d42ac9c09f4b774a32bd5cb39b4d7`
- `xray`: `e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d`

Exact matching historical geodata source commits, source availability, licenses of
all incorporated data, and any required attributions remain to be verified.
Current upstream documentation describes GPL-3.0 and MIT tools and inherited data
terms; it is not evidence that every embedded historical data file is MIT or GPL.
Do not distribute the binary bundle based on this draft alone.

## System dependencies

APT-installed system packages are not bundled in the installer. Their respective
licenses apply. This notice does not relicense those packages.

## Build fidelity

`NOTICE.md` in the source tree is an original build input; the same bytes are
inside KIT-Cascade.run. Keep that file unchanged when reproducing V1.0. This
external notice is separate from the embedded historical notice. Final release
notices must accompany binary downloads and clarify the historical wording.
