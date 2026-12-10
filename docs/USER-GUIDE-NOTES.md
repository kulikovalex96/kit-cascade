# Уточнения к авторской инструкции / User guide notes

Авторский INSTALL.txt сохранён без изменений.

- Перед установкой после проверки внешней SHA256 выполните `bash /root/KIT-Cascade.run package-check`. При отсутствии Python проверяется только встроенный payload. Это не установка и не доказательство подлинности.
- Для обновления поддерживаемой 09-RC1 используйте штатный пункт обновления с сохранением данных. Не используйте очистку для обновления. После обновления проверьте реальный клиент.
- В разделе 7.2 для нового EGRESS с другим IP следует обращаться к разделу 6.1, а не считать восстановление универсальной миграцией.
- Отрицательный результат HAPP Android 4.13.0 не доказывает несовместимость со всеми версиями Xray 26.11; проверенные версии указаны в README.

English: verify the outer hash before the package check; update supported 09-RC1 using the data-preserving update option, never cleanup; for a replacement EGRESS with a new IP refer to section 6.1. A single unsuccessful Android client test does not establish a general incompatibility. See README for the actual verification scope.
