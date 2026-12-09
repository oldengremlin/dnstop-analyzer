# CLAUDE.md

Настанови для роботи з цим репозиторієм.

## Мова

- **Усі коментарі в коді, пояснення, документація (README тощо) — виключно українською.**
- **`--help`, описи опцій і будь-який вивід CLI для людини — українською.**
- **Повідомлення в syslog (і в `log_file`) — англійською.** Формат: `ДІЯ IP: причина`,
  наприклад `BLOCK 1.2.3.4: 9.1% of queries ... >= threshold 7% in 3 consecutive windows ...`.
  Кожне BLOCK/UNBLOCK обов'язково містить причину.
- Повідомлення комітів — українською.

## Цільове середовище

- Сервери `ns` і `ns2`, **Debian 10 (buster), Perl 5.28**. Не використовувати можливості
  Perl новіші за 5.28 (сигнатури підпрограм, `isa`, `say` без `use feature` тощо).
- **Лише core-модулі Perl** (`SDBM_File`, `Sys::Syslog`, `Getopt::Long`, `POSIX`, `Fcntl`,
  `File::*`, `Test::More`). Жодних модулів з CPAN.
- Зовнішні програми: `tcpdump`, `dnstop`, `iptables`/`iptables-save` (iptables 1.8),
  `sudo`, `pgrep`, `gzip`, `find`.

## Структура

- `dnstop-analyzer` — єдиний скрипт (Perl).
- `dnstop-analyzer.conf.pl` — приклад конфігурації (Perl-файл, що повертає геш).
- `contrib/` — systemd-юніт тощо.
- `t/` — тести (`prove -v t/`); `t/bin/` — заглушки `iptables` і `iptables-save`.

## Стан і конфігурація

- Стан зберігається в SDBM-базах у `state_dir`: `settings`, `over`, `under`, `lastseen`, `blocked`.
- SDBM не вміє вкладених структур, тому ключі пласкі з префіксом
  (`ignore:1.2.3.4` → `"epoch|user|comment"`), списки — рядком через кому.
- Пріоритет значень: `settings` (SDBM, через `--set`) > файл конфігурації > `%DEFAULTS`.
- Доступ до баз — лише через `with_state()` (flock на `state_dir/.lock`).
- Новий динамічний параметр: додати в `%DEFAULTS` і `%DYNAMIC` (з функцією перевірки та описом
  українською), оновити README.

## Перевірка

    perl -c dnstop-analyzer
    prove -v t/
