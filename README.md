# dnstop-analyzer

Аналізатор DNS-трафіку для DNS-серверів: безперервно пише трафік `udp port 53`
у хвилинні pcap-зрізи (`tcpdump`), рахує статистику по джерелах (`dnstop`) і
автоматично блокує через `iptables` адреси, що займають надто велику частку
запитів. Коли джерело заспокоюється або замовкає — блокування знімається.

Кожна дія записується в **syslog** разом із причиною.

## Як це працює

1. `tcpdump` пише зрізи `dns-YYYYmmddHHMMSS.pcap` у `dump_dir` (за замовчуванням
   по 60 с, 1440 файлів — тобто добу, після чого tcpdump сам завершується і
   скрипт його перезапускає).
2. Кожен завершений зріз (усі, крім останнього, який ще пишеться) проганяється
   через `dnstop`; текстовий звіт кладеться в `report_dir`.
3. З розділу `Sources` звіту беруться адреси та їхня частка запитів у відсотках:
   - частка `>= threshold` **`streak` зрізів поспіль** → **BLOCK**
     (`iptables -A INPUT -s IP -j REJECT --reject-with icmp-host-prohibited`);
   - заблокована адреса має частку `< threshold` **`streak` зрізів поспіль** → **UNBLOCK**;
   - заблокована адреса **не з'являється у звітах `cooldown` секунд** → **UNBLOCK**
     («мовчун»);
   - адреси зі списку `ignore` ніколи не блокуються.
4. Оброблений pcap переноситься в `dump_dir/done` і стискається; звіт теж стискається.
   Через `keep_days` днів старі pcap видаляються.
5. Після кожного проходу в `save_file` (`reject.filter`) пишеться знімок
   `iptables-save` з обнуленими лічильниками.

«Зріз поспіль» означає саме поспіль: якщо адреса зникла зі звіту, її серія
«вище порогу» обнуляється.

## Вимоги

- Debian 10 (buster) або новіший, Perl 5.28+ — **лише core-модулі**, нічого з CPAN.
- Пакети: `tcpdump`, `dnstop`, `iptables`, `procps` (`pgrep`), `sudo` (якщо не від root).

```bash
apt install tcpdump dnstop iptables procps
```

## Встановлення

```bash
install -m 0755 dnstop-analyzer /usr/local/sbin/dnstop-analyzer
```

```bash
install -m 0644 dnstop-analyzer.conf.pl /etc/dnstop-analyzer.conf.pl
```

Відредагуйте `/etc/dnstop-analyzer.conf.pl` (інтерфейс, `work_dir`, список `ignore`)
окремо для `ns` і `ns2`, якщо вони відрізняються. Перевірка:

```bash
perl -c /etc/dnstop-analyzer.conf.pl
```

```bash
dnstop-analyzer --show
```

### Запуск через systemd (рекомендовано)

Від root `sudo` не потрібен. У конфігурації варто вказати
`work_dir => '/var/lib/dnstop-analyzer'`.

```bash
cp contrib/dnstop-analyzer.service /etc/systemd/system/
```

```bash
systemctl daemon-reload
```

```bash
systemctl enable --now dnstop-analyzer
```

### Запуск від звичайного користувача

Як і раніше — з робочого каталогу, з `use_sudo => 1`. Користувачеві потрібен
`sudo` **без пароля** (скрипт викликає `sudo -n`, щоб не зависати на запиті пароля)
для `tcpdump`, `dnstop`, `iptables`, `iptables-save`, `mkdir`, `mv`, `gzip`, `find`.

```bash
dnstop-analyzer --run
```

## Конфігурація

Два рівні:

| Рівень | Де | Що |
|---|---|---|
| Статичний | `dnstop-analyzer.conf.pl` | Perl-файл, що повертає геш `{ ... }`. Будь-які параметри. |
| Динамічний | SDBM-база `state_dir/settings` | `threshold`, `streak`, `cooldown`, додаткові адреси `ignore`. Має **пріоритет** над файлом. |

Пошук файлу конфігурації: `-c ФАЙЛ`, `$DNSTOP_ANALYZER_CONF`,
`/etc/dnstop-analyzer.conf.pl`, `./dnstop-analyzer.conf.pl`. Якщо нічого не
знайдено — використовуються вбудовані значення.

Відносні шляхи (`report_dir`, `state_dir`, `log_file`, `save_file`) рахуються від `work_dir`.

### Основні параметри

| Параметр | За замовчуванням | Опис |
|---|---|---|
| `interface` | `eth0` | інтерфейс для tcpdump |
| `capture_filter` | `udp port 53` | фільтр tcpdump |
| `rotate_seconds` / `rotate_files` | `60` / `1440` | `tcpdump -G` / `-W` |
| `dump_dir` | `/tmp/dns-pcap` | куди пишуться pcap |
| `keep_days` | `3` | скільки днів тримати оброблені pcap |
| `dnstop_args` | `-4 -Q -R -l9` | аргументи dnstop |
| `work_dir` | `.` | база для відносних шляхів |
| `chain` / `reject_with` | `INPUT` / `icmp-host-prohibited` | параметри правила iptables |
| `manage_foreign` | `1` | чи знімати REJECT-правила, додані не скриптом |
| `use_sudo` | `1` | `sudo -n` перед привілейованими командами, якщо не root |
| `syslog_facility` | `daemon` | facility для syslog |
| `threshold` | `7` | **динамічний**: поріг частки запитів, % |
| `streak` | `3` | **динамічний**: зрізів поспіль для BLOCK/UNBLOCK |
| `cooldown` | `600` | **динамічний**: секунд тиші до зняття блокування |
| `ignore` | `[]` | адреси, які ніколи не блокуються |

## Керування на льоту

Працюючий демон перечитує динамічні налаштування на кожному зрізі — перезапуск
не потрібен. Якщо демон працює від root, команди теж запускайте через `sudo`
(база стану належить root).

```bash
dnstop-analyzer --show                      # ефективні налаштування і звідки вони
```

```bash
dnstop-analyzer --set threshold=10          # змінити поріг
```

```bash
dnstop-analyzer --reset threshold           # повернути значення з файлу
```

```bash
dnstop-analyzer --ignore-add 192.0.2.53 --comment "резолвер філії"
```

```bash
dnstop-analyzer --ignore-del 192.0.2.53
```

```bash
dnstop-analyzer --status                    # хто заблокований, коли і чому; кандидати
```

Адреси з `ignore` у файлі конфігурації через `--ignore-del` не вилучаються —
їх треба прибрати з файлу.

### Підбір порогу

`--dry-run` (`-n`) нічого не змінює — ні iptables, ні стан, ні журнал — лише
друкує на stderr, що було б зроблено. Зручно, щоб «приміряти» поріг на вже
зібраних звітах:

```bash
dnstop-analyzer --analyze dnstop-analyzer-results/dns-20261209120000.pcap.txt -n
```

```bash
dnstop-analyzer --once -n                   # усі накопичені pcap, без змін
```

## Журнал

Кожна подія йде в syslog (тег `dnstop-analyzer`, facility `daemon`) і дублюється в
`log_file`. Повідомлення — англійською:

```
BLOCK 198.51.100.7: 45.0% of queries (900 in last window) >= threshold 7% in 3 consecutive windows [41.2%, 44.0%, 45.0%], window 20261209120003
UNBLOCK 198.51.100.7: 1.2% of queries < threshold 7% in 3 consecutive windows [3.1%, 2.0%, 1.2%], window 20261209124503
UNBLOCK 203.0.113.9: no queries for 612s (cooldown 600s), window 20261209130103
ADOPT 192.0.2.66: existing REJECT rule found in chain INPUT, will be managed
FORGET 192.0.2.66: rule no longer present in iptables (removed externally)
CONFIG threshold changed from 7 to 10 by olden
IGNORE add 192.0.2.53 by olden (резолвер філії)
```

Перегляд:

```bash
journalctl -t dnstop-analyzer -f
```

```bash
grep dnstop-analyzer /var/log/syslog
```

## Стан

Каталог `state_dir` містить SDBM-бази (`*.pag`, `*.dir`):

| База | Ключ → значення |
|---|---|
| `settings` | `threshold`/`streak`/`cooldown` → число; `ignore:IP` → `epoch\|user\|comment` |
| `over` | IP → історія відсотків вище порогу, `"9.1,8.4"` |
| `under` | IP (лише заблоковані) → історія відсотків нижче порогу |
| `lastseen` | IP (лише заблоковані) → epoch останньої появи у звіті |
| `blocked` | IP → `epoch\|auto\|причина` або `epoch\|foreign\|...` |

SDBM не вміє вкладених структур, тому використано пласкі ключі з префіксом
(`ignore:...`) і списки через кому. Доступ до баз серіалізовано через `flock`,
тож CLI-команди безпечно виконувати під час роботи демона.

## Відмінності від bash-версії

- Усе в одному Perl-скрипті; дані винесено в конфігурацію.
- `threshold`, `streak`, `cooldown`, `ignore` змінюються на льоту.
- Кожна дія — в syslog з причиною.
- Серія «вище порогу» обнуляється, якщо адреса зникла зі звіту (раніше
  три появи з перервами теж давали блокування).
- Враховуються лише REJECT-правила в ланцюжку `chain` (раніше — у будь-якому).
- Перед `-A` перевіряється `iptables -C`, тож правило не дублюється.
- Бази стану не розростаються: `under`/`lastseen` тримаються лише для заблокованих,
  нульові лічильники видаляються.
- Якщо `iptables-save` не спрацював, рішення для зрізу не ухвалюються (раніше
  порожній список міг призвести до дублювання правил).
- Можна не чіпати чужі правила: `manage_foreign => 0`.

## Тести

```bash
prove -v t/
```

Тести працюють без root і без dnstop: `t/bin/` містить заглушки `iptables` та
`iptables-save`, а звіти dnstop генеруються синтетично.

## Ліцензія

Copyright (C) 2026  Oleksandr Russkikh (aka Olden Gremlin)

GNU GPL v3 або новіша — див. [LICENSE](LICENSE).
