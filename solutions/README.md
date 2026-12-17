# Практическая работа № 3

## Подсистема безопасности Linux: пользователи, права, SSH, процессы

**Выполнил** Шевырев Р.М.  
**Группа** топ ит 1.2  
**Проверил** Береснев А.Д  
**Год** 2026

## Цель работы

Освоить управление пользователями, группами и правами доступа в Linux, проверить подключение по SSH двумя способами, изучить делегирование команд через `sudo`, управление процессами и сбор сведений для аудита безопасности.



## 1. Стенд и подключение по паролю

В глобальной конфигурации SSH для первой части предусмотрены следующие параметры.

| Директива | Значение |
|---|---|
| `PermitRootLogin` | `yes` |
| `PasswordAuthentication` | `yes` |
| `MaxAuthTries` | `2` |
| `LoginGraceTime` | `30` |
| `Port` | `22` на ВМ |

Проверка состояния службы и подключений на ВМ:

```
systemctl status ssh --no-pager
ss -ltnp 'sport = :22'
/usr/sbin/sshd -t
/usr/sbin/sshd -T | awk 'tolower($1) ~ /^(permitrootlogin|passwordauthentication|maxauthtries|logingracetime|port)$/'
who
ss -tnp state established '( sport = :22 )'
```

Команды запуска сессий и копирования с хоста:

```
ssh -p 2221 -o PreferredAuthentications=password -o PubkeyAuthentication=no root@127.0.0.1
ssh -p 2221 -o PreferredAuthentications=password -o PubkeyAuthentication=no srm-1@127.0.0.1

scp -P 2221 script31 srm-1@127.0.0.1:script31
scp -P 2221 srm-1@127.0.0.1:script31 back
cmp script31 back
```

**Результаты проверки в Debian.** Служба SSH активна. Отпечаток ключа Ed25519 совпал с отпечатком в консоли ВМ. Команда `cmp` не обнаружила различий между исходным файлом и полученной копией.

| Пользователь | Терминал | Адрес сервера | Адрес клиента |
|---|---|---|---|
| `root` | `pts/1` | `10.0.2.15:22` | `10.0.2.2:54960` |
| `srm-1` | `pts/0` | `10.0.2.15:22` | `10.0.2.2:54952` |

Третье соединение использовалось для сбора результатов. В журнале входы по паролю отмечены строками `Accepted password`.

```text
SHA256:wF1rqcym5CQp0JMzjOzM1uvzc8m6Rc0u+1MHtMMsYGQ
active
logingracetime 30
maxauthtries 2
permitrootlogin yes
passwordauthentication yes
root     sshd         2026-12-16 04:15 (10.0.2.2)
u3       seat0        2026-12-16 04:14
u3       tty1         2026-12-16 04:14
root     sshd pts/1   2026-12-16 04:15 (10.0.2.2)
srm-1     sshd pts/0   2026-12-16 04:14 (10.0.2.2)
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess                        
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=1200,fd=6))
LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=1200,fd=7))
State Recv-Q Send-Q Local Address:Port Peer Address:Port Process                                                               
ESTAB 0      0          10.0.2.15:22       10.0.2.2:54960 users:(("sshd-session",pid=1159,fd=7),("sshd-session",pid=1093,fd=7))
ESTAB 0      0          10.0.2.15:22       10.0.2.2:54952 users:(("sshd-session",pid=1090,fd=7),("sshd-session",pid=1082,fd=7))
ESTAB 0      0          10.0.2.15:22       10.0.2.2:60356 users:(("sshd-session",pid=1192,fd=7),("sshd-session",pid=1185,fd=7))
Dec 16 04:14:46 rost sshd-session[966]: Accepted password for srm-1 from 10.0.2.2 port 60338 ssh2
Dec 16 04:14:47 rost sshd-session[992]: Accepted password for srm-1 from 10.0.2.2 port 60348 ssh2
Dec 16 04:14:52 rost sshd-session[1082]: Accepted password for srm-1 from 10.0.2.2 port 54952 ssh2
Dec 16 04:15:01 rost sshd-session[1093]: Accepted password for root from 10.0.2.2 port 54960 ssh2
```

## 2. Пользователи и группы

Скрипт `script31` принимает количество пользователей и начальный номер. Он проверяет аргументы и полномочия, пропускает существующие записи и устанавливает пароли новым пользователям через стандартный ввод `chpasswd`.

Полный код приведён в [приложении А](#appendix-a).

```
./script31 5 1
groupadd -f project
usermod -aG project u1
usermod -aG project u2
for account in u1 u2; do id "$account"; done
getent passwd u1 u2 u3 u4 u5
getent group project u1 u2 u3 u4 u5
```

**Результаты проверки в Debian.** Первый запуск создал пять пользователей. Повторный запуск пропустил все пять записей. Сравнение полей пароля `u1` и `u2` в `/etc/shadow` показало, что хеши различаются. Сами хеши в отчёт не включены.

```text
Created u1
Created u2
Created u3
Created u4
Created u5
Skipping existing user u1
Skipping existing user u2
Skipping existing user u3
Skipping existing user u4
Skipping existing user u5
uid=1002(u1) gid=1002(u1) groups=1002(u1),1007(project)
uid=1003(u2) gid=1003(u2) groups=1003(u2),1007(project)
u1:x:1002:1002::/home/u1:/bin/bash
u2:x:1003:1003::/home/u2:/bin/bash
u3:x:1004:1004::/home/u3:/bin/bash
u4:x:1005:1005::/home/u4:/bin/bash
u5:x:1006:1006::/home/u5:/bin/bash
u1:x:1002:
u2:x:1003:
u3:x:1004:
u4:x:1005:
u5:x:1006:
project:x:1007:u1,u2
hashes different: 1
```

Поля записи `passwd` по порядку: имя, маркер пароля, UID, GID основной группы, поле GECOS с описанием, домашний каталог, оболочка. Маркер `x` указывает на хранение поля пароля в `shadow`. В `group` записаны имя группы, поле пароля группы, GID и список явно указанных членов. Основная группа пользователя определяется по его GID из `passwd`.

После `usermod -aG project u3` запись базы меняется сразу. Процессы уже открытого терминала сохраняют список дополнительных групп, выданный при запуске сессии. `id u3` читает сведения о пользователе по имени, а `id` без аргументов показывает полномочия текущего процесса. В новой сессии список включает `project`.

На физическом терминале `tty1` до повторного входа команда `id` показала только группу `u3`. В это же время `getent group project` уже включала `u3`. После повторного входа в выводе `id` появилась группа `1007(project)`.

**Вход под u3 и переход к u1**

```text
Debian GNU/Linux 13 rost tty1

rost login: u3
Password:
Linux rost 6.12.113+deb13-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.113-1 (2026-10-15) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
u3@rost:~$ id
uid=1004(u3) gid=1004(u3) groups=1004(u3)
u3@rost:~$ su - u1
Password:
u1@rost:~$ id
uid=1002(u1) gid=1002(u1) groups=1002(u1),1007(project)
u1@rost:~$
```

**Проверка в открытой сессии после добавления u3 в project**

```text
u3@rost:~$ id
uid=1004(u3) gid=1004(u3) groups=1004(u3)
u3@rost:~$ getent group project
project:x:1007:u1,u2,u3
u3@rost:~$
```

**Группы u3 после повторного входа**

```text
Debian GNU/Linux 13 rost tty1

rost login: u3
Password:
Linux rost 6.12.113+deb13-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.113-1 (2026-10-15) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
Last login: Wed Dec 16 04:14:58 EST 2026 on tty1
u3@rost:~$ id
uid=1004(u3) gid=1004(u3) groups=1004(u3),1007(project)
u3@rost:~$
```

## 3. Права на файлы и каталоги

| Объект | Владелец и группа | Режим | Результат проверки |
|---|---|---|---|
| `/DATA` | `root:project` | `2775` | `u1` удалил файл, созданный `u2`. Для `u4` создание запрещено |
| `/DATA/test` | `u1:project` | `0664` | `u2` добавил строку, `u4` прочитал обе строки |
| `/DATA/sec1` | `root:root` | `1777` | Sticky bit запретил удаление и переименование чужих файлов |
| `/DATA/sec2` | `u1:sec2read` | `2750` | `u1` создаёт и удаляет файлы, `u3` не может получить список имён |
| `/DATA/sec2/notes` | `u1:sec2read` | `0640` | `u4` и `u5` смогли прочитать файл. Запись запрещена |
| `/DATA/sec3` | `root:root` | `0755` | `u3` запустил копию редактора |
| `/DATA/sec3/nano` | `u1:sec2read` | `4755` → `0755` | Во время опыта `u3` записал строку с эффективным UID владельца `u1` |

SGID на `/DATA` обеспечивает наследование группы `project`. ACL по умолчанию сохраняет групповую запись для новых файлов, созданных с обычным режимом `0666`. В каталоге `sec2` права на чтение предоставлены группе `sec2read`.

**Результаты проверки в Debian.** Через `/DATA/sec3/nano /DATA/sec2/notes` пользователь `u3` добавил текст «u3 via nano». После проверки с копии снят бит SUID. Ниже зафиксированы права во время опыта. Для системной команды `passwd` подтверждён режим `4755` с владельцем `root`.

```text
u3 via nano initial
drwxrwsr-x 2775 root:project /DATA
drwxrwxrwt 1777 root:root /DATA/sec1
-rw-r--r-- 644 u3:u3 /DATA/sec1/u3
-rw-r--r-- 644 u1:u1 /DATA/sec1/u1
drwxr-s--- 2750 u1:sec2read /DATA/sec2
-rw-r----- 640 u1:sec2read /DATA/sec2/notes
-rw-rw-r-- 664 u1:project /DATA/test
drwxr-xr-x 755 root:root /DATA/sec3
-rwsr-xr-x 4755 u1:sec2read /DATA/sec3/nano
# file: /DATA
# owner: root
# group: project
# flags: -s-
user::rwx
group::rwx
other::r-x
default:user::rwx
default:group::rwx
default:other::r-x
```

```text
-rwsr-xr-x 4755 root:root /usr/bin/passwd
u1 removed file created by u2
u3 via nano initial
edited
```

```text
u1 echo project >/DATA/test
OK
u2 echo shared >>/DATA/test
OK
u4 cat /DATA/test
project
shared
OK
u4 touch /DATA/denied
touch: cannot touch '/DATA/denied': Permission denied
DENIED
u1 touch /DATA/sec1/u1
OK
u3 touch /DATA/sec1/u3
OK
u3 rm -f /DATA/sec1/u1
rm: cannot remove '/DATA/sec1/u1': Operation not permitted
DENIED
u1 mv /DATA/sec1/u3 /DATA/sec1/a
mv: cannot move '/DATA/sec1/u3' to '/DATA/sec1/a': Operation not permitted
DENIED
u1 umask 027; echo initial >/DATA/sec2/notes; touch /DATA/sec2/t && rm /DATA/sec2/t
OK
u4 cat /DATA/sec2/notes
initial
OK
u4 echo change >>/DATA/sec2/notes
bash: line 1: /DATA/sec2/notes: Permission denied
DENIED
u5 cat /DATA/sec2/notes
initial
OK
u5 echo change >>/DATA/sec2/notes
bash: line 1: /DATA/sec2/notes: Permission denied
DENIED
u3 ls /DATA/sec2
ls: cannot open directory '/DATA/sec2': Permission denied
DENIED
/usr/bin/su
/usr/bin/gpasswd
/usr/bin/passwd
/usr/bin/chsh
/usr/bin/sudo
/usr/bin/chfn
/usr/bin/mount
/usr/bin/umount
/usr/bin/newgrp
```

## 4. Аутентификация SSH по ключам

| Директива | Значение после перехода на ключи |
|---|---|
| `PermitRootLogin` | `no` |
| `PubkeyAuthentication` | `yes` |
| `AuthorizedKeysFile` | `.ssh/authorized_keys` |
| `PasswordAuthentication` | `no` |
| `KbdInteractiveAuthentication` | `no` |
| `MaxAuthTries` / `LoginGraceTime` | `2` / `30` |

Открытый ключ установлен вручную для `rostislav` и `srm-1`. После проверки входа в отдельной сессии выполнены `sshd -t` и перезапуск SSH.

```
ssh-keygen -t ed25519 -f ~/.ssh/lab3_ed25519
ssh -p 2221 -i ~/.ssh/lab3_ed25519 rostislav@127.0.0.1 id
ssh -p 2221 -i ~/.ssh/lab3_ed25519 srm-1@127.0.0.1 id
ssh -p 2221 -o PubkeyAuthentication=no srm-1@127.0.0.1
ssh -p 2221 -i ~/.ssh/lab3_ed25519 root@127.0.0.1
scp -P 2221 -i ~/.ssh/lab3_ed25519 srm-1@127.0.0.1:lab3/script31 script31-from-vm
```

**Результаты проверки в Debian.** Вход по ключу прошёл для обеих пользовательских записей. Сервер отклонил вход root и подключение без ключа. Контрольные суммы SHA-256 исходного и полученного по SCP файлов совпали.

```text
root     sshd         2026-12-16 04:14 (10.0.2.2)
700 srm-1 /home/srm-1/.ssh
600 srm-1 /home/srm-1/.ssh/authorized_keys
700 rostislav /home/rostislav/.ssh
600 rostislav /home/rostislav/.ssh/authorized_keys
```

```text
port 22
logingracetime 30
maxauthtries 2
permitrootlogin no
pubkeyauthentication yes
passwordauthentication no
authorizedkeysfile .ssh/authorized_keys
uid=1001(srm-1) gid=1001(srm-1) groups=1001(srm-1),27(sudo),100(users)
uid=1000(rostislav) gid=1000(rostislav) groups=1000(rostislav),24(cdrom),25(floppy),29(audio),30(dip),44(video),46(plugdev),100(users),101(netdev),103(bluetooth)
root@127.0.0.1: Permission denied (publickey).
srm-1@127.0.0.1: Permission denied (publickey).
ab73687341a65ff99c8b043da7d3599a623598706b62a4164aac7c8fe19b6cab  script31-from-vm
ab73687341a65ff99c8b043da7d3599a623598706b62a4164aac7c8fe19b6cab  ../../outputs/rost_linux/script31
```

## 5. su, sudo, процессы и фоновый запуск

Файл `/etc/sudoers.d/u1` с владельцем `root:root` и режимом `0440`:

```sudoers
u1 ALL=(root) /usr/bin/passwd u2, /usr/bin/passwd u3, /usr/bin/passwd u4, /usr/bin/passwd u5
```

| Проверка от `u1` | Результат проверки |
|---|---|
| `sudo /usr/bin/passwd u2` | Разрешена смена пароля `u2` |
| `sudo /usr/bin/passwd root` | Отказ политики sudo |
| `sudo /usr/bin/ls /root` | Отказ политики sudo |

Делегирование ограничено четырьмя тестовыми целями. Точные аргументы исключают другие параметры и имена. Владелец права менять чужой пароль может получить доступ к целевой записи, поэтому привилегированные учётные записи в список не включены.

**Проверка полномочий.** Для `srm-1` команда `sudo id` вернула UID 0. При запуске `su` сохранился каталог `/tmp`. Команда `su -` открыла оболочку в `/root`. В обоих случаях значение HOME было `/root`.

```text
Matching Defaults entries for srm-1 on rost:
    env_reset, mail_badpass,
    secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin,
    use_pty

User srm-1 may run the following commands on rost:
    (ALL : ALL) ALL
uid=0(root) gid=0(root) groups=0(root)
```

```text
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
/etc/sudoers.d/u1: parsed OK
u1 ALL=(root) /usr/bin/passwd u2, /usr/bin/passwd u3, /usr/bin/passwd u4, /usr/bin/passwd u5
440 root:root
[sudo] password for u1: New password: Retype new password: passwd: password updated successfully
sudo passwd root
[sudo] password for u1: Sorry, user u1 is not allowed to execute '/usr/bin/passwd root' as root on rost.rost.
exit=1
sudo ls /root
[sudo] password for u1: Sorry, user u1 is not allowed to execute '/usr/bin/ls /root' as root on rost.rost.
exit=1
Root or membership in the sudo group is required.
u1 exit=1
su
/tmp
/tmp
/root
SHELL=/bin/bash
PWD=/tmp
LOGNAME=root
XDG_SESSION_TYPE=tty
MOTD_SHOWN=pam
HOME=/root
LANG=en_US.UTF-8
SSH_CONNECTION=10.0.2.2 60362 10.0.2.15 22
XDG_SESSION_CLASS=user
USER=root
su -
/tmp
/root
/root
SHELL=/bin/bash
PWD=/root
LOGNAME=root
HOME=/root
LANG=en_US.UTF-8
USER=root
SHLVL=1
PS1=\t \u \w $
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MAIL=/var/mail/root
```

**Процессы и сигналы.** В `htop -s PERCENT_MEM` процессы отсортированы по памяти. После перехода в дерево клавишей F5 и поиска `sshd` клавишей F3 найден процесс 1093 для подключения root. В его ветви видны сеанс 1159 на `pts/1` и оболочка Bash с PID 1160.

**Сортировка процессов по памяти в htop**

```text
CPU 0    0.0%       Tasks: 43, 1 thr, 95 kthr; 1 running
CPU 1    0.0%       Load average: 0.31 0.09 0.03
Mem 125M/1.93G      Uptime: 00:01:36
Swp   0K/1.08G
Main    I/O

 PID USER       PRI NI  VIRT   RES   SHR S CPU% MEM%   TIME+ Command
 275 root        20  0 67468 28164 26776 S  N/A  1.4 0:00.13 /usr/lib/systemd/systemd-journald
   1 root        20  0 23856 14640 10652 S  N/A  0.7 0:00.64 /sbin/init
1327 root        20  0 19848 12516 10596 S  N/A  0.6 0:00.01 sshd-session: root [priv]
1093 root        20  0 19848 12484 10488 S  N/A  0.6 0:00.01 sshd-session: root [priv]
1143 root        20  0 22068 12412 10180 S  N/A  0.6 0:00.06 /usr/lib/systemd/systemd --user
1417 rostislav   20  0 22216 12208  9964 S  N/A  0.6 0:00.05 /usr/lib/systemd/systemd --user
 972 srm-1        20  0 22204 12164  9932 S  N/A  0.6 0:00.04 /usr/lib/systemd/systemd --user
1111 u3          20  0 22204 12144  9912 S  N/A  0.6 0:00.04 /usr/lib/systemd/systemd --user
 332 root        20  0 35496  9776  7776 S  N/A  0.5 0:00.05 /usr/lib/systemd/systemd-udevd
 615 root        20  0 19096  9168  7808 S  N/A  0.5 0:00.10 /usr/lib/systemd/systemd-logind
1159 root        20  0 20108  8260  6088 S  N/A  0.4 0:00.00 sshd-session: root@pts/1
 326 systemd-ti  20  0 91912  8084  6940 S  N/A  0.4 0:00.02 /usr/lib/systemd/systemd-timesyncd
 334 systemd-ti  20  0 91912  8084     0 S  N/A  0.4 0:00.00 /usr/lib/systemd/systemd-timesyncd
1397 root        20  0 11772  7728  6496 S  N/A  0.4 0:00.02 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
1334 root        20  0 20108  7360  5188 S  N/A  0.4 0:00.00 sshd-session: root@notty
 651 root        20  0 17536  6804  5808 S  N/A  0.3 0:00.00 /usr/sbin/wpa_supplicant -u -s -O DIR=/run/wpa_supplicant GROUP=netdev
1217 root        20  0  9668  6304  5400 S  N/A  0.3 0:00.01 login -- u3
1227 u3          20  0  8808  5644  3492 S  N/A  0.3 0:00.01 -bash
1160 root        20  0  8716  5596  3576 S  N/A  0.3 0:00.00 -bash
 607 messagebus  20  0  8504  5012  4120 S  N/A  0.2 0:00.12 /usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation
1123 u3          20  0  8232  4552  4168 S  N/A  0.2 0:00.00 /usr/bin/dbus-daemon --session --address=systemd: --nofork --nopidfile --systemd-activation
 984 srm-1        20  0  8232  4544  4160 S  N/A  0.2 0:00.00 /usr/bin/dbus-daemon --session --address=systemd: --nofork --nopidfile --systemd-activation
1429 rostislav   20  0  8232  4544  4160 S  N/A  0.2 0:00.00 /usr/bin/dbus-daemon --session --address=systemd: --nofork --nopidfile --systemd-activation
1546 u3          20  0  8192  4344  3156 R  N/A  0.2 0:00.00 htop -s PERCENT_MEM
 657 dhcpcd      20  0 10516  4312  3144 S  N/A  0.2 0:00.00 dhcpcd: enp0s3 [ip4] [ip6]
 974 srm-1        20  0 24720  3892  2064 S  N/A  0.2 0:00.00 (sd-pam)
1419 rostislav   20  0 24720  3872  2040 S  N/A  0.2 0:00.00 (sd-pam)
1113 u3          20  0 24720  3868  2040 S  N/A  0.2 0:00.00 (sd-pam)
1145 root        20  0 24468  3816  2000 S  N/A  0.2 0:00.00 (sd-pam)
 983 srm-1        20  0  7232  3676  3400 S  N/A  0.2 0:00.00 /usr/bin/mpris-proxy
1428 rostislav   20  0  7232  3628  3356 S  N/A  0.2 0:00.00 /usr/bin/mpris-proxy
1122 u3          20  0  7232  3472  3200 S  N/A  0.2 0:00.00 /usr/bin/mpris-proxy
1531 srm-1        20  0  7076  3340  3064 S  N/A  0.2 0:00.00 bash /home/srm-1/lab3/script32
 601 root        20  0  6876  2812  2564 S  N/A  0.1 0:00.00 /usr/sbin/cron -f
1165 root        20  0  8160  2732  2496 S  N/A  0.1 0:00.00 /sbin/agetty -o -- \u --noreset --noclear - linux
 658 root        20  0 10520  2688  1592 S  N/A  0.1 0:00.00 dhcpcd: [privileged proxy] enp0s3 [ip4] [ip6]
 705 dhcpcd      20  0 10520  2472  1376 S  N/A  0.1 0:00.00 dhcpcd: [DHCP6 proxy] fe80::cf91:66bb:4c83:fc9c
 722 dhcpcd      20  0 10520  2472  1376 S  N/A  0.1 0:00.00 dhcpcd: [DHCP6 proxy] fd17:625c:f037:2:bf17:5fb7:6941:51c0
1326 dhcpcd      20  0 10520  2472  1376 S  N/A  0.1 0:00.00 dhcpcd: [DHCP6 proxy] fd17:625c:f037:2:a00:27ff:fef3:7154
 771 dhcpcd      20  0 10520  2408  1312 S  N/A  0.1 0:00.00 dhcpcd: [BOOTP proxy] 10.0.2.15
 704 dhcpcd      20  0 10520  2344  1248 S  N/A  0.1 0:00.00 dhcpcd: [BPF ARP] enp0s3 10.0.2.15
F1 Help  F2 Setup  F3 Search  F4 Filter  F5 Tree  F6 SortBy  F7 Nice-  F8 Nice+  F9 Kill  F10 Quit
```

**Дерево процессов в htop и поиск sshd**

```text
CPU 0    0.0%       Tasks: 43, 1 thr, 95 kthr; 1 running
CPU 1    0.0%       Load average: 0.31 0.09 0.03
Mem 125M/1.93G      Uptime: 00:01:36
Swp   0K/1.08G
Main    I/O

 PID USER       PRI NI  VIRT   RES   SHR S CPU% MEM%   TIME+ Command
   1 root        20  0 23856 14640 10652 S  N/A  0.7 0:00.64 /sbin/init
 275 root        20  0 67468 28164 26776 S  N/A  1.4 0:00.13 └─ /usr/lib/systemd/systemd-journald
 326 systemd-ti  20  0 91912  8084  6940 S  N/A  0.4 0:00.02 └─ /usr/lib/systemd/systemd-timesyncd
 334 systemd-ti  20  0 91912  8084     0 S  N/A  0.4 0:00.00    └─ /usr/lib/systemd/systemd-timesyncd
 332 root        20  0 35496  9776  7776 S  N/A  0.5 0:00.05 └─ /usr/lib/systemd/systemd-udevd
 601 root        20  0  6876  2812  2564 S  N/A  0.1 0:00.00 └─ /usr/sbin/cron -f
 607 messagebus  20  0  8504  5012  4120 S  N/A  0.2 0:00.12 └─ /usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation
 615 root        20  0 19096  9168  7808 S  N/A  0.5 0:00.10 └─ /usr/lib/systemd/systemd-logind
 651 root        20  0 17536  6804  5808 S  N/A  0.3 0:00.00 └─ /usr/sbin/wpa_supplicant -u -s -O DIR=/run/wpa_supplicant GROUP=netdev
 657 dhcpcd      20  0 10516  4312  3144 S  N/A  0.2 0:00.00 └─ dhcpcd: enp0s3 [ip4] [ip6]
 658 root        20  0 10520  2688  1592 S  N/A  0.1 0:00.00    └─ dhcpcd: [privileged proxy] enp0s3 [ip4] [ip6]
 704 dhcpcd      20  0 10520  2344  1248 S  N/A  0.1 0:00.00       └─ dhcpcd: [BPF ARP] enp0s3 10.0.2.15
 705 dhcpcd      20  0 10520  2472  1376 S  N/A  0.1 0:00.00       └─ dhcpcd: [DHCP6 proxy] fe80::cf91:66bb:4c83:fc9c
 722 dhcpcd      20  0 10520  2472  1376 S  N/A  0.1 0:00.00       └─ dhcpcd: [DHCP6 proxy] fd17:625c:f037:2:bf17:5fb7:6941:51c0
 771 dhcpcd      20  0 10520  2408  1312 S  N/A  0.1 0:00.00       └─ dhcpcd: [BOOTP proxy] 10.0.2.15
1326 dhcpcd      20  0 10520  2472  1376 S  N/A  0.1 0:00.00       └─ dhcpcd: [DHCP6 proxy] fd17:625c:f037:2:a00:27ff:fef3:7154
 659 dhcpcd      20  0 10504  2256  1184 S  N/A  0.1 0:00.00       └─ dhcpcd: [network proxy] enp0s3 [ip4] [ip6]
 661 dhcpcd      20  0 10496  2128  1120 S  N/A  0.1 0:00.00       └─ dhcpcd: [control proxy] enp0s3 [ip4] [ip6]
 972 srm-1        20  0 22204 12164  9932 S  N/A  0.6 0:00.04 └─ /usr/lib/systemd/systemd --user
 974 srm-1        20  0 24720  3892  2064 S  N/A  0.2 0:00.00    └─ (sd-pam)
 983 srm-1        20  0  7232  3676  3400 S  N/A  0.2 0:00.00    └─ /usr/bin/mpris-proxy
 984 srm-1        20  0  8232  4544  4160 S  N/A  0.2 0:00.00    └─ /usr/bin/dbus-daemon --session --address=systemd: --nofork --nopidfile --systemd-activation
1093 root        20  0 19848 12484 10488 S  N/A  0.6 0:00.01 └─ sshd-session: root [priv]
1159 root        20  0 20108  8260  6088 S  N/A  0.4 0:00.00    └─ sshd-session: root@pts/1
1160 root        20  0  8716  5596  3576 S  N/A  0.3 0:00.00       └─ -bash
1111 u3          20  0 22204 12144  9912 S  N/A  0.6 0:00.04 └─ /usr/lib/systemd/systemd --user
1113 u3          20  0 24720  3868  2040 S  N/A  0.2 0:00.00    └─ (sd-pam)
1122 u3          20  0  7232  3472  3200 S  N/A  0.2 0:00.00    └─ /usr/bin/mpris-proxy
1123 u3          20  0  8232  4552  4168 S  N/A  0.2 0:00.00    └─ /usr/bin/dbus-daemon --session --address=systemd: --nofork --nopidfile --systemd-activation
1143 root        20  0 22068 12412 10180 S  N/A  0.6 0:00.06 └─ /usr/lib/systemd/systemd --user
1145 root        20  0 24468  3816  2000 S  N/A  0.2 0:00.00    └─ (sd-pam)
1165 root        20  0  8160  2732  2496 S  N/A  0.1 0:00.00 └─ /sbin/agetty -o -- \u --noreset --noclear - linux
1217 root        20  0  9668  6304  5400 S  N/A  0.3 0:00.01 └─ login -- u3
1227 u3          20  0  8808  5644  3492 S  N/A  0.3 0:00.01    └─ -bash
1546 u3          20  0  8192  4344  3156 R  N/A  0.2 0:00.00       └─ htop -s PERCENT_MEM
1327 root        20  0 19848 12516 10596 S  N/A  0.6 0:00.01 └─ sshd-session: root [priv]
1334 root        20  0 20108  7360  5188 S  N/A  0.4 0:00.00    └─ sshd-session: root@notty
1397 root        20  0 11772  7728  6496 S  N/A  0.4 0:00.02 └─ sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
1417 rostislav   20  0 22216 12208  9964 S  N/A  0.6 0:00.05 └─ /usr/lib/systemd/systemd --user
1419 rostislav   20  0 24720  3872  2040 S  N/A  0.2 0:00.00    └─ (sd-pam)
1428 rostislav   20  0  7232  3628  3356 S  N/A  0.2 0:00.00    └─ /usr/bin/mpris-proxy
F3 Next   S-F3 Prev   Esc Cancel   Search: sshd
```

Цепочка от оболочки до PID 1 по выводу `ps` совпала с `pstree -sp "$$"`. Для процесса `sleep` с PID 1091 отправлен SIGTERM. Второй процесс с PID 1500 после SIGSTOP перешёл в состояние `Ts`, после SIGCONT вернулся в `Ss` и завершился по SIGKILL.

```text
PID    PPID USER     STAT COMMAND
   1460    1459 srm-1     Ss   bash
    PID    PPID USER     STAT COMMAND
   1459    1452 srm-1     S    sshd-session
    PID    PPID USER     STAT COMMAND
   1452    1397 root     Ss   sshd-session
    PID    PPID USER     STAT COMMAND
   1397       1 root     Ss   sshd
    PID    PPID USER     STAT COMMAND
      1       0 root     Ss   systemd
systemd(1)---sshd(1397)---sshd-session(1452)---sshd-session(1459)---bash(1460)---pstree(1486)
1091 sleep 600
    PID TTY          TIME CMD
STOP
    PID    PPID USER     STAT CMD
   1500    1499 srm-1     Ts   sleep 600
CONT
    PID    PPID USER     STAT CMD
   1500    1499 srm-1     Ss   sleep 600
KILL
    PID    PPID USER     STAT CMD
```

Полный код `script32` приведён в [приложении Б](#appendix-b).

**Фоновое задание.** Скрипт каждые две секунды записывает время, PID и текущий PPID в `~/script32.log`. Задание 2337 переведено на передний план, остановлено сочетанием Ctrl+Z, продолжено в фоне и завершено.

```text
cd lab3; ./script32 &
[1] 2337
srm-1@rost:~/lab3$ jobs -l; echo $!; fg
[1]+  2337 Running                 ./script32 &
2337
./script32
^Z
[1]+  Stopped                 ./script32
srm-1@rost:~/lab3$ jobs; bg; jobs; kill %1; wait; exit
[1]+  Stopped                 ./script32
[1]+ ./script32 &
[1]+  Running                 ./script32 &
[1]+  Terminated              ./script32
logout
Connection to 127.0.0.1 closed.
```

**Закрытие SSH-сессии.** При обычном `exit` оба процесса продолжили работу. Для повторного опыта в интерактивной оболочке входа включена опция `shopt -s huponexit`. После выхода Bash отправил SIGHUP, и работу продолжил только экземпляр с `nohup`.

| Условия запуска | PID | PPID до выхода | После выхода |
|---|---|---|---|
| `&` | 1531 | 1527 | Продолжил работу, PPID 1 |
| `nohup` и `&` | 1579 | 1575 | Продолжил работу, PPID 1 |
| `huponexit` и `&` | 1782 | 1778 | Завершился |
| `huponexit`, `nohup` и `&` | 1819 | 1815 | Продолжил работу, PPID 1 |

После завершения оболочки оставшиеся процессы перешли под управление PID 1. По окончании эксперимента все экземпляры `script32` остановлены. Сохранены [первый журнал](evidence/proc) и [повторная проверка](evidence/hup).

```text
2026-12-16T04:15:45-05:00 PID=1531 PPID=1527
2026-12-16T04:15:47-05:00 PID=1531 PPID=1
2026-12-16T04:15:49-05:00 PID=1531 PPID=1
2026-12-16T04:15:49-05:00 PID=1579 PPID=1575
2026-12-16T04:15:51-05:00 PID=1579 PPID=1
2026-12-16T04:15:53-05:00 PID=1579 PPID=1
2026-12-16T04:15:53-05:00 PID=1782 PPID=1778
2026-12-16T04:15:58-05:00 PID=1819 PPID=1815
2026-12-16T04:16:00-05:00 PID=1819 PPID=1
2026-12-16T04:16:02-05:00 PID=1819 PPID=1
```

## 6. Аудит безопасности в паспорте системы

Версия V3 создана отдельным файлом на основе `script_passport_v2.sh`. Исходник второй работы сохранён без изменений. Скрипт собирает данные во временный каталог, формирует паспорт и записывает результат запуска в журнал. Полный код приведён в [приложении В](#appendix-c).

| Учётная запись | Условия | Результат |
|---|---|---|
| `root` | Прямой запуск | Сформирован [паспорт root](evidence/root.txt) |
| `srm-1` | Группа sudo | Два успешных запуска с разными именами файлов |
| `u1` | Ограниченное правило sudo | Отказ до сбора данных, код 1 |

Для `srm-1` утилита `lastlog2` показала дату, время, часовой пояс и источник входа. Утилита `lslogins` для входа в текущий день показала только время. В строках без сведений о входах указано «нет данных». Временные каталоги после запуска удалены.

**Паспорт системы** — [PASSPORT/inventory.txt](PASSPORT/inventory.txt).

```text
Формат v3 | режим доступа sudo | пользователь srm-1
=== host information ===
Wed Dec 16 04:16:00 EST 2026
rost

=== user information ===
srm-1
srm-1     sshd pts/0   Dec 16 04:15 (10.0.2.2)
root     sshd         Dec 16 04:15 (10.0.2.2)
root     sshd pts/1   Dec 16 04:15 (10.0.2.2)

=== Current directory ===
/home/srm-1/lab3
PASSPORT
script31
script32
script_passport_v3.sh

=== Kernel and architecture ===
system: Linux
Core version: 6.12.113+deb13-amd64
Architecture: x86_64

=== OS version ===
Debian GNU/Linux 13 (trixie)

=== CPU model and frequency ===
model: Intel(R) Core(TM) Ultra 5 125H
cpu MHz		: 2995.198
=== Logical CPUs ===
2

=== CPU cache ===
L1d cache: 96 KiB (2 instances)
L1i cache: 128 KiB (2 instances)
L2 cache: 4 MiB (2 instances)
L3 cache: 36 MiB (2 instances)

=== memory amount ===
2021028 kB

=== Motherboard ===
Producer: Oracle Corporation
model: VirtualBox

=== BIOS ===
Version: VirtualBox
Release Date: 12/01/2006

=== PCI device ===
00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)
00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]
00:01.1 IDE interface: Intel Corporation 82371AB/EB/MB PIIX4 IDE (rev 01)
00:02.0 VGA compatible controller: VMware SVGA II Adapter
00:03.0 Ethernet controller: Intel Corporation 82540EM Gigabit Ethernet Controller (rev 02)
00:04.0 System peripheral: InnoTek Systemberatung GmbH VirtualBox Guest Service
00:05.0 Multimedia audio controller: Intel Corporation 82801AA AC'97 Audio Controller (rev 01)
00:06.0 USB controller: Apple Inc. KeyLargo/Intrepid USB
00:07.0 Bridge: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 08)
00:0b.0 USB controller: Intel Corporation 82801FB/FBM/FR/FW/FRW (ICH6 Family) USB2 EHCI Controller
00:0d.0 SATA controller: Intel Corporation 82801HM/HEM (ICH8M/ICH8M-E) SATA Controller [AHCI mode] (rev 02)

=== Пользователи ===
USER	UID	GROUPS	LAST LOGIN	LAST PASSWORD CHANGE
root	0	root	Wed Dec 16 04:15:30 -0500 2026	Oct 18, 2026
rostislav	1000	rostislav cdrom floppy audio dip video plugdev users netdev bluetooth	Wed Dec 16 04:15:42 -0500 2026	Oct 18, 2026
srm-1	1001	srm-1 sudo users	Wed Dec 16 04:15:59 -0500 2026	Dec 16, 2026
u1	1002	u1 project	Wed Dec 16 04:15:00 -0500 2026	Dec 16, 2026
u2	1003	u2 project	нет данных	Dec 16, 2026
u3	1004	u3 project	Wed Dec 16 04:15:20 -0500 2026	Dec 16, 2026
u4	1005	u4 sec2read	нет данных	Dec 16, 2026
u5	1006	u5 sec2read	нет данных	Dec 16, 2026

=== Параметры sshd ===
port 22 [default]
logingracetime 30 [configured: /etc/ssh/sshd_config:3]
maxauthtries 2 [configured: /etc/ssh/sshd_config:2]
permitrootlogin no [configured: /etc/ssh/sshd_config:1]
pubkeyauthentication yes [configured: /etc/ssh/sshd_config:5]
passwordauthentication no [configured: /etc/ssh/sshd_config:4]

=== Топ-5 процессов по памяти ===
    PID    PPID USER                 %MEM COMMAND
    275       1 root                  1.4 systemd-journal
      1       0 root                  0.7 systemd
   1835    1397 root                  0.6 sshd-session
   1327       1 root                  0.6 sshd-session
   1093       1 root                  0.6 sshd-session

=== Подозрительные учётные записи ===
Empty password fields:
(none)
UID 0 accounts other than root:
(none)

=== Файлы с suid ===
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/gpasswd
/usr/bin/mount
/usr/bin/newgrp
/usr/bin/passwd
/usr/bin/su
/usr/bin/sudo
/usr/bin/umount
```

**Журнал двух запусков** — [PASSPORT/log/report.log](PASSPORT/log/report.log).

```text
2026-12-16T04:16:00-05:00 format=v3 user=srm-1 mode=sudo output=PASSPORT/inventory.txt
2026-12-16T04:16:00-05:00 format=v3 user=srm-1 mode=sudo output=PASSPORT/second.txt
```

## Ответы на контрольные вопросы

### 1. Парольная фраза SSH-ключа

Фраза шифрует закрытый ключ на диске. При копировании файла злоумышленнику придётся сначала подобрать фразу или иным способом получить доступ к расшифрованному ключу.

### 2. Отпечаток ключа сервера

По отпечатку сверяют, что сервер предъявил ожидаемый публичный ключ. При первом подключении подтверждённый ключ попадает в `known_hosts`. Если для того же адреса и порта предъявляется другой ключ, клиент выдаёт предупреждение о возможной подмене и при обычных настройках блокирует соединение до проверки причины.

### 3. Одинаковые пароли в shadow

Обычно одинаковые пароли дают различные записи из-за случайных солей. Установить совпадение простым сравнением строк нельзя. Сравнение возможно при одинаковых параметрах и соли либо при проверке конкретной догадки отдельно по каждой записи.

### 4. Атрибуты доступа

| Атрибут | Сокращённое название | Для файла | Для каталога |
|---|---|---|---|
| `r` | Read | Чтение содержимого | Список имён |
| `w` | Write | Изменение содержимого | Создание, удаление и переименование записей при наличии `x` |
| `x` | Execute / Search | Запуск программы | Проход и обращение к известному имени |
| SUID | Set User ID | Эффективный UID владельца для исполняемого файла при поддержке SUID | Как правило, без эффекта на Linux |
| SGID | Set Group ID | Эффективный GID группы-владельца для исполняемого файла | Наследование группы каталога; новые подкаталоги наследуют бит SGID |
| Sticky bit | Sticky | На обычных файлах современного Linux практического эффекта нет | Удаление и переименование ограничены владельцем файла, владельцем каталога и привилегированным пользователем |

### 5. Почему для удаления важен каталог

Удаление убирает запись с именем из родительского каталога. Требуются права записи и прохода по этому каталогу. Sticky bit дополнительно ограничивает, кто может убрать или переименовать запись.

### 6. ACL для отдельного пользователя и для sec2

```
setfacl -m u:u3:rwx /DATA/shared.txt
```

Для варианта `sec2` с ACL на отдельной копии оставляют владельца `u1`; `u4` и `u5` получают `r-x` на каталоги и `r--` на существующие обычные файлы. Остальным закрывают доступ. Следующий пример рассчитан на свежий каталог с одним уже созданным файлом.

```
chown u1:u1 /DATA/sec2-acl /DATA/sec2-acl/notes.txt
chmod 0700 /DATA/sec2-acl
chmod 0600 /DATA/sec2-acl/notes.txt
setfacl -m u:u4:rx,u:u5:rx /DATA/sec2-acl
setfacl -m u:u4:r,u:u5:r /DATA/sec2-acl/notes.txt
setfacl -d -m u::rwx,u:u4:rx,u:u5:rx,g::---,m::rx,o::--- /DATA/sec2-acl
getfacl /DATA/sec2-acl /DATA/sec2-acl/notes.txt
```

ACL по умолчанию наследуется. У обычных файлов, создаваемых с режимом `0666`, эффективный `x` будет снят маской ACL. У подкаталогов, создаваемых с `0777`, доступ `r-x` сохранится. Приложение, создающее файл с более строгим режимом, может ограничить эффективное чтение.

### 7. su, su - и sudo

`su` открывает оболочку целевого пользователя с сохранением текущего каталога и части окружения, `su -` загружает окружение входа и переходит в домашний каталог цели. При вызове обычным пользователем обе формы обычно запрашивают пароль целевой записи. `sudo` проверяет полномочия вызывающего, обычно запрашивает его собственный пароль и запускает разрешённую команду. Это упрощает делегирование и аудит административных действий.

### 8. Подстановочные знаки в sudoers

Шаблон аргументов может совпасть с пробелами, дополнительными параметрами и неожиданными именами. Разрешение на одну предполагаемую операцию тогда фактически охватывает другие аргументы. Для лабораторной использованы точные пары «команда и имя пользователя».

### 9. SIGTERM и SIGKILL

SIGTERM допускает обработку. Программа может записать состояние, закрыть файлы и завершиться. SIGKILL обрабатывается ядром принудительно. Пользовательский обработчик этого сигнала невозможен.

### 10. Фоновые процессы и SIGHUP

При закрытии SSH оболочка или терминальный механизм может послать SIGHUP. В интерактивной login-оболочке Bash опция `huponexit` включает его рассылку заданиям при выходе. `nohup` устанавливает игнорирование SIGHUP. После завершения родительской оболочки оставшийся процесс переподчиняется PID 1 либо другому subreaper, поэтому PPID меняется.

### 11. Зомби-процесс

Зомби уже завершился, однако ядро хранит его PID и код завершения до вызова `wait` родителем. `kill -9` не удаляет такую запись. Запись исчезает, когда родитель или новый процесс-усыновитель забирает статус завершения.

### 12. Эффективная конфигурация SSH

`grep` показывает текст выбранного файла. `sshd -T` обрабатывает настройки и выводит эффективные значения вместе со значениями по умолчанию. Например, `Port` может присутствовать только в закомментированной строке `#Port 22`, а `sshd -T` выводит действующий порт 22. При условных блоках контекст подключения задаётся через `-C`.

### 13. SUID у исполняемого файла root

При запуске такого файла пользовательский процесс получает эффективный UID 0, если ядро применяет SUID. Уязвимость или возможность произвольно открывать и изменять файлы в такой программе может дать доступ к системным данным и конфигурации от имени root.

## Вывод

В Debian проверены вход по паролю и по ключу, групповые права, ограничения sudo и управление процессами. Опыт с SIGHUP показал, что результат выхода из SSH зависит от настройки оболочки. В итоговой конфигурации SSH разрешён вход пользователей по ключу, вход root отключён. Аудит V3 не обнаружил пустых полей пароля и дополнительных записей с UID 0.



## Приложения

<a id="appendix-a"></a>

### Приложение А. Скрипт `script31`

```
#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )) || [[ ! $1 =~ ^[1-9][0-9]{0,8}$ || ! $2 =~ ^[1-9][0-9]{0,8}$ ]]; then
    printf 'Usage: %s COUNT START (positive decimal integers)\n' "$0" >&2
    exit 2
fi
if (( EUID != 0 )); then
    printf 'Run this script as root.\n' >&2
    exit 1
fi

count=$1
start=$2
for ((number = start; number < start + count; number++)); do
    user="u$number"
    if id "$user" >/dev/null 2>&1; then
        printf 'Skipping existing user %s\n' "$user"
        continue
    fi

    useradd --create-home --user-group --shell /bin/bash "$user"
    if ! printf '%s:%s\n' "$user" "DerParol$number" | chpasswd; then
        userdel --remove "$user"
        printf 'Could not set password for %s\n' "$user" >&2
        exit 1
    fi
    printf 'Created %s\n' "$user"
done
```

<a id="appendix-b"></a>

### Приложение Б. Скрипт `script32`

```
#!/usr/bin/env bash
set -euo pipefail

while true; do
    parent_pid=$(ps -o ppid= -p "$$" | tr -d '[:space:]')
    printf '%s PID=%s PPID=%s\n' "$(date -Is)" "$$" "$parent_pid" >> "$HOME/script32.log"
    sleep 2
done
```

<a id="appendix-c"></a>

### Приложение В. Скрипт `script_passport_v3.sh`

```
#!/bin/bash
set -eo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

BASE="PASSPORT"

LOG="$BASE/log"


need_tool() {
	local tool=$1 pkg=$2 file=$3
	shift 3
	if command -v "$tool" > /dev/null 2>&1; then
		"$@" > "$file" 2>&1 || echo "Data is not available" > "$file"
	else 
		echo "Utility $tool is not installed (apt install $pkg)" > "$file"
	fi
}

collect_data() {
	mkdir -p "$TMP" "$LOG"

	{ date; hostname; } > "$TMP/host.tmp"
	{ whoami; who; } > "$TMP/user.tmp"
	{ pwd; ls; } > "$TMP/dir.tmp"

	uname -s -r -m > "$TMP/kernel.tmp"
	cat /etc/os-release > "$TMP/os.tmp" 2>/dev/null || echo "file /etc/os-release is not available" > "$TMP/os.tmp"

	if command -v lscpu > /dev/null 2>&1; then
		lscpu > "$TMP/cpu.tmp"
	else
		echo "Utility lscpu is not installed (apt install util-linux)" > "$TMP/cpu.tmp"
	fi
	grep -m1 "cpu MHz" /proc/cpuinfo > "$TMP/mhz.tmp" 2>/dev/null || true
	grep MemTotal /proc/meminfo > "$TMP/mem.tmp" 2>/dev/null || true

	need_tool dmidecode dmidecode "$TMP/board.tmp" "${privileged[@]}" dmidecode -t baseboard
	need_tool dmidecode dmidecode "$TMP/bios.tmp" "${privileged[@]}" dmidecode -t bios

	need_tool lspci pciutils "$TMP/pci.tmp" lspci

}

field() {
	grep -m1 "$1" "$2" | sed 's/^[^:]*:[[:space:]]*//' || true
}

build_report() {
	{
		echo "=== host information ==="
		cat "$TMP/host.tmp"
		echo 
		echo "=== user information ==="
		cat "$TMP/user.tmp"
		echo
		echo "=== Current directory ==="
		cat "$TMP/dir.tmp"
		echo
		echo "=== Kernel and architecture ==="
		awk '{print "system: " $1 "\nCore version: " $2 "\nArchitecture: " $3}' "$TMP/kernel.tmp"
		echo
		echo "=== OS version ==="
		grep -m1 '^PRETTY_NAME=' "$TMP/os.tmp" | cut -d= -f2 | tr -d '"'
		echo
		echo "=== CPU model and frequency ==="
		echo "model: $(field 'Model name' "$TMP/cpu.tmp")"
		cat "$TMP/mhz.tmp"
		echo "=== Logical CPUs ==="
		field '^CPU(s):' "$TMP/cpu.tmp"
		echo
		echo "=== CPU cache ==="
		grep -E '^L[0-9]+[di]? cache' "$TMP/cpu.tmp" | sed 's/[[:space:]]\{2,\}/ /g' || true
		echo
		echo "=== memory amount ==="
		sed 's/^[^:]*:[[:space:]]*//' "$TMP/mem.tmp"
		echo
		echo "=== Motherboard ==="
		if grep -q "Product Name" "$TMP/board.tmp"; then
			echo "Producer: $(field 'Manufacturer' "$TMP/board.tmp")"
			echo "model: $(field 'Product Name' "$TMP/board.tmp")"
		else
			cat "$TMP/board.tmp"
		fi
		echo
		echo "=== BIOS ==="
		if grep -q "Version" "$TMP/bios.tmp"; then
			echo "Version: $(field 'Version' "$TMP/bios.tmp")"
			echo "Release Date: $(field 'Release Date' "$TMP/bios.tmp")"
		else
			cat "$TMP/bios.tmp"
		fi
		echo
		echo "=== PCI device ==="
		cat "$TMP/pci.tmp"
	} >> "$REPORT"
}


die() {
    printf '%s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'Usage: %s [-h] [REPORT_PATH]\nDefault: PASSPORT/inventory.txt\n' "${0##*/}"
}

check_tool() {
    command -v "$1" >/dev/null 2>&1 && return 0
    printf 'Missing %s. Install package %s.\n' "$1" "$2" >&2
    return 1
}

check_privileges() {
    privileged=()
    if (( EUID == 0 )); then
        privilege_mode=root
        return
    fi

    case " $(id -nG) " in
        *" sudo "*) ;;
        *) die 'Root or membership in the sudo group is required.' ;;
    esac
    check_tool sudo sudo || exit 1
    sudo -v && [[ $(sudo -n -- id -u) == 0 ]] || die 'Working root sudo access is required.'
    privileged=(sudo -n --)
    privilege_mode=sudo
}

cleanup() {
    if [[ -n ${audit_dir:-} ]]; then
        rm -rf -- "$audit_dir"
    fi
}

write_section() {
    printf '\n=== %s ===\n' "$1"
    cat -- "$2"
}

log_run() {
    printf '%s format=v3 user=%s mode=%s output=%q\n' \
        "$(date -Is)" "$(id -un)" "$privilege_mode" "$report_path" >> "$run_log"
}

collect_users() {
    local name uid groups entry last_login password_change
    local login_tool=0
    if check_tool lastlog2 lastlog2; then
        login_tool=1
    fi
    awk -F: '$1 == "root" || ($3 >= 1000 && $3 != 65534) {print $1, $3}' \
        "$audit_dir/passwd" > "$audit_dir/user-list" || return 1
    printf 'USER\tUID\tGROUPS\tLAST LOGIN\tLAST PASSWORD CHANGE\n'
    while read -r name uid; do
        groups=$(id -nG "$name") || groups='нет данных'
        last_login='нет данных'
        if (( login_tool )); then
            entry=$("${privileged[@]}" env LC_ALL=C lastlog2 -u "$name" 2>/dev/null) || entry=''
            entry=$(awk -v name="$name" '$1 == name && $0 !~ /Never logged in/ {print; exit}' <<< "$entry")
            if [[ -n $entry ]]; then
                last_login=$(awk 'NF >= 6 {print $(NF-5), $(NF-4), $(NF-3), $(NF-2), $(NF-1), $NF}' <<< "$entry")
                last_login=${last_login:-нет данных}
            fi
        fi
        password_change=$("${privileged[@]}" env LC_ALL=C chage -l "$name") || return 1
        password_change=$(awk '/^Last password change[[:space:]]*:/ {sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' <<< "$password_change")
        printf '%s\t%s\t%s\t%s\t%s\n' \
            "$name" "$uid" "$groups" "$last_login" "${password_change:-нет данных}"
    done < "$audit_dir/user-list"
}

collect_security() {
    local sshd_bin=/usr/sbin/sshd
    local keys='^(permitrootlogin|port|logingracetime|maxauthtries|passwordauthentication|pubkeyauthentication)$'

    check_tool "$sshd_bin" openssh-server || return 1
    check_tool chage passwd || return 1
    check_tool ps procps || return 1
    check_tool getent libc-bin || return 1
    check_tool find findutils || return 1

    getent passwd > "$audit_dir/passwd" || return 1
    collect_users > "$audit_dir/users" || return 1

    "${privileged[@]}" "$sshd_bin" -T > "$audit_dir/sshd-effective" || return 1
    "${privileged[@]}" "$sshd_bin" -ddd -T > /dev/null 2> "$audit_dir/sshd-trace" || return 1
    awk -v keys="$keys" '
        FNR == NR {
            for (i = 1; i < NF; i++) {
                if ($i == "setting" && tolower($(i+1)) ~ keys) {
                    origin = $0
                    sub(/^debug[123]: /, "", origin)
                    sub(/ setting .*/, "", origin)
                    key = tolower($(i+1))
                    if (key == "port" && (key in source))
                        source[key] = source[key] ", " origin
                    else if (!(key in source))
                        source[key] = origin
                }
            }
            next
        }
        tolower($1) ~ keys {
            $1 = tolower($1)
            print $0 " [" (($1 in source) ? "configured: " source[$1] : "default") "]"
        }
    ' "$audit_dir/sshd-trace" "$audit_dir/sshd-effective" > "$audit_dir/sshd" || return 1

    LC_ALL=C ps -eo pid,ppid,user:20,pmem,comm --sort=-pmem > "$audit_dir/processes-all" || return 1
    head -n 6 "$audit_dir/processes-all" > "$audit_dir/processes" || return 1

    {
        printf '%s\n' 'Empty password fields:'
        "${privileged[@]}" awk -F: '$2 == "" {print $1; found=1} END {if (!found) print "(none)"}' /etc/shadow || return 1
        printf '%s\n' 'UID 0 accounts other than root:'
        awk -F: '$3 == 0 && $1 != "root" {print $1; found=1} END {if (!found) print "(none)"}' "$audit_dir/passwd" || return 1
    } > "$audit_dir/accounts"

    find /usr/bin/ /usr/sbin/ -type f -perm -4000 -printf '%p\n' | LC_ALL=C sort > "$audit_dir/suid"
}

write_security() {
    write_section 'Пользователи' "$audit_dir/users"
    write_section 'Параметры sshd' "$audit_dir/sshd"
    write_section 'Топ-5 процессов по памяти' "$audit_dir/processes"
    write_section 'Подозрительные учётные записи' "$audit_dir/accounts"
    write_section 'Файлы с suid' "$audit_dir/suid"
}
if [[ ${1:-} == -h && $# == 1 ]]; then
    usage
    exit 0
fi
if (( $# > 1 )) || [[ ${1:-} == -* ]]; then
    usage >&2
    exit 2
fi

report_path=${1:-PASSPORT/inventory.txt}
run_log="$LOG/report.log"
check_privileges
umask 077
audit_dir=''
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
audit_dir=$(mktemp -d "${TMPDIR:-/tmp}/lab3-audit.XXXXXXXX") || die 'Could not create a temporary directory.'

TMP=$audit_dir
REPORT=$TMP/report
collect_data
collect_security || die 'Security data collection failed.'
printf 'Формат v3 | режим доступа %s | пользователь %s\n' "$privilege_mode" "$(id -un)" > "$REPORT"
build_report
write_security >> "$audit_dir/report" || die 'Could not format the audit report.'
mkdir -p -- "$(dirname -- "$report_path")" "$(dirname -- "$run_log")" ||
    die 'Could not create output directories.'
cat -- "$audit_dir/report" > "$report_path" || die 'Could not write the report.'
log_run || die 'Could not write the run log.'
```