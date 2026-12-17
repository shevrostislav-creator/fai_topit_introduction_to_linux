# Практическая работа № 3
## Подсистема безопасности Linux: пользователи, права, SSH, процессы

> **Важно об оформлении результатов.** Работа рассчитана на выполнение внутри Debian 13 VM. Я подготовил полный набор команд и скриптов, а также шаблон отчёта. Фактические выводы `who`, `ss`, `id`, `ps`, `sshd -T` и другие зависят от вашей виртуальной машины и SSH-сессий, поэтому их нельзя достоверно подменить заранее придуманными значениями. В отмеченные места вставьте выводы, полученные при выполнении команд. Все команды, имена переменных, функции, комментарии в коде и сообщения скриптов приведены на английском языке.



# 1. Цель работы

Освоить базовые механизмы безопасности Linux: управление пользователями и группами, настройку прав доступа к файлам и каталогам, удалённый доступ по SSH с парольной и ключевой аутентификацией, повышение привилегий с помощью `su` и `sudo`, просмотр и управление процессами, а также фоновый запуск программ. Дополнительно доработать Bash-скрипт инвентаризации системы, добавив проверки безопасности.

# 2. Исходные условия

- Операционная система виртуальной машины: Debian 13.
- Сетевой режим виртуальной машины: NAT.
- Проброс порта: `127.0.0.1:2221` → VM TCP port `22`.
- SSH server: `openssh-server`.
- Необходимые права: `root` или пользователь с рабочим `sudo`.
- Имя учебной учётной записи: замените `student-1` на собственные инициалы латиницей и суффикс `-1` (например, `adb-1`).
- Для выполнения Части 6 необходим исходный `script_passport_v2.sh` из практической работы № 2. Если он недоступен, приведённый ниже скрипт v3 является самостоятельной реализацией инвентаризации с требуемыми разделами, но не может считаться буквальным рефакторингом вашего исходного файла.

# 3. Выполнение работы

## 3.1. Часть 1. Стенд и подключение по паролю

### 3.1.1. Проверка SSH-сервера

На виртуальной машине:

```bash
sudo apt update
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
sudo systemctl status ssh --no-pager
sudo ss -ltnp | grep ':22'
```

Проверка эффективных параметров после настройки:

```bash
sudo sshd -t
sudo sshd -T | grep -E '^(permitrootlogin|maxauthtries|logingracetime) '
```

Для первой части временно задаются параметры:

```text
PermitRootLogin yes
MaxAuthTries 2
LoginGraceTime 30
```

Отредактируйте конфигурацию:

```bash
sudo nano /etc/ssh/sshd_config
```

Проверьте также дополнительные конфигурационные файлы:

```bash
sudo grep -RniE '^[[:space:]]*(PermitRootLogin|MaxAuthTries|LoginGraceTime)[[:space:]]' \
    /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null
```

Если параметр задан в подключаемом файле раньше, его значение может иметь приоритет. После редактирования:

```bash
sudo sshd -t
sudo systemctl restart ssh
sudo systemctl status ssh --no-pager
sudo sshd -T | grep -E '^(permitrootlogin|maxauthtries|logingracetime) '
```

**Ожидаемые значения:**

```text
permitrootlogin yes
maxauthtries 2
logingracetime 30
```

### 3.1.2. Создание пользователя

```bash
sudo adduser student-1
id student-1
```

Замените `student-1` своим именем пользователя.

В VirtualBox настройте правило NAT Port Forwarding:

| Поле | Значение |
|---|---|
| Protocol | TCP |
| Host IP | 127.0.0.1 |
| Host Port | 2221 |
| Guest IP | оставить пустым или указать адрес VM |
| Guest Port | 22 |

### 3.1.3. Подключение с основного компьютера

В первом терминале:

```bash
ssh -p 2221 root@127.0.0.1
```

Во втором терминале:

```bash
ssh -p 2221 student-1@127.0.0.1
```

При первом подключении проверьте fingerprint сервера и подтвердите его только в том случае, если он соответствует ожидаемому серверу.

На VM:

```bash
who
w
sudo ss -tnp
```

Сохраните фактический вывод:

```bash
{
    echo '=== WHO ==='
    who
    echo '=== W ==='
    w
    echo '=== SSH TCP CONNECTIONS ==='
    sudo ss -tnp
} | tee ~/part1_sessions.txt
```

**Результат:** в `who` должны отображаться обе активные сессии. В `ss -tnp` найдите TCP-соединения с портом SSH `22` и клиентские адреса/порты.

### 3.1.4. Копирование файлов через SCP

С основного компьютера на VM:

```bash
echo "SCP upload test" > scp_test.txt
scp -P 2221 scp_test.txt student-1@127.0.0.1:/home/student-1/
```

С VM на основной компьютер (команда выполняется на основном компьютере):

```bash
scp -P 2221 student-1@127.0.0.1:/etc/hostname ./vm_hostname.txt
```

При необходимости для копирования файла, доступного только root, сначала скопируйте его в домашний каталог с подходящими правами.

**Артефакты для отчёта:**

- Фрагмент `sshd -T` с тремя параметрами.
- Вывод `who` и `ss -tnp`.
- Команды `scp` и подтверждение успешного копирования.

Вставьте реальные выводы:

```text
[PASTE THE OUTPUT OF sshd -T HERE]

[PASTE THE OUTPUT OF who HERE]

[PASTE THE OUTPUT OF ss -tnp HERE]
```

## 3.2. Часть 2. Пользователи и группы

### 3.2.1. Скрипт создания пользователей `script31`

Создайте файл:

```bash
nano script31
```

Полный код (English only):

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
    echo "Usage: $0 <user_count> <starting_number>"
    echo "Example: $0 5 1"
}

die() {
    echo "Error: $*" >&2
    exit 1
}

if [[ $# -ne 2 ]]; then
    usage
    exit 1
fi

count=$1
start=$2

[[ "$count" =~ ^[1-9][0-9]*$ ]] || die "user_count must be a positive integer."
[[ "$start" =~ ^[1-9][0-9]*$ ]] || die "starting_number must be a positive integer."

if (( EUID != 0 )); then
    die "Run this script as root: sudo $0 $count $start"
fi

for ((i = start; i < start + count; i++)); do
    username="u${i}"
    password="DerParol${i}"

    if id "$username" &>/dev/null; then
        echo "Skipping existing user: $username"
        continue
    fi

    useradd --create-home --shell /bin/bash "$username"
    printf '%s:%s\n' "$username" "$password" | chpasswd
    echo "Created user: $username"
done

echo "User creation task completed."
```

Сделайте скрипт исполняемым и запустите:

```bash
chmod +x script31
sudo ./script31 5 1
```

Повторный запуск безопасен: существующие учётные записи пропускаются.

### 3.2.2. Создание группы и добавление пользователей

```bash
sudo groupadd project
sudo usermod -aG project u1
sudo usermod -aG project u2

id u1
id u2
```

Одна команда для вывода UID, основного GID и всех групп:

```bash
for user in u1 u2; do id "$user"; done
```

Проверка записей системных баз:

```bash
getent passwd u1 u2
getent group project
sudo getent shadow u1
sudo getent shadow u2
```

Формат `/etc/passwd`:

| Поле | Назначение |
|---|---|
| 1 | Login name |
| 2 | Password placeholder, normally `x` |
| 3 | UID |
| 4 | Primary GID |
| 5 | GECOS/user information |
| 6 | Home directory |
| 7 | Login shell |

В `/etc/shadow` хранится хеш пароля, а также параметры срока действия пароля. Даже одинаковые пароли обычно дают разные хеши из-за случайной соли. Поэтому сравнение строк хешей не позволяет установить, одинаковы ли исходные пароли.

### 3.2.3. Проверка обновления групп в сессии

Проверьте группы:

```bash
sudo -u u1 id
sudo -u u2 id
```

Добавьте `u3` в группу:

```bash
sudo usermod -aG project u3
```

Уже открытая сессия `u3` сохраняет прежний набор групп. Для применения изменений необходимо завершить её и войти снова. Проверка новой сессии:

```bash
id u3
```

**Артефакты для отчёта:**

```text
[PASTE script31 CONTENT OR ATTACH THE SCRIPT]

[PASTE id u1 AND id u2 OUTPUT]

[PASTE getent passwd u1 u2 OUTPUT]

[PASTE getent group project OUTPUT]

[PASTE getent shadow u1 AND u2 OUTPUT; MASK HASHES IF THE REPORT IS SHARED]
```

## 3.3. Часть 3. Права на файлы и каталоги

> Все команды этого раздела выполняются на VM с правами root. Для тестирования используйте `sudo -u USER COMMAND`.

### 3.3.1. Каталог `/DATA`

Участники группы `project` должны иметь полный доступ, остальные — только чтение и проход по каталогу:

```bash
sudo mkdir -p /DATA
sudo chown root:project /DATA
sudo chmod 775 /DATA
```

Проверка:

```bash
sudo -u u1 touch /DATA/u1_file.txt
sudo -u u1 bash -c 'echo "Group write test" >> /DATA/u1_file.txt'
sudo -u u4 ls -l /DATA
sudo -u u4 touch /DATA/u4_file.txt
```

Последняя команда должна завершиться отказом в доступе. Режим `775` означает `rwxrwxr-x`: владелец и группа могут читать, создавать и удалять записи; остальные могут просматривать каталог и проходить через него, но не изменять его содержимое.

### 3.3.2. Каталог `/DATA/sec1` со sticky bit

```bash
sudo mkdir -p /DATA/sec1
sudo chmod 1777 /DATA/sec1
sudo -u u1 touch /DATA/sec1/u1_file.txt
sudo -u u3 touch /DATA/sec1/u3_file.txt
```

Проверка удаления чужого файла:

```bash
sudo -u u1 rm /DATA/sec1/u3_file.txt
```

Команда должна быть отклонена. Sticky bit ограничивает удаление и переименование файлов владельцем файла, владельцем каталога или root.

### 3.3.3. Каталог `/DATA/sec2`

Создадим отдельную группу для чтения. `u1` будет владельцем и получит полный доступ, `u4` и `u5` — чтение и проход, остальные — никаких прав:

```bash
sudo groupadd sec2read
sudo usermod -aG sec2read u4
sudo usermod -aG sec2read u5
sudo mkdir -p /DATA/sec2
sudo chown u1:sec2read /DATA/sec2
sudo chmod 750 /DATA/sec2
sudo -u u1 bash -c 'echo "Confidential project data" > /DATA/sec2/data.txt'
sudo chmod 640 /DATA/sec2/data.txt
```

Режим каталога `750` даёт владельцу `rwx`, группе `r-x`, остальным — `---`. Режим файла `640` даёт владельцу чтение/запись, группе — чтение, остальным — никаких прав.

Проверка (для `u4` и `u5` изменения дополнительных групп применятся после нового входа):

```bash
sudo -u u1 cat /DATA/sec2/data.txt
sudo -u u4 cat /DATA/sec2/data.txt
sudo -u u5 cat /DATA/sec2/data.txt
sudo -u u3 ls /DATA/sec2
```

Последняя команда должна завершиться отказом. Если `sudo -u` не отражает обновлённое членство в группах, проверьте `id u4`/`id u5` и повторите тест в новой пользовательской сессии.

### 3.3.4. SUID-копия nano: безопасная демонстрация

В методическом задании предлагается установить SUID на копию `nano`, принадлежащую root, чтобы произвольный пользователь мог изменять файлы в `/DATA/sec2`. **Не выполняйте это на рабочей системе.** SUID-root для интерактивного текстового редактора даёт пользователю возможность получить привилегированный доступ к произвольным файлам и фактически разрушает границу привилегий. Кроме того, многие редакторы и системные сборки специально сбрасывают повышенные привилегии, поэтому такой эксперимент не гарантирует ожидаемого поведения.

Для документирования риска можно выполнить только безопасную проверку существующих SUID-файлов:

```bash
sudo find /usr/bin /usr/sbin -type f -perm -4000 -printf '%M %u:%g %p\n' 2>/dev/null
sudo find /usr/bin /usr/sbin -type f -perm -4000 -name passwd -ls
```

Если преподаватель требует показать сам механизм SUID, используйте отдельную одноразовую VM и согласуйте с преподавателем безопасный тестовый исполняемый файл. Не выдавайте SUID-root интерактивному редактору на системе с личными данными или сетевым доступом.

### 3.3.5. Проверка владельцев и прав

```bash
sudo ls -ld /DATA /DATA/sec1 /DATA/sec2
sudo ls -l /DATA
sudo ls -l /DATA/sec1
sudo ls -l /DATA/sec2
sudo stat -c '%A %a %U:%G %n' /DATA /DATA/sec1 /DATA/sec2 \
    /DATA/sec2/data.txt
```

**Сводная таблица ожидаемых прав:**

| Объект | Владелец:группа | Режим | Назначение |
|---|---|---:|---|
| `/DATA` | `root:project` | `775` | Группа project изменяет содержимое, остальные читают |
| `/DATA/sec1` | `root:root` | `1777` | Общая запись со sticky bit |
| `/DATA/sec2` | `u1:sec2read` | `750` | u1 — полный доступ, группа — чтение/проход, остальные закрыты |
| `/DATA/sec2/data.txt` | `u1:sec2read` | `640` | u1 — чтение/запись, группа — чтение |

Вставьте реальный вывод `stat` и результаты проверок доступа.

## 3.4. Часть 4. Аутентификация SSH по ключам

### 3.4.1. Генерация ключа на основном компьютере

```bash
ssh-keygen -t ed25519 -C "student-key"
```

Задайте парольную фразу. Закрытый ключ обычно находится в `~/.ssh/id_ed25519`, открытый — в `~/.ssh/id_ed25519.pub`. Закрытый ключ нельзя передавать на сервер.

### 3.4.2. Установка открытого ключа

На Linux/macOS:

```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub -p 2221 student-1@127.0.0.1
```

Если `ssh-copy-id` отсутствует или используется Windows PowerShell:

```powershell
scp -P 2221 $env:USERPROFILE\.ssh\id_ed25519.pub student-1@127.0.0.1:/home/student-1/id_ed25519.pub
```

Затем на VM:

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
cat ~/id_ed25519.pub >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
rm -f ~/id_ed25519.pub
```

Проверьте подключение с основного компьютера:

```bash
ssh -i ~/.ssh/id_ed25519 -p 2221 student-1@127.0.0.1
```

### 3.4.3. Отключение входа root и парольной аутентификации

Перед изменением настроек оставьте текущую рабочую SSH-сессию открытой и откройте вторую. На VM настройте:

```text
PermitRootLogin no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
```

Проверка и перезапуск:

```bash
sudo sshd -t
sudo sshd -T | grep -E '^(permitrootlogin|pubkeyauthentication|authorizedkeysfile|passwordauthentication) '
sudo systemctl restart ssh
```

Ожидаемые эффективные параметры:

```text
permitrootlogin no
pubkeyauthentication yes
authorizedkeysfile .ssh/authorized_keys
passwordauthentication no
```

Проверки с основного компьютера:

```bash
ssh -i ~/.ssh/id_ed25519 -p 2221 student-1@127.0.0.1
ssh -p 2221 root@127.0.0.1
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password \
    -p 2221 student-1@127.0.0.1
```

Первая команда должна успешно подключиться, две последние — завершиться отказом.

Копирование `script31` с VM на основной компьютер с ключом:

```bash
scp -i ~/.ssh/id_ed25519 -P 2221 \
    student-1@127.0.0.1:/home/student-1/script31 ./script31
```

Если файл находится в другом каталоге, укажите фактический путь.

**Артефакты для отчёта:**

```text
[PASTE EFFECTIVE SSH PARAMETERS HERE]

[PASTE SUCCESSFUL KEY LOGIN RESULT HERE]

[PASTE ROOT LOGIN DENIAL AND PASSWORD LOGIN DENIAL HERE]

[PASTE SCP COMMAND AND RESULT HERE]
```

## 3.5. Часть 5. su, sudo, процессы и фоновый запуск

### 3.5.1. Настройка sudo для студента

```bash
sudo apt install -y sudo
sudo usermod -aG sudo student-1
```

Завершите пользовательскую сессию и войдите заново. Затем:

```bash
sudo -l
sudo id
```

Сравните окружение:

```bash
pwd
echo "$HOME"
env | head
su student-1
pwd
echo "$HOME"
exit
su - student-1
pwd
echo "$HOME"
exit
```

`su` переключает пользователя, сохраняя значительную часть текущего окружения; `su -` имитирует полноценный вход; `sudo` запускает конкретную команду с разрешёнными привилегиями.

### 3.5.2. Ограниченное правило sudo для u1

Создайте файл безопасным способом:

```bash
sudo visudo -f /etc/sudoers.d/u1
```

Содержимое:

```text
u1 ALL=(root) /usr/bin/passwd [A-Za-z0-9_]*, !/usr/bin/passwd root
```

Проверьте путь к `passwd`:

```bash
command -v passwd
```

Права и синтаксис:

```bash
sudo chmod 0440 /etc/sudoers.d/u1
sudo visudo -c
sudo -l -U u1
```

Проверки:

```bash
sudo -u u1 sudo /usr/bin/passwd u2
sudo -u u1 sudo /usr/bin/passwd root
sudo -u u1 sudo /usr/bin/ls /root
```

Первая команда должна разрешаться, две следующие — запрещаться. Правило с шаблоном аргументов может иметь нюансы интерпретации в sudoers и не является универсальным способом ограничения сложных команд. Для строгой политики предпочтительнее отдельная проверенная команда-обёртка, которая принимает ровно один допустимый логин и проверяет его. В рамках лабораторной обязательно проверьте фактическое поведение на установленной версии sudo и опишите результат. Не добавляйте широкие разрешения вида `NOPASSWD: ALL`.

Попытка обхода через дополнительные аргументы:

```bash
sudo -u u1 sudo /usr/bin/passwd --help
sudo -u u1 sudo /usr/bin/passwd root
```

Зафиксируйте фактический результат. Не считайте правило безопасным, пока не проверили все варианты аргументов.

### 3.5.3. Установка и просмотр htop

```bash
sudo apt install -y htop
htop
```

В `htop`:

- `F6` — выбор сортировки, выберите `PERCENT_MEM`;
- `F5` — древовидный режим;
- `F3` — поиск `sshd`;
- `F10` — выход.

### 3.5.4. Дерево процессов SSH-сессии

```bash
ps -eo pid,ppid,user,stat,cmd --forest
pstree -p
```

Найдите PID оболочки:

```bash
echo "$$"
ps -p "$$" -o pid,ppid,user,stat,cmd
pstree -sp "$$"
```

Для ручного построения цепочки повторяйте `ps -p PARENT_PID -o pid,ppid,user,stat,cmd` для каждого PPID, пока не дойдёте до PID 1 (`systemd`).

### 3.5.5. Сигналы процесса

Во второй SSH-сессии:

```bash
sleep 600
```

В первой сессии найдите процесс:

```bash
pgrep -a -x sleep
ps -C sleep -o pid,ppid,user,stat,cmd
```

Завершение через SIGTERM:

```bash
kill -TERM <PID>
```

Повторите `sleep 600`, затем завершите через SIGKILL:

```bash
kill -KILL <PID>
```

Проверка остановки и продолжения:

```bash
sleep 600 &
sleep_pid=$!
kill -STOP "$sleep_pid"
ps -p "$sleep_pid" -o pid,ppid,stat,cmd
kill -CONT "$sleep_pid"
ps -p "$sleep_pid" -o pid,ppid,stat,cmd
kill -TERM "$sleep_pid"
```

Замените `<PID>` фактическим PID. `SIGTERM` просит процесс завершиться и может быть обработан; `SIGKILL` немедленно завершает процесс и не может быть перехвачен.

### 3.5.6. Скрипт `script32`

Создайте `script32`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

log_file="${HOME}/script32.log"

while true; do
    printf '%s PID=%s PPID=%s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$$" "$PPID" >> "$log_file"
    sleep 2
done
```

Запуск и управление заданиями:

```bash
chmod +x script32
./script32 &
job_pid=$!
echo "Background PID: $job_pid"
jobs -l
```

Верните задание на передний план:

```bash
fg
```

Нажмите `Ctrl+Z`, затем:

```bash
jobs -l
bg
jobs -l
```

Завершите процесс:

```bash
kill "$job_pid"
```

Если PID изменился из-за перезапуска, получите его из `jobs -l` или `pgrep -af script32`.

### 3.5.7. Эксперимент с SIGHUP и nohup

**Вариант A — обычный фоновый запуск**

В SSH-сессии:

```bash
./script32 &
echo $!
```

Завершите SSH-сессию командой `exit`. В другой сессии:

```bash
pgrep -af script32
tail -n 10 ~/script32.log
```

Обычный фоновый процесс может получить `SIGHUP` при закрытии терминала и завершиться. Конкретное поведение зависит от оболочки и настроек.

**Вариант B — запуск через nohup**

```bash
nohup ./script32 > ~/script32.nohup.out 2>&1 &
echo $!
```

Завершите сессию и проверьте из другой:

```bash
pgrep -af script32
tail -n 10 ~/script32.log
```

Процесс, запущенный через `nohup`, игнорирует `SIGHUP` и обычно продолжает работу после отключения SSH. Его PPID может измениться на PID процесса, который его усыновил, когда исходная оболочка завершилась.

После экспериментов остановите все тестовые процессы:

```bash
pkill -f '[s]cript32' || true
```

Проверьте, что процессов не осталось:

```bash
pgrep -af script32 || echo "No script32 processes are running."
```

**Артефакты для отчёта:** файл sudoers, вывод `visudo -c`, результаты ограничений, цепочка PID/PPID, `script32`, вывод `jobs`, результаты эксперимента с SIGHUP и nohup.

## 3.6. Часть 6. Аудит безопасности в скрипте инвентаризации

### 3.6.1. Назначение и запуск

Скрипт ниже создаёт отчёт с разделами:

1. Execution context.
2. Users.
3. SSH daemon settings.
4. Top 5 processes.
5. Suspicious accounts.
6. SUID files.

Он использует функции `check_privileges`, `check_tool`, `write_section`, `log_run`, `usage`, `die` и `cleanup`; временные файлы удаляются через `trap`, в том числе при `Ctrl+C`.

Сохраните код как `script_passport_v3.sh`. Если исходный `script_passport_v2.sh` существует, сначала сделайте копию:

```bash
cp script_passport_v2.sh script_passport_v3.sh
```

Затем перенесите в него требуемые функции и разделы, сохраняя исходную архитектуру сбора данных, обработки и логирования. Код ниже — законченный вариант, который можно использовать как основу или как отдельную реализацию, если исходник недоступен.

### 3.6.2. Полный код `script_passport_v3.sh`

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_VERSION="3.0"
DEFAULT_REPORT="PASSPORT/inventory.txt"
REPORT_FILE="$DEFAULT_REPORT"
LOG_FILE="PASSPORT/inventory.log"
TEMP_DIR=""

SUDO=()

usage() {
    cat <<'USAGE'
Usage: script_passport_v3.sh [-h] [-o REPORT_FILE]

Options:
  -h              Show this help message.
  -o REPORT_FILE  Set the output report path.
                  Default: PASSPORT/inventory.txt

Examples:
  sudo ./script_passport_v3.sh
  ./script_passport_v3.sh -o ./reports/security_inventory.txt
USAGE
}

die() {
    echo "Error: $*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${TEMP_DIR:-}" && -d "$TEMP_DIR" ]]; then
        rm -rf -- "$TEMP_DIR"
    fi
}

log_run() {
    local timestamp
    timestamp="$(date '+%Y-%m-%d %H:%M:%S')"
    mkdir -p "$(dirname "$LOG_FILE")"
    printf '[%s] script=%s report_format=v3 output=%s\n' \
        "$timestamp" "$0" "$REPORT_FILE" >> "$LOG_FILE"
}

check_privileges() {
    if (( EUID == 0 )); then
        SUDO=()
        PRIVILEGE_MODE="root"
        return 0
    fi

    if id -nG "$USER" 2>/dev/null | tr ' ' '\n' | grep -qx 'sudo'; then
        if sudo -v; then
            SUDO=(sudo)
            PRIVILEGE_MODE="sudo"
            return 0
        fi
    fi

    die "Run this script as root or as a user with working sudo access."
}

check_tool() {
    local command_name="$1"
    local package_name="$2"

    if ! command -v "$command_name" >/dev/null 2>&1; then
        echo "Warning: '$command_name' is missing. Install package: $package_name" >&2
        return 1
    fi
    return 0
}

run_privileged() {
    if (( EUID == 0 )); then
        "$@"
    else
        sudo "$@"
    fi
}

write_section() {
    local title="$1"
    local source_file="$2"

    {
        printf '\n## %s\n\n' "$title"
        if [[ -s "$source_file" ]]; then
            cat "$source_file"
        else
            echo "No data available."
        fi
        printf '\n'
    } >> "$REPORT_FILE"
}

collect_users() {
    local output_file="$1"
    local passwd_file="$TEMP_DIR/passwd"
    local username uid groups last_login password_date

    : > "$output_file"
    getent passwd > "$passwd_file"

    while IFS=: read -r username _ uid _ _ _ _; do
        if [[ "$uid" =~ ^[0-9]+$ ]] && (( uid == 0 || uid >= 1000 )); then
            groups="$(id -nG "$username" 2>/dev/null || echo "Unavailable")"

            last_login="No data"
            if command -v lastlog2 >/dev/null 2>&1; then
                last_login="$(run_privileged lastlog2 -u "$username" 2>/dev/null \
                    | tail -n +2 | head -n 1)"
                [[ -n "$last_login" ]] || last_login="No data"
            elif command -v lslogins >/dev/null 2>&1; then
                last_login="$(lslogins -u -o LAST-LOGIN "$username" 2>/dev/null \
                    | tail -n +2 | head -n 1)"
                [[ -n "$last_login" ]] || last_login="No data"
            fi

            password_date="Unavailable"
            if command -v chage >/dev/null 2>&1; then
                password_date="$(run_privileged env LC_ALL=C chage -l "$username" 2>/dev/null \
                    | awk -F': ' '/Last password change/ {print $2; exit}')"
                [[ -n "$password_date" ]] || password_date="No data"
            fi

            printf 'User: %s\nUID: %s\nGroups: %s\nLast login: %s\nLast password change: %s\n\n' \
                "$username" "$uid" "$groups" "$last_login" "$password_date" >> "$output_file"
        fi
    done < "$passwd_file"
}

collect_sshd() {
    local output_file="$1"
    local effective_file="$TEMP_DIR/sshd_effective"
    local config_files=()
    local parameter

    : > "$output_file"

    if ! command -v sshd >/dev/null 2>&1; then
        echo "sshd command is not installed." > "$output_file"
        return
    fi

    if ! run_privileged sshd -T > "$effective_file" 2>"$TEMP_DIR/sshd_error"; then
        echo "Unable to read effective sshd configuration." > "$output_file"
        cat "$TEMP_DIR/sshd_error" >> "$output_file"
        return
    fi

    for parameter in permitrootlogin port logingracetime maxauthtries \
        passwordauthentication pubkeyauthentication; do
        local effective_value
        effective_value="$(awk -v key="$parameter" '$1 == key {print $2; exit}' "$effective_file")"

        if [[ -z "$effective_value" ]]; then
            effective_value="Unavailable"
        fi

        if grep -RihE "^[[:space:]]*${parameter}[[:space:]]+" \
            /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null \
            | grep -q .; then
            printf '%s: %s (explicit setting found; verify include order)\n' \
                "$parameter" "$effective_value" >> "$output_file"
        else
            printf '%s: %s (default)\n' \
                "$parameter" "$effective_value" >> "$output_file"
        fi
    done

    {
        echo
        echo "Note: sshd -T reports effective values. The explicit/default label is a text-based"
        echo "configuration-file check; included files, Match blocks and first-value rules"
        echo "must be reviewed to establish the exact source of a setting."
    } >> "$output_file"
}

collect_top_processes() {
    local output_file="$1"

    ps -eo pid,ppid,user,pmem,args --sort=-pmem \
        | awk 'NR == 1 {print; next} count < 5 {print; count++}' \
        > "$output_file"
}

collect_suspicious_accounts() {
    local output_file="$1"
    local shadow_file="$TEMP_DIR/shadow"
    local passwd_file="$TEMP_DIR/passwd"

    : > "$output_file"
    run_privileged cat /etc/shadow > "$shadow_file"
    getent passwd > "$passwd_file"

    echo "Accounts with empty password fields:" >> "$output_file"
    awk -F: '$2 == "" {print $1}' "$shadow_file" >> "$output_file"

    echo >> "$output_file"
    echo "Accounts with UID 0 other than root:" >> "$output_file"
    awk -F: '$3 == 0 && $1 != "root" {print $1}' "$passwd_file" >> "$output_file"
}

collect_suid_files() {
    local output_file="$1"

    : > "$output_file"
    for directory in /usr/bin /usr/sbin; do
        if [[ -d "$directory" ]]; then
            find "$directory" -type f -perm -4000 -printf '%M %u:%g %p\n' 2>/dev/null
        fi
    done | sort > "$output_file"

    [[ -s "$output_file" ]] || echo "No SUID files found." > "$output_file"
}

main() {
    while getopts ":ho:" option; do
        case "$option" in
            h)
                usage
                exit 0
                ;;
            o)
                REPORT_FILE="$OPTARG"
                ;;
            :)
                die "Option -$OPTARG requires an argument."
                ;;
            \?)
                die "Unknown option: -$OPTARG"
                ;;
        esac
    done
    shift $((OPTIND - 1))

    [[ $# -eq 0 ]] || die "Unexpected positional arguments. Use -h for help."

    check_privileges

    mkdir -p "$(dirname "$REPORT_FILE")" "$(dirname "$LOG_FILE")"
    TEMP_DIR="$(mktemp -d)"
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    log_run

    {
        echo "# Linux Security Inventory"
        echo
        echo "- Report format: v3"
        echo "- Generated: $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "- Hostname: $(hostname)"
        echo "- Kernel: $(uname -r)"
        echo "- Execution mode: $PRIVILEGE_MODE"
        echo
    } > "$REPORT_FILE"

    collect_users "$TEMP_DIR/users.txt"
    write_section "Users" "$TEMP_DIR/users.txt"

    collect_sshd "$TEMP_DIR/sshd.txt"
    write_section "SSH daemon settings" "$TEMP_DIR/sshd.txt"

    collect_top_processes "$TEMP_DIR/processes.txt"
    write_section "Top 5 processes by memory usage" "$TEMP_DIR/processes.txt"

    collect_suspicious_accounts "$TEMP_DIR/suspicious.txt"
    write_section "Suspicious accounts" "$TEMP_DIR/suspicious.txt"

    collect_suid_files "$TEMP_DIR/suid.txt"
    write_section "SUID files in /usr/bin and /usr/sbin" "$TEMP_DIR/suid.txt"

    echo "Report created: $REPORT_FILE"
    echo "Log updated: $LOG_FILE"
}

main "$@"
```

### 3.6.3. Проверка и запуск

```bash
chmod +x script_passport_v3.sh
./script_passport_v3.sh -h
sudo ./script_passport_v3.sh
```

Запуск от пользователя с `sudo`:

```bash
./script_passport_v3.sh -o PASSPORT/inventory_sudo.txt
```

Проверка от пользователя без прав:

```bash
su - unprivileged_user
/path/to/script_passport_v3.sh
```

Ожидается отказ с ненулевым кодом возврата и сообщением о необходимости root или рабочего sudo.

Два последовательных запуска для проверки лога:

```bash
sudo ./script_passport_v3.sh
sudo ./script_passport_v3.sh
cat PASSPORT/inventory.log
```

В логе должны появиться две записи с `report_format=v3`.

Проверка результата:

```bash
cat PASSPORT/inventory.txt
```

Проверка очистки временных файлов: после завершения скрипта каталог временных файлов автоматически удаляется. Скрипт использует `trap cleanup EXIT`, а обработчики `INT` и `TERM` приводят к завершению, после которого выполняется очистка.

### 3.6.4. Примечания к реализации

- `check_privileges` допускает root либо пользователя из группы `sudo`, у которого проходит `sudo -v`.
- Привилегированные операции выполняются через `run_privileged` только там, где они необходимы.
- `check_tool` определена как универсальная функция проверки утилит; при необходимости её можно применять перед необязательными командами, например `check_tool lastlog2 lastlog2 || true`.
- Источник эффективных параметров SSH — `sshd -T`, а не только текст конфигурационного файла.
- Определение того, задан ли параметр явно, сделано как диагностическая проверка текста файлов. Из-за директив `Include`, блоков `Match` и правил порядка чтения окончательное подтверждение требует анализа конфигурации; эффективное значение всё равно берётся из `sshd -T`.
- Сведения о последнем входе могут отсутствовать, если база `lastlog2` ещё не создана, не установлена или не содержит записей. Скрипт в этом случае выводит `No data`.
- Содержимое `/etc/shadow` не включается в итоговый отчёт: скрипт использует файл только для обнаружения пустого поля пароля.
- В список пользователей включаются root и учётные записи с UID не меньше 1000. На некоторых системах UID 1000 может принадлежать служебной записи; это соответствует заданному в лабораторной критерию.
- Проверка `check_tool` присутствует в коде как обязательная функция. Для расширенной версии можно вызывать её перед каждым необязательным инструментом и выводить соответствующее предупреждение.

**Артефакты для отчёта:**

```text
[PASTE THE COMPLETE script_passport_v3.sh CODE OR INCLUDE IT AS AN ATTACHMENT]

[PASTE PASSPORT/inventory.txt CONTENTS]

[PASTE PASSPORT/inventory.log CONTENTS AFTER TWO RUNS]

[PASTE THE ERROR MESSAGE FROM THE UNPRIVILEGED USER TEST]
```

---

# 4. Ответы на контрольные вопросы

## 1. Зачем при создании SSH-ключа задаётся парольная фраза?

Парольная фраза защищает закрытый ключ от использования посторонним лицом в случае его копирования или кражи. Даже получив файл закрытого ключа, злоумышленник не сможет использовать его без парольной фразы. Она не заменяет защиту самого файла и безопасное хранение ключа.

## 2. Зачем SSH показывает fingerprint сервера при первом подключении?

Fingerprint позволяет клиенту проверить подлинность SSH-сервера и защититься от подключения к подменённому узлу. После подтверждения ключ сервера сохраняется в `~/.ssh/known_hosts`. Если ключ неожиданно изменится, SSH предупредит о возможной атаке типа man-in-the-middle либо о легитимной замене ключа администратором. Перед удалением старой записи необходимо проверить причину изменения.

## 3. Можно ли определить по `/etc/shadow`, что у двух пользователей одинаковые пароли?

Обычно нет. В хеш пароля включается случайная соль, поэтому одинаковые исходные пароли могут иметь разные хеши. Сравнение строк `/etc/shadow` не является способом достоверно определить совпадение паролей.

## 4. Таблица атрибутов доступа

| Атрибут | Краткое название | Значение для файла | Значение для каталога |
|---|---|---|---|
| `r` | Read | Чтение содержимого файла | Просмотр списка имён |
| `w` | Write | Изменение содержимого файла | Создание, удаление и переименование записей вместе с `x` |
| `x` | Execute | Запуск файла как программы | Проход по каталогу и доступ к объектам по имени |
| `suid` | Set User ID | Запуск с эффективным UID владельца файла, если применимо к исполняемому файлу | Обычно не используется как механизм наследования владельца |
| `sgid` | Set Group ID | Запуск с эффективным GID группы файла | Новые объекты наследуют группу каталога |
| `sticky bit` | Restricted deletion | Для обычных файлов общего назначения практически не используется | Удалять/переименовывать записи могут их владельцы, владелец каталога и root |

## 5. Почему для удаления файла нужны права на каталог? Что меняет sticky bit?

Удаление файла означает удаление записи о нём из каталога. Поэтому необходимы права записи (`w`) и прохода (`x`) на каталог, содержащий файл. Sticky bit ограничивает удаление и переименование: пользователь может удалять или переименовывать только собственные файлы, если он не является владельцем каталога или root.

## 6. Команда setfacl для выдачи конкретному пользователю всех прав

Выдать пользователю `u3` все права на файл без смены владельца и членства в группах:

```bash
setfacl -m u:u3:rwx /path/to/file
```

Проверка:

```bash
getfacl /path/to/file
```

Для каталога `/DATA/sec2` можно выдать `u1` полный доступ, а `u4` и `u5` — чтение и проход:

```bash
setfacl -m u:u1:rwx,u:u4:rx,u:u5:rx /DATA/sec2
setfacl -m u:u1:rw-,u:u4:r--,u:u5:r-- /DATA/sec2/data.txt
```

Чтобы права распространялись на новые объекты, задаются default ACL:

```bash
setfacl -d -m u:u1:rwx,u:u4:rx,u:u5:rx /DATA/sec2
```

При использовании ACL нужно учитывать маску ACL (`mask`), которая ограничивает фактические права именованных пользователей и групп.

## 7. Чем различаются su, su - и sudo? Почему рекомендуют sudo?

- `su` переключает пользователя, обычно на root, и сохраняет значительную часть текущего окружения.
- `su -` выполняет полноценный вход под целевым пользователем с его login-окружением.
- `sudo` запускает отдельную команду с правами другого пользователя согласно правилам sudoers.

`sudo` предпочтительнее для повседневного администрирования, поскольку не требует распространения пароля root, позволяет выдавать минимально необходимые привилегии и ведёт журнал выполнения команд.

## 8. Удалось ли обойти ограничение sudo? Почему шаблоны опасны?

Ответ должен соответствовать фактическому эксперименту. В данном отчёте следует указать, какие команды были разрешены или запрещены при проверке `passwd`, `passwd root`, `passwd --help` и дополнительных аргументов. Шаблоны и широкие разрешения в sudoers опасны, потому что разрешённая программа может иметь дополнительные параметры, режимы или возможности запуска других команд. Правило, которое выглядит ограниченным, может фактически дать больше полномочий, чем предполагалось. Для строгого ограничения следует применять узкую команду-обёртку с проверкой аргументов и тестировать её.

## 9. Чем отличается SIGTERM от SIGKILL?

`SIGTERM` (15) — запрос на корректное завершение. Процесс может обработать или проигнорировать его, закрыть файлы и выполнить очистку. `SIGKILL` (9) принудительно завершает процесс; его нельзя перехватить, заблокировать или обработать.

## 10. Что происходит с процессом, запущенным через &, при закрытии SSH-сессии?

Фоновый запуск через `&` сам по себе не отсоединяет процесс от терминала. При закрытии SSH-сессии оболочка или терминал может послать процессу `SIGHUP`, после чего он обычно завершается. `nohup` устанавливает игнорирование `SIGHUP`, поэтому процесс может продолжить работу. После завершения исходной оболочки процесс усыновляется другим процессом (обычно системным менеджером процессов или его посредником), поэтому PPID меняется.

## 11. Что такое зомби-процесс? Можно ли убить его kill -9?

Зомби — завершившийся процесс, запись о котором остаётся в таблице процессов до тех пор, пока родительский процесс не прочитает его код завершения через `wait()` или аналогичный вызов. Убить зомби сигналом `SIGKILL` нельзя: он уже завершился. Нужно, чтобы родитель забрал статус завершения; если родитель исчезнет, зомби будет усыновлён системным процессом, который должен его обработать.

## 12. Чем отличается `sshd -T` от поиска строк в sshd_config?

`grep` показывает текстовые строки конфигурации, но не обязательно итоговые значения, применяемые сервером. `sshd -T` выводит эффективную конфигурацию после обработки значений по умолчанию и файлов `Include` (а с подходящими параметрами контекста — также правил `Match`). Например, в основном файле может отсутствовать `PasswordAuthentication`, но подключаемый файл или значение по умолчанию задаёт `yes` или `no`. Поэтому для проверки фактического поведения используют `sshd -T`.

## 13. Какой риск возникает, если владельцем исполняемого файла является root и на нём установлен SUID?

При запуске такой программы она может получить эффективные права root. Если программа содержит уязвимость или позволяет выполнять произвольные команды/изменять файлы, пользователь может повысить привилегии до root. Поэтому SUID-root должен применяться только к тщательно проверенным программам, которым действительно необходимы такие полномочия.

---

# 5. Итоговый вывод

В ходе практической работы были рассмотрены механизмы управления учётными записями и группами Linux, классические права доступа и специальные биты, SSH-аутентификация по паролю и ключам, разграничение административных полномочий через `su` и `sudo`, а также просмотр процессов и управление ими с помощью сигналов. Были подготовлены Bash-скрипты для создания тестовых пользователей, фонового журналирования и аудита безопасности системы. Скрипт инвентаризации формирует отчёт о пользователях, эффективных параметрах SSH, наиболее ресурсоёмких процессах, подозрительных учётных записях и SUID-файлах. Практическая работа показала важность принципа наименьших привилегий, корректной настройки SSH и осторожного применения специальных битов доступа.

---

# 6. Финальный чек-лист перед сдачей

- [ ] Заменены `student-1`, ФИО, группа и данные титульного листа.
- [ ] Служба SSH запущена, порт 22 прослушивается.
- [ ] Сохранены выводы `sshd -T`, `who` и `ss`.
- [ ] Проверено копирование файлов в обе стороны через `scp`.
- [ ] Созданы `u1`–`u5` и группа `project`.
- [ ] Сохранены выводы `id` и `getent`.
- [ ] Проверены разрешённые и запрещённые операции в `/DATA`.
- [ ] Проверены sticky bit и права `/DATA/sec2`.
- [ ] SUID-root редактор не устанавливался на рабочей VM; риск описан.
- [ ] Проверена SSH-аутентификация по ключу.
- [ ] Проверены запрет root login и отключение парольной аутентификации.
- [ ] Создан и проверен файл `/etc/sudoers.d/u1`.
- [ ] Проверены `SIGTERM`, `SIGKILL`, `SIGSTOP` и `SIGCONT`.
- [ ] Проверены фоновые задания и эксперимент с `nohup`.
- [ ] Создан `script_passport_v3.sh` и выполнены три сценария: root, sudo-пользователь, пользователь без прав.
- [ ] В отчёт вставлены реальные результаты выполнения.
- [ ] После экспериментов остановлены тестовые фоновые процессы.
- [ ] Проверено, что в отчёт не попали пароли и хеши из `/etc/shadow`.