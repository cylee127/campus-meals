#!/usr/bin/env bash
# Git Bash. Keep encrypted archives on the reviewed ops root filesystem.
set -euo pipefail
umask 077
export PATH="/usr/bin:$PATH" SHELL=/usr/bin/bash
[[ $# -ge 2 && $# -le 3 ]] || { echo 'Usage: install-backup.sh ssh-config public-recipient.crt [work|benchmark]' >&2; exit 2; }
cfg=$1
cert=$2
profile=${3:-work}
case "$profile" in
    work) principal=campus_backup; client_name=backup-client.cnf; cert_name=recipient.crt ;;
    benchmark) principal=campus_backup_bench; client_name=benchmark-backup-client.cnf; cert_name=recipient-benchmark.crt ;;
    *) echo 'Unsupported backup profile.' >&2; exit 2 ;;
esac
[[ -s "$cert" && -r "$cfg" ]]
[[ -r deploy/p7/account-grants.sh && -r deploy/p7/provision-backup-account.sh && -r deploy/p6/storage.py && -r deploy/p6/check-volume.sh ]]
remote() { ssh -o BatchMode=yes -F "$cfg" "$@"; }
# Stream the read-only check before installing files or provisioning DB accounts.
# This does not depend on the observability service already being installed.
remote ops-01 'sudo python3 - root' < deploy/p6/storage.py
writer=$(remote db-primary 'test "$(hostname -s)" = campus-meals-db-primary && ip -4 -o addr show dev ens3 | awk "{print \$4}" | cut -d/ -f1')
ops=$(remote ops-01 'ip -4 -o addr show dev ens3 | awk "{print \$4}" | cut -d/ -f1')
[[ "$writer" =~ ^[0-9.]+$ && "$ops" =~ ^[0-9.]+$ && "$ops" != "$writer" ]]
remote ops-01 'sudo env -u DOCKER_CONTEXT -u DOCKER_HOST -u DOCKER_TLS -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH docker --host=unix:///var/run/docker.sock image inspect mariadb:11.4.8 >/dev/null && test -d /var/lib/campus-meals-textfile'
cat deploy/p7/account-grants.sh deploy/p7/provision-backup-account.sh | remote db-primary "sudo bash -s -- '$ops' '$profile'"
remote ops-01 'sudo install -d -m 0700 /etc/campus-meals/p7; sudo install -d -m 0755 /opt/campus-meals/p7'
{ remote db-primary "sudo cat /etc/campus-meals/p7/$principal.cnf"; printf 'host=%s\n' "$writer"; } |
    remote ops-01 "sudo bash -ec 'umask 077; cat > /etc/campus-meals/p7/$client_name'"
openssl x509 -in "$cert" -outform PEM |
    remote ops-01 "sudo tee /etc/campus-meals/p7/$cert_name >/dev/null"
tar -C deploy/p7 -cf - backup.sh ops-backup.sh campus-meals-backup.service campus-meals-backup.timer \
    -C "$(pwd)/deploy/p6" check-volume.sh storage.py |
    remote ops-01 'sudo tar -C /opt/campus-meals/p7 -xf -'
remote ops-01 "sudo bash -s -- '$profile'" <<'INSTALL'
set -euo pipefail
profile=$1
case "$profile" in
    work)
        unit=campus-meals-backup
        install -m 0644 /opt/campus-meals/p7/campus-meals-backup.{service,timer} /etc/systemd/system/
        ;;
    benchmark)
        unit=campus-meals-backup-benchmark
        sed 's|ops-backup.sh$|ops-backup.sh benchmark|' /opt/campus-meals/p7/campus-meals-backup.service > "/etc/systemd/system/$unit.service"
        sed 's/Unit=campus-meals-backup.service/Unit=campus-meals-backup-benchmark.service/' /opt/campus-meals/p7/campus-meals-backup.timer > "/etc/systemd/system/$unit.timer"
        chmod 0644 "/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.timer"
        ;;
    *) exit 2 ;;
esac
systemctl daemon-reload
systemctl start "$unit.service"
systemctl enable --now "$unit.timer"
systemctl is-active "$unit.timer"
INSTALL
