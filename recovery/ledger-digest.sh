#!/usr/bin/env bash
# Use the same MariaDB client version on writer, replica and independent restore.
set -euo pipefail
[[ $# == 2 && ( "$2" == campus_meals || "$2" == campus_meals_bench || "$2" =~ ^campus_meals_restore_[a-z0-9_]{1,40}$ ) ]]
mariadb-dump --defaults-extra-file="$1" --single-transaction --quick --skip-lock-tables \
    --skip-comments --no-create-info --skip-add-locks --skip-disable-keys --skip-triggers \
    --skip-extended-insert --order-by-primary --no-tablespaces --hex-blob "$2" \
    users sessions restaurants menus daily_inventory orders idempotency_requests order_events |
    sha256sum | awk '{print "ordered_table_rows_sha256=" $1}'
