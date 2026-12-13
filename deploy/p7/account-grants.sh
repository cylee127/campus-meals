#!/usr/bin/env bash
# Pure validation of private SHOW GRANTS input. Never print credential hashes.
# Source this file, then pipe SHOW GRANTS (--batch --raw) into the function.
account_grants_safe() {
    local kind=${1:?reviewed account kind} row prefix found_global=0 count=0
    case "$kind" in backup-work|backup-benchmark|app-benchmark|seed-work|seed-aligned|replication) ;; *) return 2 ;; esac
    while IFS= read -r row; do
        [[ -n "$row" ]] || continue
        ((count+=1))
        [[ "$row" == GRANT\ * && "$row" == *' TO '* && "$row" != *' WITH GRANT OPTION'* ]] || return 1
        prefix=${row%% TO *}
        case "$prefix" in
            'GRANT USAGE ON *.*') found_global=1 ;;
            'GRANT REPLICATION SLAVE ON *.*')
                [[ "$kind" == replication ]] || return 1
                found_global=1
                ;;
            'GRANT RELOAD, BINLOG MONITOR ON *.*'|'GRANT RELOAD ON *.*'|'GRANT BINLOG MONITOR ON *.*')
                [[ "$kind" == seed-* ]] || return 1
                found_global=1
                ;;
            'GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\_meals`.*')
                [[ "$kind" == backup-work || "$kind" == seed-work || "$kind" == seed-aligned ]] || return 1
                ;;
            'GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\_meals\_bench`.*')
                [[ "$kind" == backup-benchmark || "$kind" == seed-aligned ]] || return 1
                ;;
            'GRANT SELECT, INSERT, UPDATE, DELETE ON `campus\_meals\_bench`.*')
                [[ "$kind" == app-benchmark ]] || return 1
                ;;
            *) return 1 ;;
        esac
    done
    [[ "$count" -gt 0 && "$found_global" == 1 ]]
}
