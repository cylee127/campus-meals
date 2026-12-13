#!/bin/sh
# Called on the new ops VM only after matching the CloudStack volume to a stable by-id
# device and confirming that its whole-device ext4 filesystem was prepared for P3.
set -eu
die() { printf '%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "Run as root on ops-01."
[ "$#" = 2 ] || die "Usage: campus-meals-mount-data /dev/disk/by-id/ID EXT4_UUID"
stable=$1
uuid=$2
case "$stable" in /dev/disk/by-id/*) ;; *) die "A persistent by-id device is required." ;; esac
[ "$stable" = "/dev/disk/by-id/$(basename "$stable")" ] || die "Invalid persistent device path."
[ -L "$stable" ] || die "Persistent device link not found."
device=$(readlink -f "$stable")
[ -b "$device" ] || die "Selected link does not resolve to a block device."
[ "$(lsblk -dn -o TYPE "$device")" = disk ] || die "A whole data disk is required."
[ "$(lsblk -brn -o SIZE "$device")" = 21474836480 ] || die "Expected one 20 GiB disk with no partitions."
[ "$(blkid -s TYPE -o value "$device")" = ext4 ] || die "Expected a previously verified ext4 data disk."
[ -n "$uuid" ] && [ "$(blkid -s UUID -o value "$device")" = "$uuid" ] || die "Filesystem UUID mismatch."
[ "$(blkid -c /dev/null -t "UUID=$uuid" -o device)" = "$device" ] || die "Filesystem UUID must identify this disk uniquely."

mount_dir=/srv/campus-meals-data
exec 9>/run/lock/campus-meals-ops-data.lock
flock -x 9
current_mounts=$(lsblk -nr -o MOUNTPOINTS "$device" | sed '/^$/d')
[ -z "$current_mounts" ] || [ "$current_mounts" = "$mount_dir" ] || die "Device is in use elsewhere."
if mountpoint -q "$mount_dir"; then
    [ "$(findmnt -n -o UUID --mountpoint "$mount_dir")" = "$uuid" ] || die "Mount point is in use by another filesystem."
else
    [ ! -L "$mount_dir" ] || die "Mount directory must not be a symlink."
    mkdir -p "$mount_dir"
    [ -z "$(ls -A "$mount_dir")" ] || die "Mount directory contains files."
fi
source="UUID=$uuid"
entry="$source $mount_dir ext4 defaults,nosuid,nodev 0 2"
registered=$(awk -v s="$source" -v p="$mount_dir" '$1 == s || $2 == p {print $1,$2,$3,$4,$5,$6}' /etc/fstab)
if [ -n "$registered" ]; then
    [ "$registered" = "$entry" ] || die "Conflicting fstab entry; inspect before continuing."
else
    # Test the mount before registering it for the next boot.
    if ! mountpoint -q "$mount_dir"; then mount -t ext4 -o nosuid,nodev "$device" "$mount_dir"; fi
    printf '\n%s\n' "$entry" >>/etc/fstab
fi
if ! mountpoint -q "$mount_dir"; then mount "$mount_dir"; fi
findmnt -n -o SOURCE,TARGET,FSTYPE --mountpoint "$mount_dir"
