#!/bin/sh
# Scratch diagnostics (Stage 0.3), not for merging. Runs in fedora:latest with
# the CI's RPM at /dist: why doesn't installing it bring in wireguard-tools?
set -x
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
dnf --version | head -n 3
cat /etc/dnf/dnf.conf
ls /etc/dnf/libdnf5.conf.d/ /usr/share/dnf5/libdnf.conf.d/ 2>&1
cat /etc/dnf/libdnf5.conf.d/* /usr/share/dnf5/libdnf.conf.d/* 2>/dev/null
dnf --dump-main-config 2>/dev/null | grep -E 'weak|exclude'
rpm -qp --recommends /dist/wglink-0.0.0-1.x86_64.rpm
rpm -qp --requires /dist/wglink-0.0.0-1.x86_64.rpm
dnf repoquery -q --queryformat '%{name}-%{evr} %{repoid}\n' wireguard-tools openssh-clients
dnf repoquery -q --requires wireguard-tools
dnf install -y --setopt=install_weak_deps=True /dist/wglink-0.0.0-1.x86_64.rpm
command -v wg
command -v ssh
dnf install -y wireguard-tools
command -v wg
