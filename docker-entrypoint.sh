#!/bin/bash
set -e

echo "Starting sleepproxyd Docker Container"
echo "============================================="

# Start D-Bus
echo "Starting D-Bus system bus..."
mkdir -p /var/run/dbus
rm -f /var/run/dbus/pid
dbus-daemon --system --fork

# Wait for D-Bus to be ready
sleep 2

# Start Avahi daemon
echo "Starting Avahi daemon..."
mkdir -p /var/run/avahi-daemon
chown avahi:avahi /var/run/avahi-daemon

# Configure Avahi to allow external connections
cat > /etc/avahi/avahi-daemon.conf <<EOF
[server]
host-name=sleepproxy
domain-name=local
use-ipv4=yes
use-ipv6=yes
allow-interfaces=eth0
deny-interfaces=lo
ratelimit-interval-usec=1000000
ratelimit-burst=1000

[wide-area]
enable-wide-area=yes

[publish]
disable-publishing=no
disable-user-service-publishing=no
publish-addresses=yes
publish-hinfo=yes
publish-workstation=no
publish-domain=yes

[reflector]
enable-reflector=no

[rlimits]
EOF

# Start Avahi
avahi-daemon --daemonize --no-chroot

# Wait for Avahi to be ready
sleep 3

echo ""
echo "System Status:"
echo "--------------"
echo "D-Bus:  $(ps aux | grep -c '[d]bus-daemon') process(es)"
echo "Avahi:  $(ps aux | grep -c '[a]vahi-daemon') process(es)"
echo ""
echo "Network Interfaces:"
ip addr show | grep -E '^[0-9]+:|inet '
echo ""
echo "Starting sleepproxyd..."
echo ""

# Execute the main command
exec "$@"
