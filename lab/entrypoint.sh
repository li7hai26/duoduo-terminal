#!/bin/sh
set -e

PORT="${SSH_PORT:-22}"
NAME="${NODE_NAME:-linux-node}"

cat >/etc/motd <<EOF
================================================
  Duoduo Terminal Lab Node : ${NAME}
  SSH Listen Port          : ${PORT}
  Kernel                   : $(uname -srm)
================================================
EOF

cat >/etc/ssh/sshd_config <<EOF
Port ${PORT}
ListenAddress 0.0.0.0
PermitRootLogin yes
PasswordAuthentication yes
AllowTcpForwarding yes
GatewayPorts yes
X11Forwarding no
PrintMotd yes
Subsystem sftp /usr/lib/ssh/sftp-server
EOF

echo "Starting sshd on port ${PORT} (${NAME})..."
exec /usr/sbin/sshd -D -e
