// =============================================================================
// configs.go — every file the Golang installer writes.
//
// Raw string constants: byte-identical to the heredocs in
// install/pulse-install.sh (which is quoted, so its content is literal too).
// Go raw strings do not interpolate, so `$` (nginx/xray variables) and quotes
// survive untouched. The few dynamic values use {{TOKEN}} placeholders filled
// by strings.NewReplacer at write time — never fmt.Sprintf, whose `%` handling
// would mangle printf-style content and whose braces collide with JSON.
// =============================================================================
package main

// ---- stage 3: xray,10 inbounds ---------------------------------------------
const xrayConfigJSON = `{
  "log": { "loglevel": "warning" },
  "inbounds": [
    { "tag": "vless-ws",   "listen": "127.0.0.1", "port": 10001, "protocol": "vless",
      "settings": { "clients": [ { "id": "{{UUID}}" } ], "decryption": "none" },
      "streamSettings": { "network": "ws", "security": "none" } },
    { "tag": "vless-xhttp","listen": "127.0.0.1", "port": 10021, "protocol": "vless",
      "settings": { "clients": [ { "id": "{{UUID}}" } ], "decryption": "none" },
      "streamSettings": { "network": "xhttp", "security": "none" } },
    { "tag": "vless-grpc", "listen": "127.0.0.1", "port": 10011, "protocol": "vless",
      "settings": { "clients": [ { "id": "{{UUID}}" } ], "decryption": "none" },
      "streamSettings": { "network": "grpc", "security": "none", "grpcSettings": { "serviceName": "vless" } } },
    { "tag": "vmess-ws",   "listen": "127.0.0.1", "port": 10002, "protocol": "vmess",
      "settings": { "clients": [ { "id": "{{UUID}}", "alterId": 0 } ] },
      "streamSettings": { "network": "ws", "security": "none" } },
    { "tag": "vmess-grpc", "listen": "127.0.0.1", "port": 10012, "protocol": "vmess",
      "settings": { "clients": [ { "id": "{{UUID}}", "alterId": 0 } ] },
      "streamSettings": { "network": "grpc", "security": "none", "grpcSettings": { "serviceName": "vmess" } } },
    { "tag": "trojan-ws",  "listen": "127.0.0.1", "port": 10003, "protocol": "trojan",
      "settings": { "clients": [ { "password": "{{TROJAN}}" } ] },
      "streamSettings": { "network": "ws", "security": "none" } },
    { "tag": "trojan-grpc","listen": "127.0.0.1", "port": 10013, "protocol": "trojan",
      "settings": { "clients": [ { "password": "{{TROJAN}}" } ] },
      "streamSettings": { "network": "grpc", "security": "none", "grpcSettings": { "serviceName": "trojan" } } },
    { "tag": "ss-tcp",     "listen": "127.0.0.1", "port": 10004, "protocol": "shadowsocks",
      "settings": { "method": "{{SSMETHOD}}", "password": "{{SSPASS}}", "network": "tcp,udp" } },
    { "tag": "ss-grpc",    "listen": "127.0.0.1", "port": 10014, "protocol": "shadowsocks",
      "settings": { "method": "{{SSMETHOD}}", "password": "{{SSPASS}}", "network": "tcp,udp" },
      "streamSettings": { "network": "grpc", "security": "none", "grpcSettings": { "serviceName": "ss" } } },
    { "tag": "socks5-in",  "listen": "0.0.0.0", "port": 1080, "protocol": "socks",
      "settings": { "auth": "userpass", "accounts": [ { "user": "tunnel", "pass": "{{TUNNELPASS}}" } ], "udp": true } }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ]
}
`

const xrayUnit = `[Unit]
Description=Xray Service
Documentation=https://xtls.github.io/
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000
RuntimeDirectory=xray
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
`

// ---- stage 10: kernel speed tuning ----------------------------------------
// 500+ user throughput profile — mirrored by the classic installer's
// /etc/sysctl.d/99-pulse-speed.conf so both installers tune identically.
const sysctlSpeed = `net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 8192
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
`

// ---- stage 4: badvpn -------------------------------------------------------
// 4096 (was 512): one box must carry 500+ concurrent users and every user on
// the udpgw path counts here — 512 was a silent ceiling under load.
const badvpnUnit = `[Unit]
Description=badvpn UDP gateway on port %i
After=network.target

[Service]
ExecStart=/usr/local/bin/badvpn-udpgw --listen-addr 0.0.0.0:%i --max-clients 4096
Restart=always
RestartSec=3
LimitNOFILE=262144

[Install]
WantedBy=multi-user.target
`

// ---- stage 6: nginx (stream SNI router + WS/gRPC locations) ----------------
const nginxPulse = `map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

# TLS backend reached via the stream SNI router on 443
server {
    listen 127.0.0.1:10443 ssl;
    http2 on;
    server_name _;
    ssl_certificate     /etc/nginx/pulse.crt;
    ssl_certificate_key /etc/nginx/pulse.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    include /etc/nginx/pulse-locations.conf;
}

# Plain HTTP on 80: VLESS/VMess/Trojan WS none-TLS + SSH WS + gRPC
server {
    listen 80 default_server;
    server_name _;
    include /etc/nginx/pulse-locations.conf;
}

# Spec port 81
server {
    listen 81;
    server_name _;
    location / {
        return 200 "Pulse Tunnel nginx :81 OK\n";
        add_header Content-Type text/plain;
    }
}

# Alt HTTP on 8080: same locations as 80, so it doubles as a fallback path to
# every WS/gRPC inbound if 80 gets blocked upstream.
server {
    listen 8080;
    server_name _;
    include /etc/nginx/pulse-locations.conf;
}
`

const nginxLocations = `# ---- VLESS over WebSocket ----
location = /fnfgcp {
    proxy_pass http://127.0.0.1:10001/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
location = /tyxyws {
    proxy_pass http://127.0.0.1:10001/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
# ---- VLESS over XHTTP ----
# Exact match for the bare path; prefix match (with trailing slash) for the
# session subpaths /xhttp_vless_juan/<session>[/seq]. The trailing slash on
# the location is required: without it proxy_pass substitution produced a
# double slash upstream (//<session>), which xray parsed as an empty session
# id and the tunnel never established.
location = /xhttp_vless_juan {
    proxy_pass http://127.0.0.1:10021/;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
location /xhttp_vless_juan/ {
    proxy_pass http://127.0.0.1:10021/;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
# ---- VMess / Trojan over WebSocket ----
location = /vmess {
    proxy_pass http://127.0.0.1:10002/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
location = /trojan {
    proxy_pass http://127.0.0.1:10003/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
# ---- SSH over WebSocket ----
location = /ssh {
    proxy_pass http://127.0.0.1:10080/;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header Host $host;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
# ---- gRPC (HTTP/2) ----
location /vless/ {
    grpc_pass grpc://127.0.0.1:10011;
    grpc_set_header X-Real-IP $remote_addr;
}
location /vmess/ {
    grpc_pass grpc://127.0.0.1:10012;
    grpc_set_header X-Real-IP $remote_addr;
}
location /trojan/ {
    grpc_pass grpc://127.0.0.1:10013;
    grpc_set_header X-Real-IP $remote_addr;
}
location /ss/ {
    grpc_pass grpc://127.0.0.1:10014;
    grpc_set_header X-Real-IP $remote_addr;
}
# ---- default ----
location / {
    return 200 "Pulse Tunnel\n";
    add_header Content-Type text/plain;
}
`

const nginxSNI = `map $ssl_preread_server_name $pulse_backend {
    ""        127.0.0.1:10004;   # no SNI  -> Shadowsocks (raw TCP, app sends no TLS)
    default   127.0.0.1:10443;   # SNI     -> nginx HTTPS (VLESS/VMess/Trojan/SSH-WS/gRPC)
}

server {
    listen 443;
    ssl_preread on;
    proxy_pass $pulse_backend;
    proxy_connect_timeout 5s;
    proxy_timeout 10m;
}
`

const nginxStreamBlock = `
stream {
    include /etc/nginx/stream.d/*.conf;
}
`

// ---- stage 7: stunnel ------------------------------------------------------
const stunnelConf = `pid = /run/stunnel4/stunnel.pid
setuid = stunnel4
setgid = stunnel4
debug = 4

[ssh-222]
accept  = 222
connect = 127.0.0.1:22
cert    = /etc/stunnel/pulse.crt
key     = /etc/stunnel/pulse.key

[ssh-777]
accept  = 777
connect = 127.0.0.1:22
cert    = /etc/stunnel/pulse.crt
key     = /etc/stunnel/pulse.key
`

// ---- stage 8: ssh over websocket -------------------------------------------
const sshwUnit = `[Unit]
Description=SSH over WebSocket bridge
After=network.target ssh.service

[Service]
ExecStart=/usr/bin/websockify 127.0.0.1:10080 127.0.0.1:22
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`

// ---- stage 9: openvpn ------------------------------------------------------
// {{PORT}} {{PROTO}} {{SUBNET}} {{STATUS}} — the PKI paths are literal
// (/etc/openvpn/pulse-pki), same as the bash $PKI_DIR expansion.
const ovpnTemplate = `port {{PORT}}
proto {{PROTO}}
dev tun
ca /etc/openvpn/pulse-pki/pki/ca.crt
cert /etc/openvpn/pulse-pki/pki/issued/server.crt
key /etc/openvpn/pulse-pki/pki/private/server.key
dh none
ecdh-curve prime256v1
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify /etc/openvpn/check_auth.sh via-file
cipher AES-256-GCM
data-ciphers AES-256-GCM
auth SHA256
server {{SUBNET}} 255.255.255.0
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 8.8.8.8"
keepalive 10 120
persist-key
persist-tun
user nobody
group nogroup
verb 3
status {{STATUS}}
`

const checkAuthScript = `#!/bin/sh
# via-file: $1 = temp file, line1=username, line2=password
U=$(sed -n 1p "$1" 2>/dev/null)
P=$(sed -n 2p "$1" 2>/dev/null)
[ -n "$U" ] && [ -n "$P" ] || exit 1
grep -qxF "${U}:${P}" /etc/openvpn/pulse-users
`

// ---- stage 10: kernel + firewall -------------------------------------------
const iptablesRules = `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -i tun+ -o {{IFACE}} -j ACCEPT
-A FORWARD -i {{IFACE}} -o tun+ -j ACCEPT
-A FORWARD -i wg0 -o {{IFACE}} -j ACCEPT
-A FORWARD -i {{IFACE}} -o wg0 -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -s 10.8.0.0/24 -o {{IFACE}} -j MASQUERADE
-A POSTROUTING -s 10.8.1.0/24 -o {{IFACE}} -j MASQUERADE
-A POSTROUTING -s 10.0.0.0/24 -o {{IFACE}} -j MASQUERADE
COMMIT
`

const rcLocal = `#!/bin/sh -e
[ -f /etc/iptables/rules.v4 ] && iptables-restore < /etc/iptables/rules.v4
exit 0
`

// ---- extra: unbound (ACL-restricted DNS on 53) ------------------------------
// Deliberately NO 192.168.0.0/16 or 172.16.0.0/12 entries — those cover the
// egress address of countless NAT/VPN clients and would re-create the open
// resolver this ACL exists to avoid.
const unboundConf = `server:
    interface: {{IP}}
    access-control: 127.0.0.0/8 allow
    access-control: {{IP}}/32 allow
    access-control: 10.8.0.0/24 allow
    access-control: 10.8.1.0/24 allow
    access-control: 0.0.0.0/0 refuse
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    prefetch: yes
`

// ---- extra: wireguard (fixed keypair — shipped in both halves) -------------
const wgConf = `[Interface]
PrivateKey = {{WGPRIV}}
Address = 10.0.0.1/24
ListenPort = 51820
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -o {{IFACE}} -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -s 10.0.0.0/24 -o {{IFACE}} -j MASQUERADE

[Peer]
# The phone — AllowedIPs pins this peer to 10.0.0.2, the address
# WireGuardEngine.kt hardcodes onto the app's TUN interface.
PublicKey = {{WGCLIENT}}
AllowedIPs = 10.0.0.2/32
`

// ---- extra: hysteria2 ------------------------------------------------------
const hysteriaConf = `listen: :36712
tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key
auth:
  type: password
  password: {{TUNNELPASS}}
`

const hysteriaUnit = `[Unit]
Description=Hysteria2 server
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hysteria server --config /etc/hysteria/config.yaml
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`

// ---- panel SSH hardening drop-in -------------------------------------------
const sshdDropIn = `PermitRootLogin prohibit-password
PubkeyAuthentication yes
KbdInteractiveAuthentication no
`
