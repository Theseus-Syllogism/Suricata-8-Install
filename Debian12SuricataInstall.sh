#!/bin/bash

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m' # No Color

print_header() {
    echo -e "\n${GREEN}=== $1 ===${NC}"
}
#Interface detection via ip
INTERFACE=$(ip route show default | grep -oP 'dev \K\S+')
if [[ -z "$INTERFACE" ]]; then
    echo -e "${RED}No public-facing interface detected, defaulting to eth0${NC}"
    INTERFACE="eth0"
else
    echo -e "${GREEN}Detected public-facing interface: $INTERFACE${NC}"
fi

#Suricata Install Function
print_header "Security Setup"
echo "Would you like to install additional security tools (Suricata 8 and CrowdSec)? (y/n)"
read -p "Choice: " SECURITY_CHOICE

### Latest Rust Install
if [[ "$SECURITY_CHOICE" =~ ^[Yy]$ ]]; then
    print_header "Installing Rust for Suricata"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source $HOME/.cargo/env
    # Install cbindgen for Suricata
    cargo install --force cbindgen
    echo -e "${GREEN}Rust and cbindgen installed${NC}"

    print_header "Installing Suricata 8 Dependencies"
    DEPS="build-essential gcc autoconf automake libtool libpcap-dev libnet1-dev \
          libyaml-dev libjansson-dev zlib1g-dev libmagic-dev libcap-ng-dev \
          libevent-dev liblua5.1-0-dev libhiredis-dev libmaxminddb-dev liblz4-dev \
          python3-yaml libnetfilter-queue-dev libnetfilter-queue1 \
          libnfnetlink-dev libnfnetlink0 libpcre2-dev gcc netfilter-persistent curl wget git "

    if ! apt install -y $DEPS; then
        echo -e "${RED}Failed to install Suricata dependencies. Please ensure the package names are correct for your system (e.g., 'libpcre2-dev' on Debian).${NC}"
        echo "Try installing manually: apt install -y $DEPS"
        exit 1
    fi
    echo -e "${GREEN}Suricata dependencies installed${NC}"

#Suricata 8.0.0 Source Build and Install, nfq mode
    print_header "Building Suricata 8 from Source"
    wget https://www.openinfosecfoundation.org/download/suricata-8.0.0.tar.gz -P /tmp || {
        echo -e "${RED}Failed to download Suricata source. Check your internet connection or the URL.${NC}"
        exit 1
    }
    tar -xzvf /tmp/suricata-8.0.0.tar.gz -C /tmp
    cd /tmp/suricata-8.0.0
    # Configure with NFQUEUE support for IPS mode
    ./configure --enable-nfqueue --prefix=/usr --sysconfdir=/etc --localstatedir=/var || {
        echo -e "${RED}Suricata configuration failed. Please check dependencies and try again.${NC}"
        exit 1
    }
    make -j8 || {
        echo -e "${RED}Suricata compilation failed. Please check the output for errors.${NC}"
        exit 1
    }
    make install || {
        echo -e "${RED}Suricata installation failed. Please check the output for errors.${NC}"
        exit 1
    }
    make install-conf
    cd -
    rm -rf /tmp/suricata-8.0.0 /tmp/suricata-8.0.0.tar.gz
    echo -e "${GREEN}Suricata 8 built and installed from source${NC}"

    print_header "Detecting Public-Facing Network Interface"
    INTERFACE=$(ip route show default | grep -oP 'dev \K\S+')
    if [[ -z "$INTERFACE" ]]; then
        echo -e "${RED}No public-facing interface detected, defaulting to eth0${NC}"
        INTERFACE="eth0"
    else
        echo -e "${GREEN}Detected public-facing interface: $INTERFACE${NC}"
    fi

    print_header "Configuring Suricata"
    cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
    # Set HOME_NET to the server's IP
    if [[ -n "$IPV4" ]]; then
        sed -i "s/HOME_NET: \"\[192.168.0.0\/16,10.0.0.0\/8,172.16.0.0\/12\]\"/HOME_NET: \"[$IPV4\/32]\"/" /etc/suricata/suricata.yaml
    elif [[ -n "$IPV6" ]]; then
        sed -i "s/HOME_NET: \"\[192.168.0.0\/16,10.0.0.0\/8,172.16.0.0\/12\]\"/HOME_NET: \"[$IPV6\/128]\"/" /etc/suricata/suricata.yaml
    fi
    echo -e "${GREEN}Suricata configuration updated${NC}"

    print_header "Hardening Suricata (IPS Mode)"
    echo "Would you like to harden Suricata by enabling IPS mode? This allows Suricata to drop malicious packets (y/n)"
    read -p "Choice: " IPS_CHOICE
    if [[ "$IPS_CHOICE" =~ ^[Yy]$ ]]; then
print_header "Configuring Suricata for NFQ IPS"
INTERFACE=$(ip route show default | awk '/dev/ {print $5; exit}')
SSH_PORT=$(ss -tlnp | awk '/sshd/ {print $4}' | awk -F: '{print $NF}' | head -n1)
[[ -z "$SSH_PORT" ]] && SSH_PORT=22
echo -e "${GREEN}Detected interface: $INTERFACE, SSH port: $SSH_PORT${NC}"
# Replace interface globally
sed -i "s/^\(\s*interface:\).*/\1 $INTERFACE/" "$SURICATA_YAML"
# Remove old packet capture blocks
sed -i '/^af-packet:/,/^[^ ]/d' "$SURICATA_YAML" || true
sed -i '/^nfq:/,/^[^ ]/d' "$SURICATA_YAML" || true
# Note: uncomment everything under nfq once script installation finishes, /etc/suricata/suricata.yaml
cat <<EOF >> "$SURICATA_YAML"
nfq:
  - interface: $INTERFACE
    mode: accept
    queue: 0
    verdict: accept
    fail-open: yes
    batchcount: 50
    copy-mode: ips
    copy-iface: $INTERFACE
    copy-range: 0
    bypass: no
    max-size: 40000
    qtimeout: 150
    mpm-algo: hs
    buffer-size: 65535
    threads: 4
    accept-mark: 1

EOF
fi
        echo -e "${GREEN}Suricata configured for IPS mode (NFQUEUE settings applied). iptables rules deferred until after Suricata setup.${NC}"
    fi

    print_header "Installing Suricata Rules"
    suricata-update || {
        echo -e "${RED}Failed to update Suricata rules. Check /etc/suricata/suricata.yaml or run 'suricata-update' manually.${NC}"
        exit 1
    }
    echo -e "${GREEN}Suricata rules updated${NC}"

    print_header "Enabling and Starting Suricata"
    # Create systemd service file for Suricata
    cat > /etc/systemd/system/suricata.service << EOF
[Unit]
Description=Suricata Intrusion Detection and Prevention
After=network.target

[Service]
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0 --pidfile /var/run/suricata.pid
ExecReload=/bin/kill -HUP \$MAINPID
PIDFile=/var/run/suricata.pid
Restart=always
Type=simple

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload

systemctl enable suricata

systemctl start suricata

systemctl status suricata --no-pager

echo -e "${GREEN}Suricata enabled and running${NC}"

    # Deferred IPS mode iptables setup
    if [[ "$IPS_CHOICE" =~ ^[Yy]$ ]]; then
        print_header "Configuring IPS Mode iptables Rules"
        # Install required packages for IPS mode
        apt install -y iptables
        # Load nfnetlink_queue kernel module
# =========================================================
# iptables Rules (safe)
# =========================================================

#This works as of testing and doesn't kill the SSH connections, UFW will need to be removed however
print_header "Configuring iptables for IPS (preserve SSH & web)"
modprobe nfnetlink_queue
# Remove old NFQUEUE rules
iptables -D INPUT -j NFQUEUE --queue-num 0 2>/dev/null || true
iptables -D OUTPUT -j NFQUEUE --queue-num 0 2>/dev/null || true
iptables -D FORWARD -j NFQUEUE --queue-num 0 2>/dev/null || true
# Allow established
iptables -I INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Allow SSH
iptables -I INPUT -p tcp --dport $SSH_PORT -j ACCEPT
iptables -I OUTPUT -p tcp --sport $SSH_PORT -j ACCEPT
# Allow web ports
for port in 80 443; do
  iptables -I INPUT -p tcp --dport $port -j ACCEPT
  iptables -I OUTPUT -p tcp --sport $port -j ACCEPT
done
# Route all other traffic into Suricata
iptables -A INPUT -j NFQUEUE --queue-num 0
iptables -A OUTPUT -j NFQUEUE --queue-num 0
iptables -A FORWARD -j NFQUEUE --queue-num 0
# Save rules
netfilter-persistent save
        echo "netfilter-persistent netfilter-persistent/autosave_v4 boolean true" | debconf-set-selections
        echo "netfilter-persistent netfilter-persistent/autosave_v6 boolean true" | debconf-set-selections
        apt install -y netfilter-persistent || {
            echo -e "${RED}Failed to install netfilter-persistent. Rules saved manually to /etc/iptables/rules.v[4,6].${NC}"
            echo "To persist rules, install netfilter-persistent manually: apt install -y netfilter-persistent"
        }
        echo -e "${GREEN}IPS mode iptables rules configured and saved${NC}"
    fi
