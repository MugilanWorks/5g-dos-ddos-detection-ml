#!/usr/bin/env bash
# ==============================================================================
# Full Download & Setup Script for 5G DoS/DDoS ML Intrusion Detection Project
# Target OS : Ubuntu 24.04 LTS (noble) inside VirtualBox / Linux
# Course    : EC23801 - 8-Credit Project Work
# ==============================================================================
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "=================================================================="
echo "[1/6] Cleaning apt state & installing core build/network/capture tools"
echo "=================================================================="
sudo rm -f /etc/apt/sources.list.d/no
sudo apt update

# Allow non-root users in 'wireshark' group to capture packets without GUI prompt
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections

sudo apt install -y \
  gnupg curl wget ca-certificates software-properties-common \
  git make gcc g++ libsctp-dev lksctp-tools \
  iproute2 net-tools iptables \
  iperf3 tcpdump tshark hping3 \
  python3-venv python3-pip python3-dev

echo "=================================================================="
echo "[2/6] Installing MongoDB 8.0 (Ubuntu 24.04 noble)"
echo "=================================================================="
curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | \
  sudo gpg --yes -o /usr/share/keyrings/mongodb-server-8.0.gpg --dearmor

echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] https://repo.mongodb.org/apt/ubuntu noble/mongodb-org/8.0 multiverse" | \
  sudo tee /etc/apt/sources.list.d/mongodb-org-8.0.list > /dev/null

sudo apt update
sudo apt install -y mongodb-org
sudo systemctl daemon-reload
sudo systemctl enable --now mongod

echo "=================================================================="
echo "[3/6] Installing Open5GS 5G Core (AMF, SMF, UPF, etc.)"
echo "=================================================================="
sudo add-apt-repository -y ppa:open5gs/latest
sudo apt update
sudo apt install -y open5gs

# Enable persistent IPv4 forwarding required for 5G user-plane routing (ogstun)
echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-open5gs-forward.conf > /dev/null
sudo sysctl -w net.ipv4.ip_forward=1

echo "=================================================================="
echo "[4/6] Installing Node.js 22 & Open5GS WebUI (http://localhost:9999)"
echo "=================================================================="
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | \
  sudo gpg --yes --dearmor -o /etc/apt/keyrings/nodesource.gpg
echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" | \
  sudo tee /etc/apt/sources.list.d/nodesource.list > /dev/null

sudo apt update
sudo apt install -y nodejs

mkdir -p ~/tmp
wget -qO ~/tmp/open5gs-webui-install https://raw.githubusercontent.com/open5gs/open5gs/main/docs/assets/webui/install
chmod +x ~/tmp/open5gs-webui-install
sudo bash ~/tmp/open5gs-webui-install

echo "=================================================================="
echo "[5/6] Installing Modern CMake (Snap) & Building UERANSIM"
echo "=================================================================="
sudo snap install cmake --classic

if [ ! -d "$HOME/UERANSIM" ]; then
  git clone https://github.com/aligungr/UERANSIM.git "$HOME/UERANSIM"
fi
cd "$HOME/UERANSIM"
# Using -j2 avoids VM CPU soft-lockups inside VirtualBox
make -j2

echo "=================================================================="
echo "[6/6] Creating Python ML/DL Virtual Environment (~/5g-ids-venv)"
echo "=================================================================="
mkdir -p "$HOME/5g-ids-project"/{configs,scripts,data,src,models,dashboard}

if [ ! -d "$HOME/5g-ids-venv" ]; then
  python3 -m venv "$HOME/5g-ids-venv"
fi

"$HOME/5g-ids-venv/bin/pip" install --upgrade pip --no-cache-dir
"$HOME/5g-ids-venv/bin/pip" install --no-cache-dir \
  numpy pandas scikit-learn xgboost tensorflow \
  scapy pyshark streamlit plotly matplotlib \
  pyserial paho-mqtt requests

echo "=================================================================="
echo "VERIFICATION SUMMARY"
echo "=================================================================="
sudo systemctl is-active mongod && echo "MongoDB       : RUNNING"
sudo systemctl is-active open5gs-amfd && echo "Open5GS AMF   : RUNNING"
sudo systemctl is-active open5gs-upfd && echo "Open5GS UPF   : RUNNING"
ip a show ogstun | grep -E "ogstun|inet " || true
ls -lh "$HOME/UERANSIM/build/nr-gnb" "$HOME/UERANSIM/build/nr-ue"
"$HOME/5g-ids-venv/bin/python" -c "import sklearn, xgboost, tensorflow, scapy, streamlit; print('Python ML/DL  : ALL IMPORTS OK')"

echo ""
echo "Setup Complete!"
echo "1) Open5GS WebUI: http://localhost:9999  (default login: admin / 1423)"
echo "2) Activate Python env: source ~/5g-ids-venv/bin/activate"
echo "3) Download 5G-NIDD CSV dataset into ~/5g-ids-project/data/ from:"
echo "   https://etsin.fairdata.fi/dataset/9d13ef28-2ca7-44b0-9950-225359afac65/data"
