#!/bin/bash

# Honeypot-Hunter Installation Script
# Safe to run inside Whonix-WS disposable VM

set -e

echo "[+] Honeypot-Hunter Installation Starting..."

# Update package lists
sudo apt-get update

# Install system dependencies
echo "[+] Installing system dependencies..."
sudo apt-get install -y python3-pip python3-dev git curl wget tcpdump

# Install Python dependencies
echo "[+] Installing Python dependencies..."
pip3 install -r requirements.txt

# Install Playwright browsers
echo "[+] Installing Playwright Chromium..."
playwright install chromium

# Create evidence directory
echo "[+] Creating evidence directory..."
sudo mkdir -p /evidence
sudo chmod 755 /evidence

# Download YARA rules for honeypot detection
echo "[+] Downloading YARA rules for honeypot detection..."
mkdir -p yara_rules
cd yara_rules

# Download Cowrie YARA rules
wget -q https://raw.githubusercontent.com/cowrie/cowrie/master/etc/cowrie.yara -O cowrie.yara || echo "Warning: Could not download Cowrie YARA rules"

# Download Kippo YARA rules  
wget -q https://raw.githubusercontent.com/desaster/kippo/master/yara/kippo.yara -O kippo.yara || echo "Warning: Could not download Kippo YARA rules"

# Download Glastopf YARA rules
wget -q https://raw.githubusercontent.com/mushorg/glastopf/master/yara/glastopf.yara -O glastopf.yara || echo "Warning: Could not download Glastopf YARA rules"

# Create custom honeypot detection YARA rules
cat > honeypot_detection.yara << 'EOF'
rule Dionaea_Honeypot_Banner {
    strings:
        $banner1 = "Dionaea" nocase
        $banner2 = "dionaea" nocase
    condition:
        any of them
}

rule Honeytrap_Honeypot {
    strings:
        $banner1 = "Honeytrap" nocase
        $banner2 = "honeytrap" nocase
    condition:
        any of them
}

rule SSH_Honeypot_Banner {
    strings:
        $banner1 = "SSH-2.0-OpenSSH_" ascii
        $banner2 = "SSH-1.99-" ascii
    condition:
        any of them and filesize < 100
}

rule Web_Honeypot_Files {
    strings:
        $file1 = ".exe" nocase
        $file2 = ".sh" nocase
        $file3 = ".elf" nocase
    condition:
        any of them and entropy < 7.5
}
EOF

cd ..

# Download Sigma rules
echo "[+] Setting up Sigma rules..."
mkdir -p sigma_rules
cd sigma_rules

# Create Sigma rules for honeypot detection
cat > web_cowrie_fake_ftp.yml << 'EOF'
title: Web Cowrie Fake FTP Detection
id: 12345678-1234-1234-1234-123456789012
status: experimental
description: Detects fake FTP services commonly used in Cowrie honeypots
author: Honeypot-Hunter
logsource:
  category: webserver
detection:
  selection:
    c-uri|contains: '/ftp/'
    sc-status: 200
  condition: selection
level: high
tags:
  - honeypot.cowrie
  - attack.discovery
EOF

cat > ssh_honeypot_banner.yml << 'EOF'
title: SSH Honeypot Banner Detection
id: 87654321-4321-4321-4321-210987654321
status: experimental
description: Detects SSH banners commonly associated with honeypots
author: Honeypot-Hunter
logsource:
  product: ssh
detection:
  banner:
    - 'SSH-2.0-OpenSSH_'
    - 'SSH-1.99-'
  condition: banner
level: high
tags:
  - honeypot.ssh
  - attack.discovery
EOF

cd ..

# Create js-shield.js if it doesn't exist
if [ ! -f js-shield.js ]; then
    echo "[+] Creating js-shield.js..."
    cat > js-shield.js << 'EOF'
// Honeypot-Hunter JavaScript Shield
// Neuters common fingerprinting vectors

(function() {
    'use strict';
    
    // Override WebRTC
    if (typeof RTCPeerConnection !== 'undefined') {
        window.RTCPeerConnection = function() {
            console.log('WebRTC blocked by Honeypot-Hunter');
            return null;
        };
    }
    
    // Override Canvas fingerprinting
    if (typeof HTMLCanvasElement !== 'undefined') {
        const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = function() {
            console.log('Canvas toDataURL blocked by Honeypot-Hunter');
            return 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';
        };
    }
    
    // Override font enumeration
    if (typeof document !== 'undefined' && typeof document.fonts !== 'undefined') {
        document.fonts = {
            check: function() { return false; },
            load: function() { return Promise.reject(); },
            ready: Promise.reject(),
            status: 'loaded'
        };
    }
    
    // Block WebGL
    if (typeof WebGLRenderingContext !== 'undefined') {
        window.WebGLRenderingContext = function() {
            console.log('WebGL blocked by Honeypot-Hunter');
            return null;
        };
    }
    
    console.log('Honeypot-Hunter JavaScript Shield loaded successfully');
})();
EOF
fi

# Set up logging directory
echo "[+] Setting up logging..."
mkdir -p logs

# Create .env template if it doesn't exist
if [ ! -f .env ]; then
    echo "[+] Creating .env template..."
    cat > .env << 'EOF'
# Honeypot-Hunter Configuration
OPENAI_API_KEY=your_openai_api_key_here
PINECONE_API_KEY=your_pinecone_api_key_here
PINECONE_ENVIRONMENT=your_pinecone_environment_here
EOF
    echo "[!] Please edit .env with your API keys before running hunter.py"
fi

# Set proper permissions
echo "[+] Setting permissions..."
chmod +x hunter.py
chmod +x install.sh

# Test basic functionality
echo "[+] Testing basic functionality..."
python3 -c "import sys; print(f'Python version: {sys.version}')"
python3 -c "import playwright; print('Playwright imported successfully')"
python3 -c "import yara; print('YARA imported successfully')"

echo "[+] Installation complete!"
echo "[+] Next steps:"
echo "    1. Edit .env with your API keys"
echo "    2. Run: python3 hunter.py <target>"
echo "    3. For counter-response: python3 hunter.py <target> --counter"