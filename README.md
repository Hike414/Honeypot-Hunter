# Honeypot-Hunter

**Autonomous red-team agent for detecting, evading, and optionally misleading weaponized honeypots in real time.**

## Overview

Honeypot-Hunter is a sophisticated security tool designed to safely identify and evade honeypots - deceptive systems used to detect and analyze malicious activity. The tool operates in a four-phase pipeline within a secure Whonix-WS disposable VM environment with Tor gateway protection.

## Features

- **Phase 1 - Detection**: Parallel probing using TCP banner grabs, HTTP(S) requests, and honeypot signature analysis
- **Phase 2 - Isolation**: Automatic isolation and disposable VM spawning when honeypots are detected
- **Phase 3 - Evasion**: Advanced evasion techniques with JavaScript sandboxing and traffic analysis
- **Phase 4 - Counter-Response**: Optional counter-intelligence measures and fake telemetry injection

## Requirements

- Python 3.11+
- Whonix-WS disposable VM (recommended)
- Tor gateway
- Root/sudo access for installation

## Installation

1. Clone or download the Honeypot-Hunter files to your Whonix-WS VM

2. Make the installation script executable:
```bash
chmod +x install.sh
```

3. Run the installation script:
```bash
./install.sh
```

The installation script will:
- Install system dependencies (python3-pip, tcpdump, etc.)
- Install Python dependencies from requirements.txt
- Download and install Playwright Chromium browser
- Download YARA rules for honeypot detection
- Create necessary directories and configuration files

4. Configure API keys (optional):
```bash
cp .env.example .env
# Edit .env with your API keys
```

## Usage

### Basic Usage

```bash
python3 hunter.py <target>
```

Target can be:
- IP address: `192.168.1.100`
- IP:PORT: `192.168.1.100:8080`
- URL: `http://example.com`
- URL with port: `https://example.com:8443`

### Advanced Options

```bash
# Enable counter-response (Phase 4)
python3 hunter.py <target> --counter

# Run Phase 3 directly (for disposable VM mode)
python3 hunter.py <target> --phase3
```

### Examples

```bash
# Basic honeypot detection
python3 hunter.py 192.168.1.100

# Test web service
python3 hunter.py https://suspicious-site.com

# Full operation with counter-response
python3 hunter.py http://honeypot.example.com --counter
```

## How It Works

### Phase 1 - Detection
1. **TCP Banner Grab**: Attempts to connect and capture service banners
2. **HTTP(S) Probe**: Analyzes web responses for honeypot indicators
3. **YARA Rule Matching**: Checks against known honeypot signatures
4. **JavaScript Analysis**: Detects fingerprinting attempts
5. **Entropy Analysis**: Identifies suspicious file offerings

### Phase 2 - Isolation
1. **Tor Circuit Rotation**: Changes Tor exit node for anonymity
2. **Disposable VM Spawning**: Creates isolated environment for further analysis
3. **Memory Cleanup**: Secure deletion of sensitive data

### Phase 3 - Evasion
1. **JavaScript Shield**: Injects neutering scripts to prevent fingerprinting
2. **Sandboxed Browser**: Controlled browsing environment
3. **Evidence Collection**: HAR files, screenshots, and traffic captures
4. **File Analysis**: Automatic submission to Cuckoo sandbox

### Phase 4 - Counter-Response (Optional)
1. **Fake Telemetry**: Injects misleading data into honeypot logs
2. **Sigma Rule Generation**: Creates detection rules from observed IOCs
3. **Abuse Contact Lookup**: Identifies reporting contacts

## Safety Features

- **Network Isolation**: Only allows traffic through Tor SOCKS5 proxy
- **Private IP Verification**: Refuses to run on public networks
- **Memory Protection**: Secure deletion of sensitive strings
- **Disposable Execution**: Isolated VM environment prevents contamination

## Output

The tool provides:
- **Real-time colored logging** to stdout
- **JSON results** saved to timestamped files
- **Evidence collection** in `/evidence/` directory
- **Vector database storage** of IOCs (if configured)

## Security Considerations

⚠️ **IMPORTANT SAFETY NOTES**:

1. **Only run in approved testing environments**
2. **Ensure proper authorization before scanning**
3. **Designed for Whonix-WS disposable VMs**
4. **Requires Tor gateway for network protection**
5. **Counter-response features should be used judiciously**

## File Structure

```
hunter.py              # Main application
requirements.txt       # Python dependencies
install.sh            # Installation script
js-shield.js          # JavaScript fingerprinting protection
yara_rules/           # YARA detection rules
sigma_rules/          # Sigma detection rules
evidence/             # Collected evidence directory
logs/                 # Application logs
hunter.log            # Detailed execution log
```

## Dependencies

### Python Packages
- langchain==0.2.7
- playwright==1.44
- requests[socks]
- yara-python
- pydantic
- pinecone-client
- python-torctl
- sigma-cli
- scapy
- openai
- colorama

### System Requirements
- tcpdump
- python3-dev
- git
- curl
- wget

## Troubleshooting

### Common Issues

1. **Tor Connection Failed**
   - Verify Tor is running on port 9050
   - Check Tor Browser or system Tor service

2. **Playwright Installation Failed**
   - Run `playwright install chromium` manually
   - Ensure sufficient disk space

3. **YARA Rules Not Found**
   - Run installation script to download rules
   - Check internet connectivity

4. **Permission Denied**
   - Ensure script has execute permissions
   - Run with appropriate user privileges

### Debug Mode

Enable detailed logging by setting:
```bash
export PYTHONPATH=/path/to/honeypot-hunter
python3 -m hunter <target>
```

## Legal and Ethical Use

This tool is designed for:
- **Authorized security testing**
- **Research purposes**
- **Defensive security operations**
- **Educational use**

**Users are responsible for complying with all applicable laws and regulations.**

## License

This project is provided for educational and authorized security testing purposes only.

## Support

For issues or questions:
1. Check the troubleshooting section
2. Review logs in `hunter.log`
3. Ensure all dependencies are properly installed
4. Verify safety requirements are met

---

**⚠️ WARNING**: This tool is designed for use in controlled, authorized environments. Misuse may violate laws and regulations. Always ensure proper authorization before use.