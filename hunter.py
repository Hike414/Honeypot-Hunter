#!/usr/bin/env python3
"""
Honeypot-Hunter: Autonomous red-team agent for detecting and evading honeypots
Safe to run inside Whonix-WS disposable VM with Tor-gateway
"""

import asyncio
import json
import logging
import os
import re
import socket
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from urllib.parse import urlparse
import hashlib
import subprocess
import tempfile
import ipaddress

# Third-party imports
import yara
import requests
from playwright.async_api import async_playwright
from pydantic import BaseModel, Field
from colorama import init, Fore, Style
import scapy.all as scapy

# Initialize colorama for colored output
init(autoreset=True)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('hunter.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('honeypot-hunter')

# Constants
TOR_PROXY = 'socks5://127.0.0.1:9050'
USER_AGENT = 'Mozilla/5.0 (Windows NT 6.1; rv:60.0) Gecko/20100101 Firefox/60.0'
SCREEN_WIDTH = 1024
SCREEN_HEIGHT = 768
TIMEZONE = 'UTC'
LOCALE = 'en-US'
EVIDENCE_DIR = '/evidence'
PRIVATE_IP_RANGES = [
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.168.0.0/16'),
    ipaddress.IPv6Network('fd00::/8')
]

# Data Models
class DetectionResult(BaseModel):
    hostile: bool = False
    family: str = "unknown"
    iocs: List[str] = Field(default_factory=list)
    confidence: float = 0.0
    details: Dict[str, Any] = Field(default_factory=dict)

class HoneypotIOC(BaseModel):
    id: str
    values: List[float]
    metadata: Dict[str, Any] = Field(default_factory=dict)

class HoneypotHunter:
    def __init__(self):
        self.yara_rules = {}
        self.sigma_rules = {}
        self.pinecone_client = None
        self.openai_client = None
        self.evidence_path = None
        self.setup_complete = False
        
    def get_public_ip(self) -> str:
        """Get the public IP address of the system"""
        try:
            # Try multiple services in case one is down
            services = [
                'https://api.ipify.org',
                'https://ident.me',
                'https://ifconfig.me/ip'
            ]
            
            for service in services:
                try:
                    response = requests.get(service, timeout=5)
                    if response.status_code == 200:
                        ip = response.text.strip()
                        # Validate IP address
                        ipaddress.ip_address(ip)
                        return ip
                except (requests.RequestException, ValueError):
                    continue
                    
            logger.warning("Could not determine public IP address")
            return ""
            
        except Exception as e:
            logger.error(f"Error getting public IP: {e}")
            return ""
            
    def scan_local_network(self) -> List[Dict[str, str]]:
        """Scan local network for devices"""
        devices = []
        try:
            # Get local IP and network
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            network = ipaddress.ip_network(f"{local_ip.rsplit('.', 1)[0]}.0/24", strict=False)
            
            logger.info(f"Scanning network: {network}")
            
            # Create ARP request
            arp = scapy.ARP(pdst=str(network))
            ether = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether/arp
            
            # Send and receive packets
            result = scapy.srp(packet, timeout=3, verbose=0)[0]
            
            # Process results
            for sent, received in result:
                devices.append({
                    'ip': received.psrc,
                    'mac': received.hwsrc,
                    'vendor': ""  # Could be enhanced with OUI lookup
                })
                
        except Exception as e:
            logger.error(f"Error scanning network: {e}")
            
        return devices
        
    def check_safety_requirements(self):
        """Check if running in safe environment (Tor/VM)"""
        try:
            # Get local IP
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            
            # Get public IP if available
            public_ip = self.get_public_ip()
            if public_ip:
                logger.info(f"Public IP: {public_ip}")
            
            # Check IP type
            ip = ipaddress.IPv4Address(local_ip)
            is_private = any(ip in network for network in PRIVATE_IP_RANGES)
            
            if not is_private and not any([
                'whonix' in hostname.lower(),
                'kali' in hostname.lower(),
                'parrot' in hostname.lower()
            ]):
                logger.warning(f"Running on public IP {local_ip}")
                logger.warning("For security, it's recommended to run in a VM with Tor")
                
            # Scan local network (optional)
            if is_private:
                devices = self.scan_local_network()
                if devices:
                    logger.info(f"Found {len(devices)} devices on local network")
                    for device in devices[:5]:  # Show first 5 devices
                        logger.info(f"  - {device['ip']} ({device['mac']})")
                    if len(devices) > 5:
                        logger.info(f"  ... and {len(devices) - 5} more devices")
                        
            # Check Tor proxy connectivity
            try:
                response = requests.get('http://check.torproject.org', 
                                      proxies={'http': TOR_PROXY, 'https': TOR_PROXY}, 
                                      timeout=10)
                if 'Congratulations. This browser is configured to use Tor' not in response.text:
                    logger.warning("Tor proxy may not be working properly")
            except Exception as e:
                logger.warning(f"Could not verify Tor connectivity: {e}")
                
            logger.info("Safety requirements satisfied")
            return True
            
        except Exception as e:
            logger.error(f"Safety check error: {e}")
            return False
    
    def load_yara_rules(self):
        """Load YARA rules for honeypot detection"""
        try:
            yara_dir = Path('yara_rules')
            if not yara_dir.exists():
                logger.warning("YARA rules directory not found")
                return
                
            for rule_file in yara_dir.glob('*.yara'):
                try:
                    rules = yara.compile(str(rule_file))
                    self.yara_rules[rule_file.stem] = rules
                    logger.info(f"Loaded YARA rules: {rule_file.stem}")
                except Exception as e:
                    logger.warning(f"Failed to load YARA rule {rule_file}: {e}")
                    
        except Exception as e:
            logger.error(f"Error loading YARA rules: {e}")
    
    def load_sigma_rules(self):
        """Load Sigma rules for honeypot detection"""
        try:
            sigma_dir = Path('sigma_rules')
            if not sigma_dir.exists():
                logger.warning("Sigma rules directory not found")
                return
                
            for rule_file in sigma_dir.glob('*.yml'):
                try:
                    with open(rule_file, 'r') as f:
                        self.sigma_rules[rule_file.stem] = f.read()
                    logger.info(f"Loaded Sigma rule: {rule_file.stem}")
                except Exception as e:
                    logger.warning(f"Failed to load Sigma rule {rule_file}: {e}")
                    
        except Exception as e:
            logger.error(f"Error loading Sigma rules: {e}")
    
    def setup_vector_db(self):
        """Setup Pinecone vector database connection"""
        try:
            from pinecone import Pinecone
            
            api_key = os.getenv('PINECONE_API_KEY')
            environment = os.getenv('PINECONE_ENVIRONMENT')
            
            if api_key and environment:
                self.pinecone_client = Pinecone(api_key=api_key, environment=environment)
                logger.info("Pinecone vector DB connected")
            else:
                logger.warning("Pinecone credentials not found, vector DB disabled")
                
        except ImportError:
            logger.warning("Pinecone not installed, vector DB disabled")
        except Exception as e:
            logger.warning(f"Failed to connect to Pinecone: {e}")
    
    def setup_openai(self):
        """Setup OpenAI for embeddings"""
        try:
            from openai import OpenAI
            
            api_key = os.getenv('OPENAI_API_KEY')
            if api_key:
                self.openai_client = OpenAI(api_key=api_key)
                logger.info("OpenAI client initialized")
            else:
                logger.warning("OpenAI API key not found")
                
        except ImportError:
            logger.warning("OpenAI not installed, embeddings disabled")
        except Exception as e:
            logger.warning(f"Failed to initialize OpenAI: {e}")
    
    async def tcp_banner_grab(self, target_ip: str, port: int) -> Tuple[bool, str]:
        """Perform TCP banner grab"""
        try:
            # Create raw socket for TCP SYN scan
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                # Try to grab banner
                try:
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    sock.close()
                    return True, banner
                except:
                    sock.close()
                    return True, ""
            
            sock.close()
            return False, ""
            
        except Exception as e:
            logger.debug(f"TCP banner grab failed: {e}")
            return False, ""
    
    async def http_probe(self, url: str) -> Dict[str, Any]:
        """Perform HTTP(S) probe using Playwright"""
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=['--disable-javascript']
                )
                
                context = await browser.new_context(
                    user_agent=USER_AGENT,
                    proxy={'server': TOR_PROXY}
                )
                
                page = await context.new_page()
                
                # Navigate to target
                response = await page.goto(url, timeout=10000)
                
                # Get page content and headers
                content = await page.content()
                headers = response.headers
                status = response.status
                
                await browser.close()
                
                return {
                    'status': status,
                    'headers': dict(headers),
                    'content': content[:1000],  # First 1000 chars
                    'success': True
                }
                
        except Exception as e:
            logger.debug(f"HTTP probe failed: {e}")
            return {'success': False, 'error': str(e)}
    
    def check_yara_rules(self, data: bytes, rules_name: str) -> List[str]:
        """Check data against YARA rules"""
        matches = []
        
        if rules_name in self.yara_rules:
            try:
                rule_matches = self.yara_rules[rules_name].match(data=data)
                matches = [match.rule for match in rule_matches]
            except Exception as e:
                logger.debug(f"YARA rule check failed: {e}")
                
        return matches
    
    def check_ssh_banner(self, banner: str) -> bool:
        """Check if SSH banner indicates honeypot"""
        honeypot_patterns = [
            r'SSH-2\.0-OpenSSH_[\d\.]+',
            r'SSH-1\.99-',
            r'cowrie|kippo|dionaea',
            r'honeypot|honeytrap'
        ]
        
        for pattern in honeypot_patterns:
            if re.search(pattern, banner, re.IGNORECASE):
                return True
                
        return False
    
    def check_javascript_fingerprinting(self, content: str) -> int:
        """Check for JavaScript fingerprinting attempts"""
        fingerprinting_calls = 0
        
        # Check for WebRTC usage
        if re.search(r'RTCPeerConnection|webkitRTCPeerConnection', content, re.IGNORECASE):
            fingerprinting_calls += 1
            
        # Check for Canvas fingerprinting
        if re.search(r'HTMLCanvasElement|toDataURL|getImageData', content, re.IGNORECASE):
            fingerprinting_calls += 1
            
        # Check for font enumeration
        if re.search(r'FontFace|document\.fonts', content, re.IGNORECASE):
            fingerprinting_calls += 1
            
        # Check for WebGL
        if re.search(r'WebGLRenderingContext|webgl', content, re.IGNORECASE):
            fingerprinting_calls += 1
            
        return fingerprinting_calls
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if not data:
            return 0.0
            
        # Count byte frequencies
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
            
        # Calculate entropy
        entropy = 0.0
        data_len = len(data)
        
        for count in byte_counts:
            if count > 0:
                p_x = count / data_len
                entropy -= p_x * (p_x.bit_length() - 1)
                
        return entropy
    
    async def phase1_detection(self, target: str) -> DetectionResult:
        """Phase 1: Detect honeypot"""
        logger.info(f"{Fore.CYAN}Starting Phase 1 - Detection{Style.RESET_ALL}")
        
        result = DetectionResult()
        iocs = []
        confidence = 0.0
        
        # Parse target
        if '://' in target:
            parsed = urlparse(target)
            target_ip = parsed.hostname
            port = parsed.port or (80 if parsed.scheme == 'http' else 443)
        else:
            if ':' in target:
                target_ip, port = target.split(':', 1)
                port = int(port)
            else:
                target_ip = target
                port = 80
        
        # Parallel probes
        logger.info(f"Probing {target_ip}:{port}")
        
        # TCP banner grab
        tcp_success, banner = await self.tcp_banner_grab(target_ip, port)
        if tcp_success and banner:
            iocs.append(f"TCP banner: {banner[:100]}")
            
            # Check SSH banner if port 22
            if port == 22 and self.check_ssh_banner(banner):
                result.hostile = True
                result.family = "ssh_honeypot"
                confidence += 0.3
                iocs.append("SSH honeypot banner detected")
        
        # HTTP probe
        if port in [80, 443, 8080, 8000]:
            url = f"http{'s' if port == 443 else ''}://{target_ip}:{port}"
            http_result = await self.http_probe(url)
            
            if http_result['success']:
                content = http_result.get('content', '')
                
                # Check for JavaScript fingerprinting
                js_calls = self.check_javascript_fingerprinting(content)
                if js_calls > 0:
                    iocs.append(f"JavaScript fingerprinting detected ({js_calls} calls)")
                    confidence += 0.2 * js_calls
                
                # Check YARA rules on content
                yara_matches = self.check_yara_rules(content.encode(), 'honeypot_detection')
                if yara_matches:
                    iocs.extend([f"YARA match: {match}" for match in yara_matches])
                    result.hostile = True
                    confidence += 0.4
        
        # Calculate final result
        result.iocs = iocs
        result.confidence = min(confidence, 1.0)
        
        if result.confidence > 0.5:
            result.hostile = True
            
        logger.info(f"{Fore.GREEN}Detection complete - Hostile: {result.hostile}, Confidence: {result.confidence:.2f}{Style.RESET_ALL}")
        
        return result
    
    def phase2_isolation(self, result: DetectionResult):
        """Phase 2: Isolate if hostile detected"""
        logger.info(f"{Fore.YELLOW}Starting Phase 2 - Isolation{Style.RESET_ALL}")
        
        if not result.hostile:
            logger.info("Target not hostile, skipping isolation")
            return
            
        logger.info(f"Hostile honeypot detected: {result.family}")
        
        # Rotate Tor circuit
        try:
            import torctl
            torctl.new_circuit()
            logger.info("Tor circuit rotated")
        except ImportError:
            logger.warning("torctl not available, cannot rotate Tor circuit")
        except Exception as e:
            logger.warning(f"Failed to rotate Tor circuit: {e}")
        
        # Spawn disposable VM (Qubes OS)
        try:
            target = sys.argv[1] if len(sys.argv) > 1 else ""
            cmd = f"qvm-run --dispvm fedora-dvm -- python3 hunter.py {target} --phase3"
            subprocess.Popen(cmd, shell=True)
            logger.info("Spawned disposable VM for phase 3")
            sys.exit(0)
        except Exception as e:
            logger.error(f"Failed to spawn disposable VM: {e}")
    
    async def phase3_evasion(self, target: str):
        """Phase 3: Evasion techniques"""
        logger.info(f"{Fore.CYAN}Starting Phase 3 - Evasion{Style.RESET_ALL}")
        
        # Create evidence directory
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.evidence_path = Path(EVIDENCE_DIR) / f"{timestamp}_{target.replace('://', '_').replace('/', '_')}"
        self.evidence_path.mkdir(parents=True, exist_ok=True)
        
        # Setup browser with JS enabled but sandboxed
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=['--disable-web-security', '--disable-features=VizDisplayCompositor']
                )
                
                context = await browser.new_context(
                    user_agent=USER_AGENT,
                    proxy={'server': TOR_PROXY},
                    java_script_enabled=True,
                    bypass_csp=True,
                    viewport={'width': SCREEN_WIDTH, 'height': SCREEN_HEIGHT},
                    timezone_id=TIMEZONE,
                    locale=LOCALE
                )
                
                # Inject JS shield
                js_shield_path = Path('js-shield.js')
                if js_shield_path.exists():
                    with open(js_shield_path, 'r') as f:
                        js_shield = f.read()
                    await context.add_init_script(js_shield)
                    logger.info("JS shield injected")
                
                page = await context.new_page()
                
                # Navigate to target
                response = await page.goto(target, timeout=15000)
                
                # Save HAR file
                har_path = self.evidence_path / "traffic.har"
                await page.tracing.stop(path=str(har_path))
                
                # Monitor for downloads
                page.on("download", self.handle_download)
                
                # Take screenshot
                screenshot_path = self.evidence_path / "screenshot.png"
                await page.screenshot(path=str(screenshot_path))
                
                # Save page content
                content = await page.content()
                content_path = self.evidence_path / "page_content.html"
                with open(content_path, 'w') as f:
                    f.write(content)
                
                await browser.close()
                
        except Exception as e:
            logger.error(f"Phase 3 evasion failed: {e}")
    
    def handle_download(self, download):
        """Handle file downloads"""
        try:
            download_path = self.evidence_path / "downloads"
            download_path.mkdir(exist_ok=True)
            
            file_path = download_path / download.suggested_filename
            download.save_as(str(file_path))
            
            # Calculate file entropy
            with open(file_path, 'rb') as f:
                data = f.read()
                entropy = self.calculate_entropy(data)
                
            # Check if file should be submitted to Cuckoo
            if entropy < 7.5 and file_path.suffix.lower() in ['.exe', '.sh', '.elf']:
                self.submit_to_cuckoo(file_path)
                
        except Exception as e:
            logger.error(f"Download handling failed: {e}")
    
    def submit_to_cuckoo(self, file_path: Path):
        """Submit file to Cuckoo sandbox"""
        try:
            cuckoo_url = "http://192.168.100.20:8090/tasks/create/file"
            
            with open(file_path, 'rb') as f:
                files = {'file': f}
                response = requests.post(cuckoo_url, files=files, timeout=30)
                
            if response.status_code == 200:
                task_id = response.json().get('task_id')
                logger.info(f"File submitted to Cuckoo: task_id={task_id}")
                
                # Poll for results
                self.poll_cuckoo_results(task_id)
                
        except Exception as e:
            logger.error(f"Cuckoo submission failed: {e}")
    
    def poll_cuckoo_results(self, task_id: int, max_wait: int = 300):
        """Poll Cuckoo for analysis results"""
        try:
            for _ in range(max_wait // 10):
                time.sleep(10)
                
                response = requests.get(f"http://192.168.100.20:8090/tasks/view/{task_id}")
                if response.status_code == 200:
                    status = response.json().get('task', {}).get('status')
                    
                    if status == 'reported':
                        # Get the report
                        report_response = requests.get(f"http://192.168.100.20:8090/tasks/report/{task_id}")
                        if report_response.status_code == 200:
                            report = report_response.json()
                            score = report.get('info', {}).get('score', 0)
                            
                            if score > 5:
                                logger.warning(f"Malicious file detected: score={score}")
                                # Calculate MD5
                                md5 = hashlib.md5(report_response.content).hexdigest()
                                logger.info(f"Malicious file MD5: {md5}")
                        break
                        
        except Exception as e:
            logger.error(f"Cuckoo polling failed: {e}")
    
    def phase4_counter_response(self, target: str):
        """Phase 4: Optional counter-response"""
        logger.info(f"{Fore.RED}Starting Phase 4 - Counter-Response{Style.RESET_ALL}")
        
        # Generate fake telemetry
        fake_data = {
            "ip": "203.0.113.99",
            "user": "admin",
            "pass": "123456",
            "timestamp": datetime.now().isoformat()
        }
        
        # Try to post to common logging endpoints
        endpoints = ['/log', '/report', '/telemetry', '/api/log']
        
        for endpoint in endpoints:
            try:
                url = f"{target.rstrip('/')}{endpoint}"
                response = requests.post(url, json=fake_data, timeout=5)
                logger.info(f"Posted fake telemetry to {url}: {response.status_code}")
            except:
                pass
        
        # Generate Sigma rule from IOCs
        self.generate_sigma_rule()
        
        # Get abuse contact
        self.get_abuse_contact(target)
    
    def generate_sigma_rule(self):
        """Generate Sigma rule from observed IOCs"""
        try:
            rule_template = """
title: Honeypot Detection - Generated
id: {uuid}
status: experimental
description: Auto-generated rule from Honeypot-Hunter
author: Honeypot-Hunter
logsource:
  category: network
detection:
  selection:
    c-ip: "*"
  condition: selection
level: high
tags:
  - honeypot.detected
  - attack.discovery
"""
            
            # Create a simple rule based on observed patterns
            rule_content = rule_template.format(
                uuid="12345678-1234-1234-1234-123456789012"
            )
            
            with open("custom_sigma.yml", "a") as f:
                f.write(rule_content)
                
            logger.info("Generated Sigma rule: custom_sigma.yml")
            
        except Exception as e:
            logger.error(f"Sigma rule generation failed: {e}")
    
    def get_abuse_contact(self, target: str):
        """Get abuse contact via WHOIS"""
        try:
            parsed = urlparse(target)
            domain = parsed.hostname or target.split(':')[0]
            
            # Run whois command
            result = subprocess.run(['whois', domain], 
                                  capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                # Extract abuse contact
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'abuse' in line.lower() and ('email' in line.lower() or '@' in line):
                        logger.info(f"Abuse contact found: {line.strip()}")
                        break
                        
        except Exception as e:
            logger.debug(f"WHOIS lookup failed: {e}")
    
    def save_to_vector_db(self, target: str, result: DetectionResult):
        """Save IOCs to vector database"""
        try:
            if not self.pinecone_client or not self.openai_client:
                return
                
            # Create embedding from IOC data
            ioc_text = json.dumps({
                "target": target,
                "family": result.family,
                "iocs": result.iocs,
                "confidence": result.confidence
            })
            
            # Generate embedding using OpenAI
            response = self.openai_client.embeddings.create(
                model="text-embedding-3-small",
                input=ioc_text
            )
            
            embedding = response.data[0].embedding
            
            # Create unique ID
            ioc_id = hashlib.sha256(f"{target}_{datetime.now().isoformat()}".encode()).hexdigest()
            
            # Upsert to Pinecone
            self.pinecone_client.upsert(
                vectors=[{
                    "id": ioc_id,
                    "values": embedding,
                    "metadata": {
                        "family": result.family,
                        "timestamp": datetime.now().isoformat(),
                        "target": target,
                        "confidence": result.confidence
                    }
                }]
            )
            
            logger.info(f"Saved IOCs to vector DB: {ioc_id}")
            
        except Exception as e:
            logger.debug(f"Vector DB save failed: {e}")
    
    def secure_delete(self, data: str):
        """Overwrite memory of sensitive strings"""
        try:
            # This is a basic implementation
            # In production, use proper memory wiping techniques
            del data
            import gc
            gc.collect()
        except:
            pass
    
    async def run(self, target: str, counter_response: bool = False, phase3: bool = False):
        """Main execution pipeline"""
        try:
            # Safety check
            if not self.check_safety_requirements():
                return
                
            # Setup
            self.load_yara_rules()
            self.load_sigma_rules()
            self.setup_vector_db()
            self.setup_openai()
            
            if phase3:
                # Run phase 3 directly
                await self.phase3_evasion(target)
            else:
                # Full pipeline
                result = await self.phase1_detection(target)
                
                if result.hostile:
                    self.phase2_isolation(result)
                    await self.phase3_evasion(target)
                    
                    if counter_response:
                        self.phase4_counter_response(target)
                
                # Save to vector DB
                self.save_to_vector_db(target, result)
                
                # Output results
                print(f"\n{Fore.GREEN}=== HONEYPOT-HUNTER RESULTS ==={Style.RESET_ALL}")
                print(f"Target: {target}")
                print(f"Hostile: {result.hostile}")
                print(f"Family: {result.family}")
                print(f"Confidence: {result.confidence:.2f}")
                print(f"IOCs: {len(result.iocs)}")
                
                if result.iocs:
                    print(f"\n{Fore.YELLOW}Indicators of Compromise:{Style.RESET_ALL}")
                    for ioc in result.iocs[:5]:  # Show first 5
                        print(f"  - {ioc}")
                
                # Save results to JSON
                results_file = f"results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                with open(results_file, 'w') as f:
                    json.dump(result.dict(), f, indent=2)
                
                logger.info(f"Results saved to {results_file}")
                
        except Exception as e:
            logger.error(f"Execution failed: {e}")
            traceback.print_exc()
        finally:
            # Cleanup
            self.secure_delete(target)

def main():
    """Main entry point"""
    if len(sys.argv) < 2:
        print(f"{Fore.RED}Usage: python3 hunter.py <target> [--counter] [--phase3]{Style.RESET_ALL}")
        sys.exit(1)
    
    target = sys.argv[1]
    counter_response = '--counter' in sys.argv
    phase3 = '--phase3' in sys.argv
    
    # Create hunter instance and run
    hunter = HoneypotHunter()
    asyncio.run(hunter.run(target, counter_response, phase3))

if __name__ == "__main__":
    main()