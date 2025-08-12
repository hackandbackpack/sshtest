#!/usr/bin/env python3
"""
SSHTest - SSH Security Auditor
A focused SSH security auditing tool designed for penetration testing workflows.

Detects specific SSH vulnerabilities:
- CBC Mode Ciphers
- Weak MAC Algorithms  
- Weak Key Exchange Algorithms
- Terrapin Attack Vulnerability

Author: Security Research Team
License: MIT
"""

import socket
import struct
import sys
import argparse
import logging
from typing import List, Dict, Set, Tuple, Optional
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor, as_completed

# SSH Protocol Constants
SSH_MSG_KEXINIT = 20
SSH_MAX_PACKET_SIZE = 35000
SSH_KEXINIT_COOKIE_SIZE = 16
SSH_KEXINIT_HEADER_SIZE = 17  # msg_type + cookie

# Vulnerability Database - Centralized algorithm classification
VULNERABILITY_DATABASE = {
    'cbc_ciphers': {
        'aes128-cbc', 'aes192-cbc', 'aes256-cbc', '3des-cbc',
        'blowfish-cbc', 'cast128-cbc', 'des-cbc'
    },
    'terrapin_ciphers': {
        'chacha20-poly1305@openssh.com'
    },
    'weak_macs': {
        'hmac-md5', 'hmac-md5-96', 'hmac-sha1', 'hmac-sha1-96',
        'umac-64@openssh.com', 'hmac-ripemd160', 'hmac-ripemd160@openssh.com'
    },
    'terrapin_macs': {
        'hmac-sha1-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com',
        'hmac-sha2-512-etm@openssh.com', 'hmac-md5-etm@openssh.com',
        'hmac-md5-96-etm@openssh.com', 'hmac-sha1-96-etm@openssh.com',
        'hmac-ripemd160-etm@openssh.com'
    },
    'weak_kex': {
        'diffie-hellman-group1-sha1', 'diffie-hellman-group-exchange-sha1',
        'diffie-hellman-group14-sha1', 'diffie-hellman-group-exchange-sha256',
        'rsa1024-sha1', 'rsa2048-sha256'
    }
}

# Algorithm lists for KEX negotiation
KEX_ALGORITHMS = [
    'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384',
    'ecdh-sha2-nistp521', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512',
    'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1', 'diffie-hellman-group1-sha1',
    'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group-exchange-sha1'
]

HOST_KEY_ALGORITHMS = [
    'rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ecdsa-sha2-nistp256',
    'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-ed25519'
]

ENCRYPTION_ALGORITHMS = [
    'chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com', 'aes128-gcm@openssh.com',
    'aes256-ctr', 'aes192-ctr', 'aes128-ctr', 'aes256-cbc', 'aes192-cbc', 'aes128-cbc',
    '3des-cbc', 'blowfish-cbc', 'cast128-cbc'
]

MAC_ALGORITHMS = [
    'umac-128-etm@openssh.com', 'hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com',
    'hmac-sha1-etm@openssh.com', 'umac-64-etm@openssh.com', 'hmac-md5-etm@openssh.com',
    'umac-128@openssh.com', 'hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha1',
    'umac-64@openssh.com', 'hmac-md5', 'hmac-sha1-96', 'hmac-md5-96'
]

COMPRESSION_ALGORITHMS = ['none', 'zlib@openssh.com']


@dataclass
class SSHAlgorithms:
    """Container for SSH algorithm sets discovered during handshake"""
    kex_algorithms: List[str]
    server_host_key_algorithms: List[str]
    encryption_algorithms_client_to_server: List[str]
    encryption_algorithms_server_to_client: List[str]
    mac_algorithms_client_to_server: List[str]
    mac_algorithms_server_to_client: List[str]
    compression_algorithms_client_to_server: List[str]
    compression_algorithms_server_to_client: List[str]


@dataclass
class VulnerabilityResult:
    """Container for vulnerability detection results"""
    host: str
    port: int
    vulnerabilities: Dict[str, List[str]]
    error: Optional[str] = None


class SSHVulnerabilityDetector:
    """Core vulnerability detection logic for SSH security issues"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.vuln_db = VULNERABILITY_DATABASE
    
    def detect_vulnerabilities(self, algorithms: SSHAlgorithms) -> Dict[str, List[str]]:
        """
        Analyze SSH algorithms and detect vulnerabilities
        
        Returns:
            Dict mapping vulnerability types to lists of vulnerable algorithms
        """
        vulnerabilities = {}
        
        # Get all algorithm sets for analysis
        all_ciphers = self._get_all_algorithms(algorithms.encryption_algorithms_client_to_server,
                                             algorithms.encryption_algorithms_server_to_client)
        all_macs = self._get_all_algorithms(algorithms.mac_algorithms_client_to_server,
                                          algorithms.mac_algorithms_server_to_client)
        all_kex = set(algorithms.kex_algorithms)
        
        # Detect vulnerabilities using common pattern
        vulnerabilities.update(self._detect_algorithm_vulnerabilities(
            'CBC_CIPHERS', all_ciphers, self.vuln_db['cbc_ciphers']))
        vulnerabilities.update(self._detect_algorithm_vulnerabilities(
            'WEAK_MACS', all_macs, self.vuln_db['weak_macs']))
        vulnerabilities.update(self._detect_algorithm_vulnerabilities(
            'WEAK_KEX', all_kex, self.vuln_db['weak_kex']))
        
        # Terrapin vulnerability requires special handling
        terrapin_vulns = self._detect_terrapin_vulnerability(all_ciphers, all_macs)
        if terrapin_vulns:
            vulnerabilities['TERRAPIN'] = terrapin_vulns
            
        return vulnerabilities
    
    def _get_all_algorithms(self, client_algorithms: List[str], server_algorithms: List[str]) -> Set[str]:
        """Combine client and server algorithm lists"""
        return set(client_algorithms + server_algorithms)
    
    def _detect_algorithm_vulnerabilities(self, vuln_type: str, algorithms: Set[str], 
                                        vulnerable_set: Set[str]) -> Dict[str, List[str]]:
        """Generic vulnerability detection for algorithm sets"""
        found_vulns = list(algorithms.intersection(vulnerable_set))
        return {vuln_type: found_vulns} if found_vulns else {}
    
    def _detect_terrapin_vulnerability(self, all_ciphers: Set[str], all_macs: Set[str]) -> List[str]:
        """Detect Terrapin attack vulnerability (CVE-2023-48795)"""
        vulnerabilities = []
        
        # Check for ChaCha20-Poly1305 cipher
        terrapin_ciphers = all_ciphers.intersection(self.vuln_db['terrapin_ciphers'])
        vulnerabilities.extend(terrapin_ciphers)
        
        # Check for CBC ciphers with EtM MACs
        cbc_ciphers = all_ciphers.intersection(self.vuln_db['cbc_ciphers'])
        etm_macs = all_macs.intersection(self.vuln_db['terrapin_macs'])
        
        if cbc_ciphers and etm_macs:
            vulnerabilities.extend([f"{cipher}+{mac}" for cipher in cbc_ciphers for mac in etm_macs])
        
        return vulnerabilities


class SSHScanner:
    """SSH connection handler and algorithm enumerator"""
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.logger = logging.getLogger(__name__)
    
    def scan_host(self, host: str, port: int = 22) -> VulnerabilityResult:
        """
        Scan a single SSH host and detect vulnerabilities
        
        Args:
            host: Target hostname or IP address
            port: SSH port (default 22)
            
        Returns:
            VulnerabilityResult containing detected vulnerabilities
        """
        try:
            algorithms = self._enumerate_algorithms(host, port)
            detector = SSHVulnerabilityDetector()
            vulnerabilities = detector.detect_vulnerabilities(algorithms)
            
            return VulnerabilityResult(
                host=host,
                port=port,
                vulnerabilities=vulnerabilities
            )
            
        except socket.timeout:
            error_msg = f"Connection timeout after {self.timeout} seconds"
            self.logger.warning(f"{host}:{port} - {error_msg}")
            return VulnerabilityResult(host=host, port=port, vulnerabilities={}, error=error_msg)
        
        except socket.gaierror as e:
            error_msg = f"DNS resolution failed: {str(e)}"
            self.logger.warning(f"{host}:{port} - {error_msg}")
            return VulnerabilityResult(host=host, port=port, vulnerabilities={}, error=error_msg)
        
        except ConnectionRefusedError:
            error_msg = "Connection refused"
            self.logger.warning(f"{host}:{port} - {error_msg}")
            return VulnerabilityResult(host=host, port=port, vulnerabilities={}, error=error_msg)
        
        except OSError as e:
            error_msg = f"Network error: {str(e)}"
            self.logger.warning(f"{host}:{port} - {error_msg}")
            return VulnerabilityResult(host=host, port=port, vulnerabilities={}, error=error_msg)
        
        except Exception as e:
            error_msg = f"Scan error: {str(e)}"
            self.logger.error(f"{host}:{port} - {error_msg}")
            return VulnerabilityResult(host=host, port=port, vulnerabilities={}, error=error_msg)
    
    def _enumerate_algorithms(self, host: str, port: int) -> SSHAlgorithms:
        """
        Connect to SSH server and enumerate supported algorithms
        
        Args:
            host: Target hostname or IP address
            port: SSH port
            
        Returns:
            SSHAlgorithms object containing all discovered algorithms
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        
        try:
            # Connect to host
            sock.connect((host, port))
            
            # Read SSH banner
            banner = sock.recv(1024).decode('utf-8').strip()
            self.logger.debug(f"SSH Banner: {banner}")
            
            # Send our SSH version
            sock.send(b'SSH-2.0-SSHAudit\r\n')
            
            # Send Key Exchange Init packet
            kex_init_packet = self._build_kex_init_packet()
            sock.send(kex_init_packet)
            
            # Read server's Key Exchange Init packet
            server_kex_packet = self._read_packet(sock)
            algorithms = self._parse_kex_init_packet(server_kex_packet)
            
            return algorithms
            
        finally:
            sock.close()
    
    def _build_kex_init_packet(self) -> bytes:
        """Build SSH Key Exchange Init packet"""
        # Build name lists using centralized algorithm definitions
        name_lists = [
            ','.join(KEX_ALGORITHMS),
            ','.join(HOST_KEY_ALGORITHMS),
            ','.join(ENCRYPTION_ALGORITHMS),
            ','.join(ENCRYPTION_ALGORITHMS),
            ','.join(MAC_ALGORITHMS),
            ','.join(MAC_ALGORITHMS),
            ','.join(COMPRESSION_ALGORITHMS),
            ','.join(COMPRESSION_ALGORITHMS),
            '',  # Languages client to server
            ''   # Languages server to client
        ]
        
        # Build packet payload
        payload = self._build_kex_payload(name_lists)
        
        # Build complete packet with length prefix
        packet = bytearray()
        packet.extend(struct.pack('>I', len(payload)))
        packet.extend(payload)
        
        return bytes(packet)
    
    def _build_kex_payload(self, name_lists: List[str]) -> bytearray:
        """Build KEX packet payload with header and name lists"""
        payload = bytearray()
        payload.append(SSH_MSG_KEXINIT)
        payload.extend(b'\x00' * SSH_KEXINIT_COOKIE_SIZE)  # Random cookie
        
        # Add name lists
        for name_list in name_lists:
            name_list_bytes = name_list.encode('utf-8')
            payload.extend(struct.pack('>I', len(name_list_bytes)))
            payload.extend(name_list_bytes)
        
        payload.append(0)  # First kex packet follows
        payload.extend(b'\x00' * 4)  # Reserved
        
        return payload
    
    def _read_packet(self, sock: socket.socket) -> bytes:
        """Read an SSH packet from socket"""
        # Read packet length
        length_bytes = self._recv_exact(sock, 4)
        packet_length = struct.unpack('>I', length_bytes)[0]
        
        # SSH packet length validation
        if packet_length < 1 or packet_length > SSH_MAX_PACKET_SIZE:
            raise Exception(f"Invalid SSH packet length: {packet_length}")
        
        # Read packet payload (length includes padding length byte)
        payload = self._recv_exact(sock, packet_length)
        
        # Extract padding length and actual payload
        padding_length = payload[0]
        if padding_length >= packet_length:
            raise Exception("Invalid padding length in SSH packet")
        
        # Return payload without padding
        actual_payload_length = packet_length - padding_length - 1
        return payload[1:1+actual_payload_length]
    
    def _recv_exact(self, sock: socket.socket, num_bytes: int) -> bytes:
        """Receive exactly num_bytes from socket"""
        data = b''
        while len(data) < num_bytes:
            chunk = sock.recv(num_bytes - len(data))
            if not chunk:
                raise Exception("Connection closed while reading data")
            data += chunk
        return data
    
    def _parse_kex_init_packet(self, packet: bytes) -> SSHAlgorithms:
        """Parse SSH Key Exchange Init packet and extract algorithm lists"""
        if len(packet) < SSH_KEXINIT_HEADER_SIZE:
            raise Exception(f"KEXINIT packet too short: {len(packet)} bytes")
        
        # Verify message type
        if packet[0] != SSH_MSG_KEXINIT:
            raise Exception(f"Not a KEXINIT packet: message type {packet[0]}")
        
        # Skip message type and random cookie
        offset = SSH_KEXINIT_HEADER_SIZE
        
        # Parse algorithm name lists
        algorithm_lists = []
        list_names = [
            "kex_algorithms", "server_host_key_algorithms",
            "encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client",
            "mac_algorithms_client_to_server", "mac_algorithms_server_to_client", 
            "compression_algorithms_client_to_server", "compression_algorithms_server_to_client",
            "languages_client_to_server", "languages_server_to_client"
        ]
        
        for i, list_name in enumerate(list_names):
            if offset + 4 > len(packet):
                raise Exception(f"Truncated KEXINIT packet at {list_name}: offset {offset}, packet length {len(packet)}")
            
            name_list_length = struct.unpack('>I', packet[offset:offset+4])[0]
            offset += 4
            
            # Validate name list length
            if name_list_length > 32768:  # Reasonable limit
                raise Exception(f"Excessive name list length for {list_name}: {name_list_length}")
            
            if offset + name_list_length > len(packet):
                raise Exception(f"Truncated KEXINIT packet at {list_name}: need {name_list_length} bytes, have {len(packet) - offset}")
            
            # Extract and parse name list
            try:
                name_list = packet[offset:offset+name_list_length].decode('utf-8', errors='ignore')
                algorithms = [alg.strip() for alg in name_list.split(',') if alg.strip()]
            except UnicodeDecodeError:
                self.logger.warning(f"Unicode decode error in {list_name}, using raw bytes")
                algorithms = []
            
            algorithm_lists.append(algorithms)
            offset += name_list_length
        
        # Ensure we have all required lists
        while len(algorithm_lists) < 10:
            algorithm_lists.append([])
        
        return SSHAlgorithms(
            kex_algorithms=algorithm_lists[0],
            server_host_key_algorithms=algorithm_lists[1],
            encryption_algorithms_client_to_server=algorithm_lists[2],
            encryption_algorithms_server_to_client=algorithm_lists[3],
            mac_algorithms_client_to_server=algorithm_lists[4],
            mac_algorithms_server_to_client=algorithm_lists[5],
            compression_algorithms_client_to_server=algorithm_lists[6],
            compression_algorithms_server_to_client=algorithm_lists[7]
        )


class PentestReporter:
    """Generate penetration test formatted vulnerability reports"""
    
    VULNERABILITY_TITLES = {
        'CBC_CIPHERS': 'SSH Server CBC Mode Ciphers Enabled',
        'WEAK_MACS': 'SSH Server Weak MAC Algorithms in Use',
        'WEAK_KEX': 'SSH Server Weak Key Exchange Algorithms',
        'TERRAPIN': 'SSH Server Vulnerable to Terrapin Attacks'
    }
    
    VULNERABILITY_DESCRIPTIONS = {
        'CBC_CIPHERS': 'Weak Ciphers',
        'WEAK_MACS': 'Weak MAC Algos', 
        'WEAK_KEX': 'Weak Key Exchange',
        'TERRAPIN': 'Terrapin Vulnerability'
    }
    
    def __init__(self):
        self.results = []
    
    def add_result(self, result: VulnerabilityResult):
        """Add a scan result to the report"""
        self.results.append(result)
    
    def generate_report(self) -> str:
        """Generate penetration test formatted report"""
        if not self.results:
            return "No scan results to report."
        
        # Group results by vulnerability type
        vulnerability_groups = {}
        
        for result in self.results:
            if result.error:
                continue
                
            for vuln_type, algorithms in result.vulnerabilities.items():
                if vuln_type not in vulnerability_groups:
                    vulnerability_groups[vuln_type] = []
                
                vulnerability_groups[vuln_type].append({
                    'host': result.host,
                    'port': result.port,
                    'algorithms': algorithms
                })
        
        # Generate report sections
        report_sections = []
        
        for vuln_type, hosts in vulnerability_groups.items():
            if not hosts:
                continue
                
            title = self.VULNERABILITY_TITLES.get(vuln_type, vuln_type)
            description = self.VULNERABILITY_DESCRIPTIONS.get(vuln_type, vuln_type)
            
            section = [title]
            
            for host_info in hosts:
                host_line = f"Host Affected - {host_info['host']}:{host_info['port']} - {description}"
                section.append(host_line)
            
            report_sections.append('\n'.join(section))
        
        # Add error summary
        error_hosts = [result for result in self.results if result.error]
        if error_hosts:
            error_section = ["Scan Errors"]
            for result in error_hosts:
                error_section.append(f"Host Failed - {result.host}:{result.port} - {result.error}")
            report_sections.append('\n'.join(error_section))
        
        return '\n\n'.join(report_sections)


class SSHAuditor:
    """Main SSH auditing orchestrator"""
    
    def __init__(self, timeout: int = 10, max_workers: int = 50):
        self.scanner = SSHScanner(timeout=timeout)
        self.reporter = PentestReporter()
        self.max_workers = max_workers
        self.logger = logging.getLogger(__name__)
    
    def audit_single_host(self, host: str, port: int = 22):
        """Audit a single SSH host"""
        self.logger.info(f"Scanning {host}:{port}")
        result = self.scanner.scan_host(host, port)
        self.reporter.add_result(result)
    
    def audit_hosts_from_file(self, filepath: str, port: int = 22):
        """Audit multiple hosts from a file"""
        try:
            with open(filepath, 'r') as f:
                hosts = [line.strip() for line in f if line.strip()]
            
            self.logger.info(f"Scanning {len(hosts)} hosts from {filepath}")
            
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                # Submit all scan tasks
                future_to_host = {
                    executor.submit(self.scanner.scan_host, host, port): host 
                    for host in hosts
                }
                
                # Collect results as they complete
                for future in as_completed(future_to_host):
                    result = future.result()
                    self.reporter.add_result(result)
                    
                    host = future_to_host[future]
                    if result.error:
                        self.logger.warning(f"Failed to scan {host}: {result.error}")
                    else:
                        vuln_count = sum(len(algs) for algs in result.vulnerabilities.values())
                        self.logger.info(f"Completed {host} - {vuln_count} vulnerabilities found")
        
        except FileNotFoundError:
            self.logger.error(f"Host file not found: {filepath}")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Error reading host file: {e}")
            sys.exit(1)
    
    def generate_report(self) -> str:
        """Generate final penetration test report"""
        return self.reporter.generate_report()


def setup_logging(verbose: bool = False):
    """Configure logging for the application"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='SSHTest - SSH Security Auditor: Detect CBC ciphers, weak MACs, weak key exchange, and Terrapin vulnerabilities',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s -H 192.168.1.100                    # Scan single host
  %(prog)s -H 192.168.1.100 -p 2222            # Scan with custom port
  %(prog)s -f hosts.txt                        # Scan hosts from file
  %(prog)s -f hosts.txt -p 2222 -t 30          # Custom port and timeout
        '''
    )
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-H', '--host', help='Single host to scan')
    group.add_argument('-f', '--file', help='File containing list of hosts to scan')
    
    parser.add_argument('-p', '--port', type=int, default=22, help='SSH port (default: 22)')
    parser.add_argument('-t', '--timeout', type=int, default=10, help='Connection timeout in seconds (default: 10)')
    parser.add_argument('-w', '--workers', type=int, default=50, help='Maximum concurrent workers for file scanning (default: 50)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.verbose)
    
    # Create auditor
    auditor = SSHAuditor(timeout=args.timeout, max_workers=args.workers)
    
    try:
        # Perform audit
        if args.host:
            auditor.audit_single_host(args.host, args.port)
        else:
            auditor.audit_hosts_from_file(args.file, args.port)
        
        # Generate and display report
        report = auditor.generate_report()
        print("\n" + "="*80)
        print("SSHTEST SECURITY AUDIT REPORT")
        print("="*80)
        print(report)
        
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        sys.exit(1)
    except Exception as e:
        logging.error(f"Unexpected error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()