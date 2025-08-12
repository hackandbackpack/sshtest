# Developer Notes - SSHTest

## Architecture Overview

This document provides technical details for developers contributing to or extending SSHTest.

### Core Components

```
sshtest.py
├── Configuration (Constants & Vulnerability Database)
├── SSHAlgorithms (Data Class)
├── VulnerabilityResult (Data Class)  
├── SSHVulnerabilityDetector (Analysis Engine)
├── SSHScanner (Protocol Implementation)
├── PentestReporter (Output Formatting)
└── SSHAuditor (Main Orchestrator)
```

## Code Organization

### Configuration Layer
- **Constants**: SSH protocol constants (packet sizes, message types)
- **Vulnerability Database**: Centralized algorithm classification
- **Algorithm Lists**: Comprehensive algorithm sets for KEX negotiation

### Data Models
- **SSHAlgorithms**: Container for algorithm sets discovered during handshake
- **VulnerabilityResult**: Encapsulates scan results and error states

### Core Logic
- **SSHVulnerabilityDetector**: Vulnerability analysis and classification
- **SSHScanner**: SSH protocol implementation and algorithm enumeration
- **PentestReporter**: Report generation and formatting
- **SSHAuditor**: High-level orchestration and multi-threading

## SSH Protocol Implementation

### Handshake Process

1. **Banner Exchange**
   ```python
   # Read server banner
   banner = sock.recv(1024).decode('utf-8').strip()
   
   # Send client banner  
   sock.send(b'SSH-2.0-SSHAudit\r\n')
   ```

2. **Key Exchange Initiation**
   ```python
   # Send comprehensive algorithm lists
   kex_init_packet = self._build_kex_init_packet()
   sock.send(kex_init_packet)
   ```

3. **Algorithm Enumeration**
   ```python
   # Parse server's algorithm response
   server_kex_packet = self._read_packet(sock)
   algorithms = self._parse_kex_init_packet(server_kex_packet)
   ```

### Packet Format

SSH packets follow RFC 4253 format:
```
uint32    packet_length
byte      padding_length  
byte[n1]  payload
byte[n2]  random padding
byte[m]   mac (optional)
```

Our implementation:
- Validates packet length bounds (1 to 35,000 bytes)
- Handles padding correctly
- Disconnects after algorithm exchange (no encryption setup)

## Vulnerability Detection Engine

### Detection Strategy

The vulnerability detector uses set intersection for efficient algorithm matching:

```python
def _detect_algorithm_vulnerabilities(self, vuln_type: str, algorithms: Set[str], 
                                    vulnerable_set: Set[str]) -> Dict[str, List[str]]:
    found_vulns = list(algorithms.intersection(vulnerable_set))
    return {vuln_type: found_vulns} if found_vulns else {}
```

### Vulnerability Categories

#### 1. CBC Cipher Detection
**Target Algorithms:**
- aes128-cbc, aes192-cbc, aes256-cbc
- 3des-cbc, blowfish-cbc, cast128-cbc, des-cbc

**Security Impact:** Vulnerable to padding oracle attacks, information disclosure

#### 2. Weak MAC Detection
**Target Algorithms:**
- hmac-md5, hmac-sha1 (broken/deprecated hashes)
- hmac-*-96 (truncated MACs)
- umac-64@openssh.com (weak key size)

**Security Impact:** Compromised message authentication, forgery attacks

#### 3. Weak Key Exchange Detection
**Target Algorithms:**
- diffie-hellman-group1-sha1 (1024-bit DH + SHA-1)
- diffie-hellman-group14-sha1 (2048-bit DH + SHA-1)
- diffie-hellman-group-exchange-sha1 (SHA-1 based)

**Security Impact:** Vulnerable to LogJam attacks, weak random number generation

#### 4. Terrapin Attack Detection (CVE-2023-48795)
**Vulnerable Configurations:**
- ChaCha20-Poly1305 cipher
- CBC ciphers + Encrypt-then-MAC algorithms

**Detection Logic:**
```python
# Direct ChaCha20-Poly1305 vulnerability
terrapin_ciphers = all_ciphers.intersection(self.vuln_db['terrapin_ciphers'])

# CBC + EtM combination vulnerability  
cbc_ciphers = all_ciphers.intersection(self.vuln_db['cbc_ciphers'])
etm_macs = all_macs.intersection(self.vuln_db['terrapin_macs'])
if cbc_ciphers and etm_macs:
    # Generate combinations
```

## Error Handling Strategy

### Network-Level Errors
```python
except socket.timeout:
    error_msg = f"Connection timeout after {self.timeout} seconds"
except socket.gaierror as e:
    error_msg = f"DNS resolution failed: {str(e)}"
except ConnectionRefusedError:
    error_msg = "Connection refused"
except OSError as e:
    error_msg = f"Network error: {str(e)}"
```

### Protocol-Level Errors
```python
# Packet validation
if packet_length > SSH_MAX_PACKET_SIZE:
    raise Exception(f"Invalid SSH packet length: {packet_length}")

# Algorithm parsing
if len(packet) < SSH_KEXINIT_HEADER_SIZE:
    raise Exception(f"KEXINIT packet too short: {len(packet)} bytes")
```

### Graceful Degradation
- Invalid hosts continue processing remaining targets
- Network errors don't terminate batch scans
- Malformed SSH responses logged but don't crash scanner

## Performance Optimization

### Concurrent Processing
```python
with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
    future_to_host = {
        executor.submit(self.scanner.scan_host, host, port): host 
        for host in hosts
    }
```

**Tuning Guidelines:**
- **Default Workers**: 50 (balances speed vs resource usage)
- **High-Performance Networks**: Up to 200 workers
- **Constrained Systems**: Reduce to 10-20 workers
- **Very Large Networks**: Consider chunking host lists

### Memory Management
- Streaming file processing (doesn't load entire host list)
- Immediate result processing (no result accumulation)
- Socket cleanup in finally blocks
- Minimal object retention

### Network Efficiency
- Single SSH handshake per host
- Immediate disconnection after algorithm exchange
- Configurable timeouts (default 10 seconds)
- No authentication or encryption overhead

## Adding New Vulnerability Checks

### 1. Update Vulnerability Database
```python
VULNERABILITY_DATABASE = {
    'existing_vulns': {...},
    'new_vulnerability': {
        'algorithm1', 'algorithm2', 'algorithm3'
    }
}
```

### 2. Add Detection Logic
```python
def detect_vulnerabilities(self, algorithms: SSHAlgorithms) -> Dict[str, List[str]]:
    # ... existing checks ...
    
    # Add new vulnerability check
    new_vulns = self._detect_algorithm_vulnerabilities(
        'NEW_VULN_TYPE', algorithm_set, self.vuln_db['new_vulnerability'])
    if new_vulns:
        vulnerabilities.update(new_vulns)
```

### 3. Update Reporter
```python
VULNERABILITY_TITLES = {
    'EXISTING': 'Existing Vulnerability Title',
    'NEW_VULN_TYPE': 'New Vulnerability Description'
}

VULNERABILITY_DESCRIPTIONS = {
    'EXISTING': 'Existing Description',
    'NEW_VULN_TYPE': 'New Vuln Type'
}
```

## Testing Guidelines

### Unit Testing Approach
```python
# Test vulnerability detection
algorithms = SSHAlgorithms(...)
detector = SSHVulnerabilityDetector()
results = detector.detect_vulnerabilities(algorithms)
assert 'CBC_CIPHERS' in results
```

### Integration Testing
```python
# Test against known vulnerable servers
scanner = SSHScanner()
result = scanner.scan_host('vulnerable-test-server.com', 22)
assert result.vulnerabilities['CBC_CIPHERS']
```

### Real-World Validation
- Test against various SSH implementations (OpenSSH, Dropbear, etc.)
- Verify detection accuracy with known vulnerable configurations
- Performance testing with large host lists

## Security Considerations

### Tool Security
- **No Credential Storage**: Algorithm enumeration only
- **Minimal Attack Surface**: Single-purpose tool with limited functionality
- **Safe Defaults**: Conservative timeouts and connection limits
- **Input Validation**: Host file parsing, packet length validation

### Ethical Usage
- Tool designed for authorized security testing only
- Clear documentation about proper usage
- Implements non-intrusive scanning methodology
- Respects rate limiting and timeout configurations

## Code Style Guidelines

### Python Conventions
- PEP 8 compliance
- Type hints for all public interfaces
- Comprehensive docstrings
- Descriptive variable names

### Error Messages
- User-friendly error descriptions
- Technical details in verbose mode
- Actionable guidance where possible
- Consistent formatting across components

### Logging Strategy
```python
# Different log levels for different audiences
self.logger.debug("Technical details for debugging")
self.logger.info("Progress information for users") 
self.logger.warning("Non-fatal issues")
self.logger.error("Serious problems requiring attention")
```

## Extension Points

### Custom Vulnerability Definitions
Create external configuration files:
```json
{
  "custom_vulnerabilities": {
    "weak_ciphers": ["cipher1", "cipher2"],
    "deprecated_macs": ["mac1", "mac2"]
  }
}
```

### Output Format Plugins
```python
class CustomReporter:
    def generate_report(self, results: List[VulnerabilityResult]) -> str:
        # Custom formatting logic
        pass
```

### Protocol Extensions
```python
class SSHv1Scanner(SSHScanner):
    def _enumerate_algorithms(self, host: str, port: int):
        # SSH-1.x protocol implementation
        pass
```

## Deployment Considerations

### Packaging
- Single-file deployment (no external dependencies)
- Embedded vulnerability database
- Cross-platform compatibility (Windows, Linux, macOS)

### Environment Requirements
- Python 3.7+ (for ordered dictionaries)
- Network connectivity to target hosts
- Appropriate firewall rules for outbound SSH connections

### Performance Benchmarks
- **Single Host**: ~1-2 seconds including network latency
- **100 Hosts**: ~5-10 seconds with default threading
- **1000 Hosts**: ~30-60 seconds with optimized settings

## Contributing Guidelines

### Pull Request Process
1. Fork repository and create feature branch
2. Implement changes with comprehensive testing
3. Update documentation (README and DEVELOPER_NOTES)
4. Ensure code style compliance
5. Submit pull request with detailed description

### Issue Reporting
- Provide detailed reproduction steps
- Include verbose output (-v flag)
- Specify target environment details
- Attach sample host files (anonymized)

### Feature Requests
- Explain use case and rationale
- Consider backwards compatibility
- Discuss implementation approach
- Provide examples of expected behavior