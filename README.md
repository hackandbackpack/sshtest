# SSHTest - SSH Security Auditor

A focused SSH security auditing tool designed specifically for penetration testing workflows. This tool identifies critical SSH vulnerabilities and provides clean, report-ready output that can be directly copied into penetration testing reports.

## Features

- **Targeted Vulnerability Detection**: Focuses on the most critical SSH security issues
- **Penetration Test Friendly**: Output formatted for easy integration into security reports
- **Multi-Host Scanning**: Scan single hosts or batch process from files
- **Fast Concurrent Processing**: Efficient scanning with configurable threading
- **Production Ready**: Comprehensive error handling and robust SSH protocol implementation

## Detected Vulnerabilities

The tool identifies four critical SSH security issues:

1. **SSH Server CBC Mode Ciphers Enabled** - Detects vulnerable cipher block chaining modes
2. **SSH Server Weak MAC Algorithms in Use** - Identifies deprecated message authentication codes
3. **SSH Server Weak Key Exchange Algorithms** - Finds insecure key exchange methods
4. **SSH Server Vulnerable to Terrapin Attacks** (CVE-2023-48795) - Detects prefix truncation vulnerabilities

## Installation

### Requirements
- Python 3.7 or higher
- No external dependencies (uses only Python standard library)

### Quick Start
```bash
# Clone or download the script
wget https://raw.githubusercontent.com/your-repo/sshtest/main/sshtest.py

# Make executable (Linux/macOS)
chmod +x sshtest.py

# Run directly
python sshtest.py --help
```

## Usage

### Single Host Scanning
```bash
# Basic scan
python sshtest.py -H target.example.com

# Custom port
python sshtest.py -H target.example.com -p 2222

# Verbose output
python sshtest.py -H target.example.com -v
```

### Multi-Host Scanning
```bash
# Scan hosts from file
python sshtest.py -f hosts.txt

# Custom settings for batch scanning
python sshtest.py -f hosts.txt -p 2222 -t 30 -w 100
```

### Host File Format
Create a text file with one hostname or IP address per line:
```
192.168.1.100
ssh.example.com
10.0.0.50
target.domain.com
```

## Command Line Options

```
-H, --host          Single host to scan
-f, --file          File containing list of hosts to scan
-p, --port          SSH port (default: 22)
-t, --timeout       Connection timeout in seconds (default: 10)
-w, --workers       Maximum concurrent workers for file scanning (default: 50)
-v, --verbose       Enable verbose output
```

## Example Output

The tool generates clean, copy-paste ready output for penetration testing reports:

```
================================================================================
SSH PENETRATION TESTING AUDIT REPORT
================================================================================
SSH Server Weak Key Exchange Algorithms
Host Affected - target1.example.com:22 - Weak Key Exchange
Host Affected - target2.example.com:2222 - Weak Key Exchange

SSH Server Vulnerable to Terrapin Attacks
Host Affected - target1.example.com:22 - Terrapin Vulnerability

SSH Server Weak MAC Algorithms in Use
Host Affected - target3.example.com:22 - Weak MAC Algos

Scan Errors
Host Failed - unreachable.example.com:22 - Connection timeout after 10 seconds
```

## Practical Examples

### Penetration Testing Workflow
```bash
# 1. Discover SSH services
nmap -p 22 192.168.1.0/24 --open | grep -E "Nmap scan report|22/tcp" > discovered_ssh.txt

# 2. Extract IP addresses (modify as needed for your format)
grep "Nmap scan report" discovered_ssh.txt | awk '{print $5}' > ssh_hosts.txt

# 3. Run SSH audit
python sshtest.py -f ssh_hosts.txt > ssh_vulnerabilities.txt

# 4. Copy results directly into your penetration test report
cat ssh_vulnerabilities.txt
```

### Custom Port Scanning
```bash
# Scan non-standard SSH ports
python sshtest.py -f hosts.txt -p 2222
```

### High-Performance Scanning
```bash
# Increase concurrent workers for large networks
python sshtest.py -f large_host_list.txt -w 200 -t 5
```

## Integration with Other Tools

### Nmap Integration
```bash
# Discover SSH services and audit in one workflow
nmap -p 22,2222 --open target_network | \
grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" | \
sort -u > ssh_targets.txt && \
python sshtest.py -f ssh_targets.txt
```

### Masscan Integration
```bash
# Fast port discovery followed by vulnerability assessment
masscan -p 22 192.168.0.0/16 --rate 1000 | \
awk '{print $6}' > mass_ssh_hosts.txt && \
python sshtest.py -f mass_ssh_hosts.txt
```

## Vulnerability Details

### CBC Mode Ciphers
Cipher Block Chaining (CBC) mode ciphers are vulnerable to various attacks including:
- Padding oracle attacks
- Information disclosure through ciphertext manipulation
- **Detected Algorithms**: aes128-cbc, aes192-cbc, aes256-cbc, 3des-cbc, blowfish-cbc

### Weak MAC Algorithms  
Message Authentication Code algorithms with known cryptographic weaknesses:
- MD5-based MACs (broken cryptographic hash)
- SHA-1 based MACs (deprecated)
- Truncated MACs (reduced security strength)
- **Detected Algorithms**: hmac-md5, hmac-sha1, hmac-*-96, umac-64

### Weak Key Exchange
Key exchange algorithms vulnerable to various attacks:
- Small subgroup attacks
- Weak random number generation
- Deprecated cryptographic primitives
- **Detected Algorithms**: diffie-hellman-group1-sha1, diffie-hellman-group14-sha1

### Terrapin Attack (CVE-2023-48795)
A prefix truncation attack against SSH protocol implementations:
- Affects ChaCha20-Poly1305 cipher
- Impacts CBC ciphers with Encrypt-then-MAC algorithms
- Allows message truncation without MAC verification failure

## Performance Considerations

- **Default Threading**: 50 concurrent connections balances speed and resource usage
- **Timeout Settings**: 10-second default timeout works for most networks
- **Memory Usage**: Minimal memory footprint, suitable for large host lists
- **Network Impact**: Lightweight SSH handshake with immediate disconnect

## Troubleshooting

### Common Issues

**Connection Timeouts**
```bash
# Increase timeout for slow networks
python sshtest.py -H target.com -t 30
```

**Too Many Open Files**
```bash
# Reduce concurrent workers on systems with low file descriptor limits
python sshtest.py -f hosts.txt -w 20
```

**DNS Resolution Failures**
- Ensure proper DNS configuration
- Consider using IP addresses instead of hostnames for internal networks

**No Vulnerabilities Found**
- Target may have a secure SSH configuration
- Verify SSH service is running and accessible
- Use verbose mode (-v) to see detailed scan information

## Contributing

We welcome contributions! Please see [DEVELOPER_NOTES.md](DEVELOPER_NOTES.md) for technical documentation and development guidelines.

## License

MIT License - See LICENSE file for details.

## Disclaimer

This tool is intended for legitimate security testing purposes only. Users are responsible for ensuring they have proper authorization before scanning any systems. The authors are not responsible for any misuse of this tool.

## Support

For bugs, feature requests, or questions:
- Open an issue on GitHub
- Review the troubleshooting section above
- Check verbose output for detailed error information