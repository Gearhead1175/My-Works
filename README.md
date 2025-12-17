# Forkbomb Database and Scanner Patterns

## Overview
This repository contains a comprehensive database of known forkbomb patterns across different operating systems, shells, and programming languages. These resources are designed to help security scanning tools identify and block malicious code that could cause denial-of-service through process exhaustion.

## Files Included

### 1. `forkbomb_database.json`
A structured JSON database containing:
- **50 unique forkbomb patterns** across 25+ systems and languages
- Detailed descriptions for each pattern
- Multiple variations for each base pattern
- Severity ratings
- System/language classifications

**Systems Covered:**
- **Unix/Linux Shells:** Bash, sh, zsh
- **Windows:** Batch files, PowerShell
- **Programming Languages:** Python, C/C++, Java, Perl, Ruby, PHP, JavaScript/Node.js, Go, Rust, Haskell, Lua, R, Scala, Kotlin, Swift, Objective-C
- **Assembly:** x86, x86-64
- **Infrastructure:** Docker, Kubernetes, Makefile, Cron, Systemd
- **Databases:** PostgreSQL (recursive queries)
- **Utilities:** Awk, Sed

### 2. `forkbomb_scanner_patterns.txt`
Ready-to-use regex patterns for scanner integration:
- Over 100 detection patterns
- Organized by system/language
- Includes obfuscated variants (base64, hex-encoded)
- Generic dangerous patterns for catching new variants
- Compatible with grep, security scanners, and custom tools

## Usage

### For Security Scanners
Integrate the patterns into your scanning tool:

```bash
# Example: Scan a file for forkbomb patterns
grep -f forkbomb_scanner_patterns.txt suspicious_file.sh

# Example: Scan entire directory
find /path/to/scan -type f -exec grep -l -f forkbomb_scanner_patterns.txt {} \;
```

### For Custom Tools
Load the JSON database programmatically:

```python
import json

with open('forkbomb_database.json', 'r') as f:
    forkbombs = json.load(f)

# Access patterns
for bomb in forkbombs['forkbombs']:
    print(f"{bomb['system']}: {bomb['pattern']}")
```

```javascript
const fs = require('fs');
const data = JSON.parse(fs.readFileSync('forkbomb_database.json', 'utf8'));

// Access patterns
data.forkbombs.forEach(bomb => {
    console.log(`${bomb.system}: ${bomb.pattern}`);
});
```

## Pattern Categories

### Critical Severity Patterns
Most patterns are marked as **critical** because they can immediately cause system instability:
- Process table exhaustion
- Memory exhaustion
- System unresponsiveness
- Kernel panic (in extreme cases)

### Detection Keywords
The database includes common keywords found in forkbombs:
- `fork()`, `os.fork`, `pcntl_fork`
- `Runtime.getRuntime().exec`
- `child_process.fork`
- `ProcessBuilder`
- `Start-Process`
- And many more...

## Common Forkbomb Patterns

### 1. Classic Bash Forkbomb
```bash
:(){ :|:& };:
```
Defines a function `:` that calls itself twice (piped and backgrounded), then executes it.

### 2. Windows Batch Forkbomb
```batch
%0|%0
```
Pipes the batch file to itself infinitely.

### 3. Python Forkbomb
```python
import os
while True: os.fork()
```
Continuously forks new processes until system resources are exhausted.

### 4. C Forkbomb
```c
#include <unistd.h>
int main(){while(1)fork();}
```
Infinite loop calling fork() system call.

### 5. Node.js Forkbomb
```javascript
require('child_process').fork(__filename)
```
Forks the current script infinitely.

## Obfuscation Techniques

Attackers may obfuscate forkbombs using:
- **Base64 encoding:** `eval "$(echo 'Oigpeyg6fDomIH07Ogo=' | base64 -d)"`
- **Hex encoding:** `$(echo -e '\x3a\x28\x29\x7b\x20\x3a\x7c\x3a\x26\x20\x7d\x3b\x3a')`
- **Variable substitution:** Using environment variables to construct commands
- **Unicode tricks:** Using lookalike characters
- **Whitespace variations:** Adding/removing spaces to evade simple pattern matching

## Scanner Implementation Recommendations

### 1. Multi-Layer Detection
- **Pattern matching:** Use regex patterns from this database
- **Behavioral analysis:** Detect suspicious loops with process creation
- **Heuristic analysis:** Flag files with multiple fork/exec calls
- **Sandbox testing:** Execute suspicious code in isolated environment

### 2. False Positive Mitigation
Some legitimate code may trigger patterns:
- Daemon processes that fork once
- Proper multiprocessing implementations with limits
- Test suites that spawn processes

**Recommendations:**
- Check for resource limits (ulimit, setrlimit)
- Look for proper error handling
- Verify bounded loops vs infinite loops
- Context-aware scanning (comments, function names)

### 3. Performance Optimization
- Use compiled regex patterns
- Implement early exit on first match
- Scan in parallel for large codebases
- Cache scan results

## Integration Examples

### Example 1: Python Scanner
```python
import re
import json

class ForkbombScanner:
    def __init__(self, patterns_file):
        with open(patterns_file, 'r') as f:
            data = json.load(f)
        self.patterns = [re.compile(bomb['pattern']) 
                        for bomb in data['forkbombs']]
    
    def scan_file(self, filepath):
        with open(filepath, 'r') as f:
            content = f.read()
        
        for pattern in self.patterns:
            if pattern.search(content):
                return True, "Forkbomb detected!"
        return False, "Clean"

scanner = ForkbombScanner('forkbomb_database.json')
is_malicious, message = scanner.scan_file('suspicious.sh')
```

### Example 2: Bash Scanner Script
```bash
#!/bin/bash

PATTERNS_FILE="forkbomb_scanner_patterns.txt"
TARGET_FILE="$1"

if grep -q -f "$PATTERNS_FILE" "$TARGET_FILE"; then
    echo "WARNING: Potential forkbomb detected in $TARGET_FILE"
    exit 1
else
    echo "File appears clean"
    exit 0
fi
```

### Example 3: Node.js Scanner
```javascript
const fs = require('fs');

class ForkbombScanner {
    constructor(dbPath) {
        const data = JSON.parse(fs.readFileSync(dbPath, 'utf8'));
        this.patterns = data.forkbombs.map(bomb => 
            new RegExp(bomb.pattern.replace(/\n/g, '\\n'))
        );
    }
    
    scanFile(filepath) {
        const content = fs.readFileSync(filepath, 'utf8');
        for (const pattern of this.patterns) {
            if (pattern.test(content)) {
                return { malicious: true, message: 'Forkbomb detected!' };
            }
        }
        return { malicious: false, message: 'Clean' };
    }
}

const scanner = new ForkbombScanner('forkbomb_database.json');
const result = scanner.scanFile('suspicious.js');
console.log(result);
```

## System Protection

Beyond scanning, implement system-level protections:

### 1. Resource Limits (ulimit)
```bash
# Limit max processes per user
ulimit -u 1000

# In /etc/security/limits.conf
* hard nproc 1000
* soft nproc 800
```

### 2. Cgroups (Linux)
```bash
# Limit PIDs in a cgroup
echo 100 > /sys/fs/cgroup/pids/user.slice/pids.max
```

### 3. Systemd Limits
```ini
[Service]
TasksMax=100
```

### 4. PAM Limits
```
# /etc/security/limits.d/90-nproc.conf
* soft nproc 1024
* hard nproc 2048
```

## Testing (Use with Extreme Caution!)

**WARNING:** Never test forkbombs on production systems or systems without proper resource limits!

### Safe Testing Environment
1. Use a virtual machine with snapshots
2. Set strict resource limits before testing
3. Have a way to force-reboot the system
4. Test one pattern at a time

### Setting Safe Limits
```bash
# Before testing, set very low limits
ulimit -u 50
ulimit -t 5  # CPU time limit

# Test in a subshell that will be killed
(ulimit -u 10; ./test_forkbomb.sh) &
sleep 2
killall -9 test_forkbomb.sh
```

## Contributing

To add new forkbomb patterns:
1. Add entry to `forkbomb_database.json` with proper structure
2. Add corresponding regex pattern to `forkbomb_scanner_patterns.txt`
3. Include system/language, description, and variations
4. Test pattern for false positives

## License

This database is provided for security research and defensive purposes only. Use responsibly and ethically.

## Disclaimer

**IMPORTANT:** This information is provided for educational and defensive security purposes only. Creating, distributing, or executing forkbombs on systems you don't own or without explicit permission is illegal and unethical. The authors are not responsible for any misuse of this information.

## References

- MITRE ATT&CK: T1499.004 (Endpoint Denial of Service: Resource Exhaustion)
- CWE-400: Uncontrolled Resource Consumption
- CWE-834: Excessive Iteration

## Version History

- **v1.0** (2025-12-17): Initial release with 50 patterns across 25+ systems
