# Security Audit Toolkit

A ZeroCourse capstone project for Quarter 12: Security, Graphics, and Ethics.

## What You'll Build

Build a comprehensive security audit toolkit that analyzes web applications for vulnerabilities, checks HTTP security headers, audits dependencies for known CVEs, validates cryptographic practices, and generates professional penetration testing reports.

| Class | Description |
|-------|-------------|
| `Finding` | Security finding with CVSS scoring, severity, and status tracking |
| `HeaderAnalyzer` | Checks HTTP response headers for security best practices |
| `DependencyChecker` | Audits gem dependencies against a vulnerability database |
| `CryptoAuditor` | Detects weak cryptographic patterns (MD5, SHA1, ECB, DES) |
| `PenTestReport` | Generates professional penetration testing reports |
| `SecurityAudit` | Orchestrates all analyzers and manages the full audit workflow |

## Getting Started

1. Install dependencies:
   ```bash
   bundle install
   ```

2. Run the tests (they will all fail initially):
   ```bash
   bundle exec rspec
   ```

3. Open `lib/security_audit.rb` and implement each class.

4. Run the tests again to check your progress.

## Tips

- Start with `Finding` — it's a data class used by everything else. The `<=>` method enables sorting (critical first, then by CVSS score descending).
- `HeaderAnalyzer` iterates `REQUIRED_HEADERS` and checks which are missing from the response.
- `DependencyChecker.version_vulnerable?` compares semantic versions — use `Gem::Version` for easy comparison.
- `CryptoAuditor` uses regex pattern matching (similar to Course 12.1's vulnerability scanner).
- `PenTestReport` is string formatting — match the format in the method docs.
- `SecurityAudit` is the orchestrator — implement it last once all analyzers work.
- `mark_fixed` and `accept_risk` should return NEW Finding objects (immutability).

## Running Tests

```bash
bundle exec rspec                           # Run all tests
bundle exec rspec --format doc              # Verbose output
bundle exec rspec spec/ -e "HeaderAnalyzer" # Run only header tests
```
