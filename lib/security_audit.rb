# frozen_string_literal: true

# Security Audit Toolkit — Capstone Project
#
# Build a comprehensive security audit toolkit that analyzes web applications
# for vulnerabilities, checks HTTP security headers, audits dependencies for
# known CVEs, validates cryptographic practices, and generates professional
# penetration testing reports.
#
# Hint: Start with Finding, then HeaderAnalyzer, DependencyChecker,
# CryptoAuditor, PenTestReport, and finally SecurityAudit.

# Represents a single security finding with CVSS-like severity scoring.
# This is the core data structure used throughout the audit.
class Finding
  attr_reader :id, :title, :category, :severity, :cvss_score,
              :description, :evidence, :recommendation, :status

  SEVERITIES = %i[critical high medium low informational].freeze
  CATEGORIES = %i[injection auth crypto config headers dependency].freeze

  # Create a new finding.
  #
  # @param id [String] unique identifier (e.g., "HDR-001")
  # @param title [String] short title
  # @param category [Symbol] one of CATEGORIES
  # @param severity [Symbol] one of SEVERITIES
  # @param cvss_score [Float] CVSS score 0.0-10.0
  # @param description [String] detailed description
  # @param evidence [String] proof/example of the vulnerability
  # @param recommendation [String] how to fix it
  # @param status [Symbol] :open, :fixed, or :accepted_risk (default: :open)
  #
  # @example
  #   Finding.new(
  #     id: "HDR-001",
  #     title: "Missing Content-Security-Policy",
  #     category: :headers,
  #     severity: :medium,
  #     cvss_score: 5.0,
  #     description: "No CSP header found",
  #     evidence: "Response headers lack Content-Security-Policy",
  #     recommendation: "Add a restrictive CSP header"
  #   )
  def initialize(id:, title:, category:, severity:, cvss_score:,
                 description:, evidence:, recommendation:, status: :open)
    raise NotImplementedError, "Implement Finding#initialize"
  end

  # Mark this finding as fixed.
  #
  # @return [Finding] a new Finding with status :fixed
  def mark_fixed
    raise NotImplementedError, "Implement Finding#mark_fixed"
  end

  # Mark this finding as an accepted risk.
  #
  # @return [Finding] a new Finding with status :accepted_risk
  def accept_risk
    raise NotImplementedError, "Implement Finding#accept_risk"
  end

  # Severity comparison for sorting (critical first).
  #
  # @param other [Finding]
  # @return [Integer] -1, 0, or 1
  def <=>(other)
    raise NotImplementedError, "Implement Finding#<=>"
  end

  def ==(other)
    other.is_a?(Finding) && id == other.id
  end
end

# Analyzes HTTP response headers for security best practices.
# Checks for missing or misconfigured security headers.
class HeaderAnalyzer
  # Required security headers and their purposes.
  REQUIRED_HEADERS = {
    "Content-Security-Policy" => "Prevents XSS and injection attacks",
    "X-Content-Type-Options" => "Prevents MIME-type sniffing",
    "X-Frame-Options" => "Prevents clickjacking",
    "Strict-Transport-Security" => "Enforces HTTPS connections",
    "X-XSS-Protection" => "Enables browser XSS filter",
    "Referrer-Policy" => "Controls referrer information leakage"
  }.freeze

  # Analyze HTTP response headers for security issues.
  #
  # @param headers [Hash<String, String>] HTTP response headers
  # @return [Array<Finding>] list of findings for missing/weak headers
  #
  # @example
  #   headers = { "Content-Type" => "text/html" }
  #   findings = HeaderAnalyzer.analyze(headers)
  #   findings.length  #=> 6  (all security headers missing)
  def self.analyze(headers)
    raise NotImplementedError, "Implement HeaderAnalyzer.analyze"
  end

  # Check if a Strict-Transport-Security header has adequate max-age.
  # Should be at least 31536000 (1 year).
  #
  # @param hsts_value [String] the HSTS header value
  # @return [Boolean] true if max-age >= 31536000
  #
  # @example
  #   HeaderAnalyzer.adequate_hsts?("max-age=31536000; includeSubDomains")  #=> true
  #   HeaderAnalyzer.adequate_hsts?("max-age=3600")  #=> false
  def self.adequate_hsts?(hsts_value)
    raise NotImplementedError, "Implement HeaderAnalyzer.adequate_hsts?"
  end
end

# Checks application dependencies for known vulnerabilities.
# Simulates what tools like bundler-audit do.
class DependencyChecker
  # A simple vulnerability database (CVE-like entries).
  # In production, this would query a real advisory database.
  VULNERABILITY_DB = {
    "rails" => [
      { version_range: "< 7.0.8", cve: "CVE-2023-XXXX", severity: :critical,
        cvss: 9.8, title: "Remote code execution via Action Pack" },
      { version_range: "< 7.1.2", cve: "CVE-2023-YYYY", severity: :high,
        cvss: 7.5, title: "ReDoS in Accept header parsing" }
    ],
    "nokogiri" => [
      { version_range: "< 1.15.4", cve: "CVE-2023-ZZZZ", severity: :high,
        cvss: 7.0, title: "XML injection via libxml2" }
    ],
    "devise" => [
      { version_range: "< 4.9.3", cve: "CVE-2023-AAAA", severity: :medium,
        cvss: 5.5, title: "Timing attack on password reset" }
    ]
  }.freeze

  # Check a list of dependencies against the vulnerability database.
  #
  # @param dependencies [Hash<String, String>] gem_name => version
  # @return [Array<Finding>] findings for vulnerable dependencies
  #
  # @example
  #   deps = { "rails" => "7.0.4", "nokogiri" => "1.16.0" }
  #   findings = DependencyChecker.check(deps)
  #   findings.length  #=> 2  (rails has 2 vulns, nokogiri is patched)
  def self.check(dependencies)
    raise NotImplementedError, "Implement DependencyChecker.check"
  end

  # Compare a version string against a "< X.Y.Z" range.
  # Returns true if the version is vulnerable (below the threshold).
  #
  # @param version [String] the installed version (e.g., "7.0.4")
  # @param range [String] the vulnerability range (e.g., "< 7.0.8")
  # @return [Boolean]
  #
  # @example
  #   DependencyChecker.version_vulnerable?("7.0.4", "< 7.0.8")  #=> true
  #   DependencyChecker.version_vulnerable?("7.1.5", "< 7.1.2")  #=> false
  def self.version_vulnerable?(version, range)
    raise NotImplementedError, "Implement DependencyChecker.version_vulnerable?"
  end
end

# Audits code for weak or insecure cryptographic practices.
class CryptoAuditor
  # Analyze code for weak cryptographic patterns.
  #
  # Patterns to detect:
  # - MD5 usage: Digest::MD5, OpenSSL::Digest::MD5
  # - SHA1 usage: Digest::SHA1, OpenSSL::Digest::SHA1
  # - DES/3DES: OpenSSL::Cipher::DES
  # - ECB mode: aes-*-ecb, OpenSSL::Cipher.new("...ecb...")
  # - Hardcoded IVs: iv = "..." (static initialization vectors)
  # - Small key sizes: key lengths < 128 bits mentioned in context
  #
  # Safe patterns (do NOT flag):
  # - SHA256, SHA384, SHA512
  # - AES-256-GCM, AES-256-CBC
  # - SecureRandom usage
  #
  # @param code [String] source code to audit
  # @return [Array<Finding>] cryptographic findings
  def self.analyze(code)
    raise NotImplementedError, "Implement CryptoAuditor.analyze"
  end
end

# Generates a professional penetration testing report.
class PenTestReport
  # Generate a full penetration test report.
  #
  # Format:
  #   ========================================
  #   PENETRATION TEST REPORT
  #   ========================================
  #   Application: <app_name>
  #   Date: <date>
  #   Auditor: <auditor>
  #
  #   EXECUTIVE SUMMARY
  #   -----------------
  #   Total findings: N
  #   Critical: X | High: Y | Medium: Z | Low: W | Informational: V
  #   Overall risk: CRITICAL/HIGH/MEDIUM/LOW
  #
  #   DETAILED FINDINGS
  #   -----------------
  #
  #   [CRITICAL] HDR-001: Missing Content-Security-Policy
  #   Category: Headers | CVSS: 5.0 | Status: OPEN
  #   Description: No CSP header found
  #   Evidence: Response headers lack Content-Security-Policy
  #   Recommendation: Add a restrictive CSP header
  #
  #   ...
  #
  #   REMEDIATION SUMMARY
  #   --------------------
  #   Open: X | Fixed: Y | Accepted Risk: Z
  #
  # @param app_name [String]
  # @param auditor [String]
  # @param date [String]
  # @param findings [Array<Finding>] sorted by severity
  # @return [String] formatted report
  def self.generate(app_name:, auditor:, date:, findings:)
    raise NotImplementedError, "Implement PenTestReport.generate"
  end

  # Determine overall risk level from findings.
  #
  # @param findings [Array<Finding>]
  # @return [String] "CRITICAL", "HIGH", "MEDIUM", "LOW", or "NONE"
  def self.overall_risk(findings)
    raise NotImplementedError, "Implement PenTestReport.overall_risk"
  end

  # Count findings grouped by severity.
  #
  # @param findings [Array<Finding>]
  # @return [Hash<Symbol, Integer>]
  def self.severity_counts(findings)
    raise NotImplementedError, "Implement PenTestReport.severity_counts"
  end

  # Count findings grouped by status.
  #
  # @param findings [Array<Finding>]
  # @return [Hash<Symbol, Integer>]
  def self.status_counts(findings)
    raise NotImplementedError, "Implement PenTestReport.status_counts"
  end
end

# Orchestrates a full security audit by running all analyzers.
class SecurityAudit
  attr_reader :findings

  # Initialize an empty audit.
  def initialize
    raise NotImplementedError, "Implement SecurityAudit#initialize"
  end

  # Run header analysis and add findings.
  #
  # @param headers [Hash<String, String>]
  # @return [Array<Finding>] new findings from this analysis
  def audit_headers(headers)
    raise NotImplementedError, "Implement SecurityAudit#audit_headers"
  end

  # Run dependency checking and add findings.
  #
  # @param dependencies [Hash<String, String>]
  # @return [Array<Finding>] new findings from this analysis
  def audit_dependencies(dependencies)
    raise NotImplementedError, "Implement SecurityAudit#audit_dependencies"
  end

  # Run cryptographic audit and add findings.
  #
  # @param code [String]
  # @return [Array<Finding>] new findings from this analysis
  def audit_crypto(code)
    raise NotImplementedError, "Implement SecurityAudit#audit_crypto"
  end

  # Mark a finding as fixed by ID.
  #
  # @param finding_id [String]
  # @return [Boolean] true if finding was found and updated
  def fix_finding(finding_id)
    raise NotImplementedError, "Implement SecurityAudit#fix_finding"
  end

  # Generate the full pen test report.
  #
  # @param app_name [String]
  # @param auditor [String]
  # @param date [String]
  # @return [String] formatted report
  def generate_report(app_name:, auditor:, date:)
    raise NotImplementedError, "Implement SecurityAudit#generate_report"
  end

  # Get findings filtered by category.
  #
  # @param category [Symbol]
  # @return [Array<Finding>]
  def findings_by_category(category)
    raise NotImplementedError, "Implement SecurityAudit#findings_by_category"
  end

  # Get only open (unfixed) findings.
  #
  # @return [Array<Finding>]
  def open_findings
    raise NotImplementedError, "Implement SecurityAudit#open_findings"
  end
end
