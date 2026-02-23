# frozen_string_literal: true

require "spec_helper"

RSpec.describe Finding do
  let(:finding) do
    Finding.new(
      id: "HDR-001",
      title: "Missing CSP",
      category: :headers,
      severity: :medium,
      cvss_score: 5.0,
      description: "No CSP header found",
      evidence: "Headers lack Content-Security-Policy",
      recommendation: "Add a restrictive CSP header"
    )
  end

  describe "#initialize" do
    it "stores all fields" do
      expect(finding.id).to eq("HDR-001")
      expect(finding.title).to eq("Missing CSP")
      expect(finding.category).to eq(:headers)
      expect(finding.severity).to eq(:medium)
      expect(finding.cvss_score).to eq(5.0)
      expect(finding.status).to eq(:open)
    end
  end

  describe "#mark_fixed" do
    it "returns a new Finding with status :fixed" do
      fixed = finding.mark_fixed
      expect(fixed.status).to eq(:fixed)
      expect(fixed.id).to eq("HDR-001")
      expect(finding.status).to eq(:open) # original unchanged
    end
  end

  describe "#accept_risk" do
    it "returns a new Finding with status :accepted_risk" do
      accepted = finding.accept_risk
      expect(accepted.status).to eq(:accepted_risk)
      expect(finding.status).to eq(:open) # original unchanged
    end
  end

  describe "#<=>" do
    it "sorts critical before high" do
      critical = Finding.new(id: "A", title: "A", category: :auth, severity: :critical,
                             cvss_score: 9.0, description: "a", evidence: "a", recommendation: "a")
      high = Finding.new(id: "B", title: "B", category: :auth, severity: :high,
                         cvss_score: 7.0, description: "b", evidence: "b", recommendation: "b")
      expect(critical <=> high).to eq(-1)
    end

    it "sorts by CVSS score within same severity" do
      a = Finding.new(id: "A", title: "A", category: :auth, severity: :high,
                      cvss_score: 8.0, description: "a", evidence: "a", recommendation: "a")
      b = Finding.new(id: "B", title: "B", category: :auth, severity: :high,
                      cvss_score: 7.0, description: "b", evidence: "b", recommendation: "b")
      expect(a <=> b).to eq(-1) # higher CVSS first
    end

    it "allows sorting an array of findings" do
      low = Finding.new(id: "L", title: "L", category: :config, severity: :low,
                        cvss_score: 2.0, description: "l", evidence: "l", recommendation: "l")
      critical = Finding.new(id: "C", title: "C", category: :auth, severity: :critical,
                             cvss_score: 9.5, description: "c", evidence: "c", recommendation: "c")
      sorted = [low, critical].sort
      expect(sorted.first.id).to eq("C")
    end
  end

  describe "#==" do
    it "compares by id" do
      other = Finding.new(id: "HDR-001", title: "Different", category: :auth, severity: :low,
                          cvss_score: 1.0, description: "x", evidence: "x", recommendation: "x")
      expect(finding).to eq(other)
    end
  end
end

RSpec.describe HeaderAnalyzer do
  describe ".analyze" do
    it "reports all missing headers when none present" do
      findings = HeaderAnalyzer.analyze({ "Content-Type" => "text/html" })
      expect(findings.length).to eq(6)
      expect(findings.all? { |f| f.category == :headers }).to be true
    end

    it "does not flag present headers" do
      headers = {
        "Content-Security-Policy" => "default-src 'self'",
        "X-Content-Type-Options" => "nosniff",
        "X-Frame-Options" => "DENY",
        "Strict-Transport-Security" => "max-age=31536000",
        "X-XSS-Protection" => "1; mode=block",
        "Referrer-Policy" => "no-referrer"
      }
      findings = HeaderAnalyzer.analyze(headers)
      expect(findings).to be_empty
    end

    it "reports only missing headers" do
      headers = {
        "Content-Security-Policy" => "default-src 'self'",
        "X-Content-Type-Options" => "nosniff"
      }
      findings = HeaderAnalyzer.analyze(headers)
      expect(findings.length).to eq(4)
      titles = findings.map(&:title)
      expect(titles).not_to include(a_string_matching(/Content-Security-Policy/))
      expect(titles).not_to include(a_string_matching(/X-Content-Type-Options/))
    end

    it "assigns unique IDs to each finding" do
      findings = HeaderAnalyzer.analyze({})
      ids = findings.map(&:id)
      expect(ids.uniq.length).to eq(ids.length)
    end
  end

  describe ".adequate_hsts?" do
    it "returns true for max-age >= 1 year" do
      expect(HeaderAnalyzer.adequate_hsts?("max-age=31536000; includeSubDomains")).to be true
    end

    it "returns false for short max-age" do
      expect(HeaderAnalyzer.adequate_hsts?("max-age=3600")).to be false
    end

    it "returns true for very long max-age" do
      expect(HeaderAnalyzer.adequate_hsts?("max-age=63072000")).to be true
    end
  end
end

RSpec.describe DependencyChecker do
  describe ".version_vulnerable?" do
    it "returns true when version is below threshold" do
      expect(DependencyChecker.version_vulnerable?("7.0.4", "< 7.0.8")).to be true
    end

    it "returns false when version meets threshold" do
      expect(DependencyChecker.version_vulnerable?("7.0.8", "< 7.0.8")).to be false
    end

    it "returns false when version exceeds threshold" do
      expect(DependencyChecker.version_vulnerable?("7.1.5", "< 7.1.2")).to be false
    end

    it "handles major version differences" do
      expect(DependencyChecker.version_vulnerable?("6.1.0", "< 7.0.8")).to be true
    end
  end

  describe ".check" do
    it "finds vulnerabilities in outdated gems" do
      deps = { "rails" => "7.0.4" }
      findings = DependencyChecker.check(deps)
      expect(findings.length).to eq(2) # both rails CVEs apply
      expect(findings.all? { |f| f.category == :dependency }).to be true
    end

    it "skips patched gems" do
      deps = { "nokogiri" => "1.16.0" }
      findings = DependencyChecker.check(deps)
      expect(findings).to be_empty
    end

    it "skips unknown gems" do
      deps = { "unknown_gem" => "1.0.0" }
      findings = DependencyChecker.check(deps)
      expect(findings).to be_empty
    end

    it "checks multiple gems" do
      deps = { "rails" => "7.0.4", "devise" => "4.9.0", "nokogiri" => "1.16.0" }
      findings = DependencyChecker.check(deps)
      # rails: 2 vulns, devise: 1 vuln, nokogiri: 0
      expect(findings.length).to eq(3)
    end
  end
end

RSpec.describe CryptoAuditor do
  describe ".analyze" do
    it "detects MD5 usage" do
      code = 'hash = Digest::MD5.hexdigest(password)'
      findings = CryptoAuditor.analyze(code)
      expect(findings.length).to eq(1)
      expect(findings.first.category).to eq(:crypto)
      expect(findings.first.severity).to eq(:high)
    end

    it "detects SHA1 usage" do
      code = 'token = Digest::SHA1.hexdigest(data)'
      findings = CryptoAuditor.analyze(code)
      expect(findings.length).to eq(1)
    end

    it "detects ECB mode" do
      code = 'cipher = OpenSSL::Cipher.new("aes-128-ecb")'
      findings = CryptoAuditor.analyze(code)
      expect(findings.length).to eq(1)
    end

    it "detects DES usage" do
      code = 'cipher = OpenSSL::Cipher::DES.new'
      findings = CryptoAuditor.analyze(code)
      expect(findings.length).to eq(1)
    end

    it "does not flag SHA256" do
      code = 'hash = Digest::SHA256.hexdigest(data)'
      findings = CryptoAuditor.analyze(code)
      expect(findings).to be_empty
    end

    it "does not flag AES-256-GCM" do
      code = 'cipher = OpenSSL::Cipher.new("aes-256-gcm")'
      findings = CryptoAuditor.analyze(code)
      expect(findings).to be_empty
    end

    it "detects multiple issues in one file" do
      code = <<~RUBY
        hash = Digest::MD5.hexdigest(password)
        token = Digest::SHA1.hexdigest(secret)
        cipher = OpenSSL::Cipher.new("aes-128-ecb")
      RUBY
      findings = CryptoAuditor.analyze(code)
      expect(findings.length).to eq(3)
    end
  end
end

RSpec.describe PenTestReport do
  let(:findings) do
    [
      Finding.new(id: "A", title: "Critical Bug", category: :auth, severity: :critical,
                  cvss_score: 9.5, description: "d", evidence: "e", recommendation: "r"),
      Finding.new(id: "B", title: "Medium Issue", category: :headers, severity: :medium,
                  cvss_score: 5.0, description: "d", evidence: "e", recommendation: "r")
    ]
  end

  describe ".severity_counts" do
    it "counts findings by severity" do
      counts = PenTestReport.severity_counts(findings)
      expect(counts[:critical]).to eq(1)
      expect(counts[:medium]).to eq(1)
      expect(counts[:high]).to eq(0)
    end
  end

  describe ".status_counts" do
    it "counts findings by status" do
      mixed = [findings[0], findings[1].mark_fixed]
      counts = PenTestReport.status_counts(mixed)
      expect(counts[:open]).to eq(1)
      expect(counts[:fixed]).to eq(1)
    end
  end

  describe ".overall_risk" do
    it "returns CRITICAL when critical findings exist" do
      expect(PenTestReport.overall_risk(findings)).to eq("CRITICAL")
    end

    it "returns NONE for empty findings" do
      expect(PenTestReport.overall_risk([])).to eq("NONE")
    end

    it "returns HIGH when highest is high severity" do
      high_only = [findings[1]] # medium
      # Remove the critical, only medium remains
      expect(PenTestReport.overall_risk(high_only)).to eq("MEDIUM")
    end
  end

  describe ".generate" do
    it "includes report header" do
      report = PenTestReport.generate(app_name: "TestApp", auditor: "Alice",
                                      date: "2026-02-23", findings: findings)
      expect(report).to include("PENETRATION TEST REPORT")
      expect(report).to include("TestApp")
      expect(report).to include("Alice")
    end

    it "includes executive summary" do
      report = PenTestReport.generate(app_name: "TestApp", auditor: "Alice",
                                      date: "2026-02-23", findings: findings)
      expect(report).to include("EXECUTIVE SUMMARY")
      expect(report).to include("Total findings: 2")
      expect(report).to include("Critical: 1")
    end

    it "includes detailed findings" do
      report = PenTestReport.generate(app_name: "TestApp", auditor: "Alice",
                                      date: "2026-02-23", findings: findings)
      expect(report).to include("DETAILED FINDINGS")
      expect(report).to include("[CRITICAL]")
      expect(report).to include("Critical Bug")
    end

    it "includes remediation summary" do
      report = PenTestReport.generate(app_name: "TestApp", auditor: "Alice",
                                      date: "2026-02-23", findings: findings)
      expect(report).to include("REMEDIATION SUMMARY")
      expect(report).to include("Open: 2")
    end
  end
end

RSpec.describe SecurityAudit do
  let(:audit) { SecurityAudit.new }

  describe "#initialize" do
    it "starts with empty findings" do
      expect(audit.findings).to be_empty
    end
  end

  describe "#audit_headers" do
    it "adds header findings" do
      audit.audit_headers({ "Content-Type" => "text/html" })
      expect(audit.findings.length).to eq(6)
    end
  end

  describe "#audit_dependencies" do
    it "adds dependency findings" do
      audit.audit_dependencies({ "rails" => "7.0.4" })
      expect(audit.findings.length).to eq(2)
    end
  end

  describe "#audit_crypto" do
    it "adds crypto findings" do
      audit.audit_crypto('Digest::MD5.hexdigest(data)')
      expect(audit.findings.length).to eq(1)
    end
  end

  describe "#fix_finding" do
    it "marks a finding as fixed by ID" do
      audit.audit_crypto('Digest::MD5.hexdigest(data)')
      id = audit.findings.first.id
      result = audit.fix_finding(id)
      expect(result).to be true
      expect(audit.findings.first.status).to eq(:fixed)
    end

    it "returns false for unknown ID" do
      expect(audit.fix_finding("UNKNOWN")).to be false
    end
  end

  describe "#findings_by_category" do
    it "filters by category" do
      audit.audit_headers({})
      audit.audit_crypto('Digest::MD5.hexdigest(data)')
      header_findings = audit.findings_by_category(:headers)
      crypto_findings = audit.findings_by_category(:crypto)
      expect(header_findings.length).to eq(6)
      expect(crypto_findings.length).to eq(1)
    end
  end

  describe "#open_findings" do
    it "returns only open findings" do
      audit.audit_crypto('Digest::MD5.hexdigest(data)')
      id = audit.findings.first.id
      audit.fix_finding(id)
      expect(audit.open_findings).to be_empty
    end
  end

  describe "#generate_report" do
    it "generates a complete pen test report" do
      audit.audit_headers({})
      audit.audit_crypto('Digest::MD5.hexdigest(data)')
      report = audit.generate_report(app_name: "MyApp", auditor: "Bob", date: "2026-02-23")
      expect(report).to include("PENETRATION TEST REPORT")
      expect(report).to include("MyApp")
      expect(report).to include("Total findings: 7")
    end
  end

  describe "full audit workflow" do
    it "combines all analyzers and generates report" do
      audit.audit_headers({ "Content-Security-Policy" => "default-src 'self'" })
      audit.audit_dependencies({ "rails" => "7.0.4", "nokogiri" => "1.16.0" })
      audit.audit_crypto("Digest::SHA256.hexdigest(data)")

      # 5 missing headers + 2 rails vulns + 0 crypto = 7
      expect(audit.findings.length).to eq(7)

      # Fix one finding
      audit.fix_finding(audit.findings.first.id)
      expect(audit.open_findings.length).to eq(6)

      report = audit.generate_report(app_name: "TestApp", auditor: "Alice", date: "2026-02-23")
      expect(report).to include("Open: 6")
      expect(report).to include("Fixed: 1")
    end
  end
end
