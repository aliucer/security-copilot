import json
import os
from typing import List, Tuple, Optional
from dataclasses import dataclass

try:
    import openai
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False


@dataclass
class Finding:
    severity: str
    file_path: str
    line_number: int
    rule_id: str
    description: str
    scanner: str
    cwe_id: Optional[str] = None


class SecurityAggregator:
    SEVERITY_WEIGHTS = {
        'CRITICAL': 5,
        'HIGH': 3,
        'MEDIUM': 2,
        'LOW': 1,
        'INFO': 0.5
    }
    
    SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
    
    def __init__(self, openai_api_key: Optional[str] = None):
        self.openai_api_key = openai_api_key
        self.openai_client = None
        
        if OPENAI_AVAILABLE and openai_api_key:
            openai.api_key = openai_api_key
            self.openai_client = openai
    
    def load_semgrep_results(self, file_path: str) -> List[Finding]:
        findings = []
        
        if not os.path.exists(file_path):
            return findings
            
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
                
            for result in data.get('results', []):
                severity_map = {
                    'ERROR': 'CRITICAL',
                    'WARNING': 'HIGH',
                    'INFO': 'MEDIUM'
                }
                
                severity = severity_map.get(result.get('extra', {}).get('severity', 'INFO'), 'MEDIUM')
                
                finding = Finding(
                    severity=severity,
                    file_path=result.get('path', ''),
                    line_number=result.get('start', {}).get('line', 0),
                    rule_id=result.get('check_id', ''),
                    description=result.get('extra', {}).get('message', ''),
                    scanner='semgrep',
                    cwe_id=result.get('extra', {}).get('metadata', {}).get('cwe', [None])[0] if result.get('extra', {}).get('metadata', {}).get('cwe') else None
                )
                findings.append(finding)
                
        except (json.JSONDecodeError, KeyError) as e:
            print(f"Warning: Failed to parse Semgrep results: {e}")
            
        return findings
    
    def load_tfsec_results(self, file_path: str) -> List[Finding]:
        findings = []
        
        if not os.path.exists(file_path):
            return findings
            
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
                
            for result in data.get('results', []):
                severity_map = {
                    'CRITICAL': 'CRITICAL',
                    'HIGH': 'HIGH',
                    'MEDIUM': 'MEDIUM',
                    'LOW': 'LOW',
                    'INFO': 'INFO'
                }
                
                severity = severity_map.get(result.get('severity', 'MEDIUM'), 'MEDIUM')
                
                finding = Finding(
                    severity=severity,
                    file_path=result.get('location', {}).get('filename', ''),
                    line_number=result.get('location', {}).get('start_line', 0),
                    rule_id=result.get('rule_id', ''),
                    description=result.get('description', ''),
                    scanner='tfsec',
                    cwe_id=result.get('cwe_id')
                )
                findings.append(finding)
                
        except (json.JSONDecodeError, KeyError) as e:
            print(f"Warning: Failed to parse tfsec results: {e}")
            
        return findings
    
    def calculate_risk_score(self, findings: List[Finding]) -> Tuple[int, bool]:
        if not findings:
            return 0, False
            
        total_weight = sum(self.SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
        
        max_possible_weight = len(findings) * 5
        risk_score = min(int((total_weight / max(max_possible_weight, 1)) * 100), 100)
        
        has_critical = any(f.severity == 'CRITICAL' for f in findings)
        should_block = risk_score >= 70 or has_critical
        
        return risk_score, should_block
    
    def select_top_findings(self, findings: List[Finding], max_count: int = 3) -> List[Finding]:
        def sort_key(finding):
            severity_rank = self.SEVERITY_ORDER.index(finding.severity) if finding.severity in self.SEVERITY_ORDER else 999
            return (severity_rank, finding.file_path, finding.line_number)
        
        return sorted(findings, key=sort_key)[:max_count]
    
    def generate_llm_comment(self, app_findings: List[Finding], iac_findings: List[Finding], 
                           risk_score: int, should_block: bool) -> str:
        if not self.openai_client or not self.openai_api_key:
            return self.generate_fallback_comment(app_findings, iac_findings, risk_score, should_block)
        
        try:
            app_summaries = []
            for f in app_findings:
                app_summaries.append(f"{f.severity}: {f.file_path}:{f.line_number} - {f.rule_id} - {f.description}")
            
            iac_summaries = []
            for f in iac_findings:
                iac_summaries.append(f"{f.severity}: {f.file_path}:{f.line_number} - {f.rule_id} - {f.description}")
            
            prompt = f"""
Generate a concise security review comment for a GitHub PR. 

Risk Score: {risk_score}/100
Block Decision: {'BLOCK' if should_block else 'WARN'}

App Security Findings ({len(app_findings)}):
{chr(10).join(app_summaries) if app_summaries else 'None'}

Infrastructure Security Findings ({len(iac_findings)}):
{chr(10).join(iac_summaries) if iac_summaries else 'None'}

Generate a markdown comment with:
1. Header with project name, summary, risk score, and block status
2. App Findings section (max 3) with "What", "Why it matters", "How to fix", and "Hint"
3. IaC Findings section (max 3) with same structure
4. Top 3 Immediate Fixes checklist
5. Safe autofix suggestions (2 items)

Keep under 200 lines, use plain English, concrete suggestions.
"""
            
            response = self.openai_client.ChatCompletion.create(
                model="gpt-3.5-turbo",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2,
                max_tokens=1500
            )
            
            return response.choices[0].message.content.strip()
            
        except Exception as e:
            print(f"Warning: LLM generation failed: {e}")
            return self.generate_fallback_comment(app_findings, iac_findings, risk_score, should_block)
    
    def generate_fallback_comment(self, app_findings: List[Finding], iac_findings: List[Finding], 
                                risk_score: int, should_block: bool) -> str:
        status = "🚫 BLOCK" if should_block else "⚠️ WARN"
        
        comment = f"""# Security Review

**Risk Score:** {risk_score}/100 | **Status:** {status}

## App Security Findings ({len(app_findings)})

"""
        
        if app_findings:
            for i, finding in enumerate(app_findings, 1):
                comment += f"""### {i}. {finding.severity}: {finding.rule_id}
- **What:** {finding.description}
- **Why it matters:** Security vulnerability that could be exploited
- **How to fix:** Review and remediate the security issue
- **Hint:** Check {finding.file_path}:{finding.line_number}

"""
        else:
            comment += "No critical app security findings detected.\n\n"
        
        comment += f"## Infrastructure Security Findings ({len(iac_findings)})\n\n"
        
        if iac_findings:
            for i, finding in enumerate(iac_findings, 1):
                comment += f"""### {i}. {finding.severity}: {finding.rule_id}
- **What:** {finding.description}
- **Why it matters:** Infrastructure misconfiguration poses security risk
- **How to fix:** Review and remediate the infrastructure issue
- **Hint:** Check {finding.file_path}:{finding.line_number}

"""
        else:
            comment += "No critical infrastructure security findings detected.\n\n"
        
        comment += """## Top 3 Immediate Fixes
- [ ] Review and fix highest severity findings
- [ ] Add security headers to Flask app
- [ ] Enable S3 server-side encryption

## Safe Autofix Suggestions
1. **Add security headers in Flask:** Implement X-Content-Type-Options, X-Frame-Options, X-XSS-Protection headers
2. **Enable S3 server-side encryption:** Add server-side encryption configuration to S3 bucket resources

---
*Generated by security-copilot*"""
        
        return comment
    
    def generate_comment(self, semgrep_file: str = "semgrep.json", tfsec_file: str = "tfsec.json") -> str:
        semgrep_findings = self.load_semgrep_results(semgrep_file)
        tfsec_findings = self.load_tfsec_results(tfsec_file)
        
        all_findings = semgrep_findings + tfsec_findings
        
        risk_score, should_block = self.calculate_risk_score(all_findings)
        
        app_findings = self.select_top_findings(semgrep_findings, 3)
        iac_findings = self.select_top_findings(tfsec_findings, 3)
        
        return self.generate_llm_comment(app_findings, iac_findings, risk_score, should_block)


def main():
    openai_key = os.getenv('OPENAI_API_KEY')
    
    aggregator = SecurityAggregator(openai_key)
    comment = aggregator.generate_comment()
    
    with open('comment.md', 'w', encoding='utf-8') as f:
        f.write(comment)
    
    print("Security review comment generated: comment.md")
    print(f"OpenAI API available: {OPENAI_AVAILABLE and bool(openai_key)}")


if __name__ == '__main__':
    main()
