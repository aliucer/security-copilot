#!/usr/bin/env python3
"""
Tests for the security aggregator tool.
"""

import json
import os
import tempfile
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path

# Add tools directory to path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent / 'tools'))

from aggregate import SecurityAggregator, Finding


class TestSecurityAggregator(unittest.TestCase):
    """Test cases for SecurityAggregator class."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.aggregator = SecurityAggregator()
        
        # Create test findings
        self.test_findings = [
            Finding('CRITICAL', 'app/test.py', 10, 'rule1', 'Critical issue', 'semgrep'),
            Finding('HIGH', 'app/test.py', 20, 'rule2', 'High issue', 'semgrep'),
            Finding('MEDIUM', 'app/test.py', 30, 'rule3', 'Medium issue', 'semgrep'),
            Finding('LOW', 'app/test.py', 40, 'rule4', 'Low issue', 'semgrep'),
            Finding('INFO', 'app/test.py', 50, 'rule5', 'Info issue', 'semgrep'),
        ]
    
    def test_severity_ordering(self):
        """Test that findings are ordered correctly by severity."""
        # Mix up the order
        mixed_findings = [
            Finding('LOW', 'app/test.py', 40, 'rule4', 'Low issue', 'semgrep'),
            Finding('CRITICAL', 'app/test.py', 10, 'rule1', 'Critical issue', 'semgrep'),
            Finding('MEDIUM', 'app/test.py', 30, 'rule3', 'Medium issue', 'semgrep'),
            Finding('HIGH', 'app/test.py', 20, 'rule2', 'High issue', 'semgrep'),
        ]
        
        top_findings = self.aggregator.select_top_findings(mixed_findings, 3)
        
        # Should be ordered by severity
        self.assertEqual(top_findings[0].severity, 'CRITICAL')
        self.assertEqual(top_findings[1].severity, 'HIGH')
        self.assertEqual(top_findings[2].severity, 'MEDIUM')
    
    def test_risk_score_calculation(self):
        """Test risk score calculation and block decision."""
        # Test with no findings
        risk_score, should_block = self.aggregator.calculate_risk_score([])
        self.assertEqual(risk_score, 0)
        self.assertFalse(should_block)
        
        # Test with CRITICAL finding (should block)
        critical_findings = [Finding('CRITICAL', 'app/test.py', 10, 'rule1', 'Critical issue', 'semgrep')]
        risk_score, should_block = self.aggregator.calculate_risk_score(critical_findings)
        self.assertTrue(should_block)  # Should block due to CRITICAL
        
        # Test with multiple findings
        risk_score, should_block = self.aggregator.calculate_risk_score(self.test_findings)
        self.assertGreater(risk_score, 0)
        self.assertLessEqual(risk_score, 100)
    
    def test_load_semgrep_results(self):
        """Test loading Semgrep JSON results."""
        # Create temporary file with test data
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump({
                "results": [
                    {
                        "check_id": "test-rule",
                        "path": "app/test.py",
                        "start": {"line": 10},
                        "extra": {
                            "message": "Test message",
                            "severity": "ERROR",
                            "metadata": {"cwe": ["CWE-79"]}
                        }
                    }
                ]
            }, f)
            temp_file = f.name
        
        try:
            findings = self.aggregator.load_semgrep_results(temp_file)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, 'CRITICAL')
            self.assertEqual(findings[0].rule_id, 'test-rule')
            self.assertEqual(findings[0].cwe_id, 'CWE-79')
        finally:
            os.unlink(temp_file)
    
    def test_load_tfsec_results(self):
        """Test loading tfsec JSON results."""
        # Create temporary file with test data
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump({
                "results": [
                    {
                        "rule_id": "test-rule",
                        "location": {"filename": "iac/main.tf", "start_line": 10},
                        "description": "Test description",
                        "severity": "HIGH",
                        "cwe_id": "CWE-284"
                    }
                ]
            }, f)
            temp_file = f.name
        
        try:
            findings = self.aggregator.load_tfsec_results(temp_file)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, 'HIGH')
            self.assertEqual(findings[0].rule_id, 'test-rule')
            self.assertEqual(findings[0].cwe_id, 'CWE-284')
        finally:
            os.unlink(temp_file)
    
    def test_fallback_comment_generation(self):
        """Test fallback comment generation without LLM."""
        app_findings = [Finding('HIGH', 'app/test.py', 10, 'rule1', 'Test issue', 'semgrep')]
        iac_findings = [Finding('CRITICAL', 'iac/main.tf', 5, 'rule2', 'Test IaC issue', 'tfsec')]
        
        comment = self.aggregator.generate_fallback_comment(app_findings, iac_findings, 85, True)
        
        # Check that comment contains required sections
        self.assertIn('Security Review', comment)
        self.assertIn('85/100', comment)
        self.assertIn('BLOCK', comment)
        self.assertIn('App Security Findings', comment)
        self.assertIn('Infrastructure Security Findings', comment)
        self.assertIn('Top 3 Immediate Fixes', comment)
        self.assertIn('Safe Autofix Suggestions', comment)
    
    @patch('aggregate.openai')
    def test_llm_comment_generation(self, mock_openai):
        """Test LLM comment generation with mocked OpenAI."""
        # Mock OpenAI response
        mock_response = MagicMock()
        mock_response.choices = [MagicMock()]
        mock_response.choices[0].message.content = "Mocked LLM response"
        mock_openai.ChatCompletion.create.return_value = mock_response
        
        # Create aggregator with API key
        aggregator = SecurityAggregator("test-key")
        aggregator.openai_client = mock_openai
        
        app_findings = [Finding('HIGH', 'app/test.py', 10, 'rule1', 'Test issue', 'semgrep')]
        iac_findings = []
        
        comment = aggregator.generate_llm_comment(app_findings, iac_findings, 50, False)
        
        # Should call OpenAI API
        mock_openai.ChatCompletion.create.assert_called_once()
        self.assertEqual(comment, "Mocked LLM response")
    
    def test_llm_fallback_on_error(self):
        """Test that LLM errors fall back to generated comment."""
        with patch('aggregate.openai') as mock_openai:
            # Mock OpenAI to raise an exception
            mock_openai.ChatCompletion.create.side_effect = Exception("API Error")
            
            aggregator = SecurityAggregator("test-key")
            aggregator.openai_client = mock_openai
            
            app_findings = [Finding('HIGH', 'app/test.py', 10, 'rule1', 'Test issue', 'semgrep')]
            iac_findings = []
            
            comment = aggregator.generate_llm_comment(app_findings, iac_findings, 50, False)
            
            # Should fall back to generated comment
            self.assertIn('Security Review', comment)
            self.assertIn('50/100', comment)
    
    def test_comment_structure(self):
        """Test that generated comment has proper structure."""
        app_findings = [Finding('HIGH', 'app/test.py', 10, 'rule1', 'Test issue', 'semgrep')]
        iac_findings = [Finding('CRITICAL', 'iac/main.tf', 5, 'rule2', 'Test IaC issue', 'tfsec')]
        
        comment = self.aggregator.generate_fallback_comment(app_findings, iac_findings, 75, True)
        
        # Check line count is reasonable
        lines = comment.split('\n')
        self.assertLess(len(lines), 200)
        
        # Check required sections exist
        required_sections = [
            'Security Review',
            'Risk Score',
            'App Security Findings',
            'Infrastructure Security Findings',
            'Top 3 Immediate Fixes',
            'Safe Autofix Suggestions'
        ]
        
        for section in required_sections:
            self.assertIn(section, comment)
    
    def test_integration_with_fixtures(self):
        """Test integration using sample fixture files."""
        # Use the sample fixture files
        semgrep_file = Path(__file__).parent / 'fixtures' / 'semgrep_sample.json'
        tfsec_file = Path(__file__).parent / 'fixtures' / 'tfsec_sample.json'
        
        # Load findings from fixtures
        semgrep_findings = self.aggregator.load_semgrep_results(str(semgrep_file))
        tfsec_findings = self.aggregator.load_tfsec_results(str(tfsec_file))
        
        # Should have loaded findings
        self.assertGreater(len(semgrep_findings), 0)
        self.assertGreater(len(tfsec_findings), 0)
        
        # Calculate risk score
        all_findings = semgrep_findings + tfsec_findings
        risk_score, should_block = self.aggregator.calculate_risk_score(all_findings)
        
        # Should have reasonable risk score
        self.assertGreater(risk_score, 0)
        self.assertLessEqual(risk_score, 100)
        
        # Should block due to CRITICAL findings in fixtures
        self.assertTrue(should_block)


if __name__ == '__main__':
    unittest.main()

