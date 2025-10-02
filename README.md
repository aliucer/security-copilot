# security-copilot

A security review tool that combines static analysis with automated PR comments.

## What This Does

This tool runs security scans on your code and infrastructure, then generates PR comments with findings and fix suggestions. It uses Semgrep for app security and tfsec for infrastructure scanning.

## Features

- Automated security scanning on pull requests
- Risk scoring and blocking decisions
- Integration with OpenAI for enhanced analysis
- Works with or without API keys

## Setup

### Prerequisites

- Python 3.11+
- GitHub repository with Actions enabled
- OpenAI API key (optional)

### Installation

1. Clone the repository:
   ```bash
   git clone <your-repo-url>
   cd security-copilot
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Set up GitHub Actions:
   - Go to repository Settings → Secrets and variables → Actions
   - Add `OPENAI_API_KEY` secret
   - Workflow runs automatically on pull requests

### Local Development

1. Install scanning tools:
   ```bash
   pip install semgrep
   # Install tfsec for your platform
   ```

2. Run scans:
   ```bash
   semgrep --config=auto --json --output=semgrep.json app/
   tfsec iac/ --format json --out tfsec.json
   ```

3. Generate review:
   ```bash
   python tools/aggregate.py
   ```

4. Run tests:
   ```bash
   python -m pytest tests/test_aggregate.py -v
   ```

## Testing

1. Create a new branch:
   ```bash
   git checkout -b test-security
   ```

2. Make changes to trigger findings:
   - Modify `app/app.py`
   - Modify `iac/main.tf`
   - Commit and push

3. Create a pull request and check the comments

## Outputs

The tool generates PR comments with:
- Risk score (0-100) and block/warn status
- App security findings (max 3)
- Infrastructure security findings (max 3)
- Top 3 immediate fixes checklist
- Safe autofix suggestions

### Risk Scoring

Risk score calculation:
- CRITICAL = 5 points
- HIGH = 3 points  
- MEDIUM = 2 points
- LOW = 1 point
- INFO = 0.5 points

Block when risk_score ≥ 70 OR any CRITICAL findings exist

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests: `python -m pytest tests/`
5. Submit a pull request

## License

MIT License - see [LICENSE](LICENSE) file for details.

