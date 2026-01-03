# AI-Assisted Log Analysis Tool

This tool uses AI to analyze application logs, detecting error patterns, probable root causes, and suggesting remediation steps. It employs a hybrid approach of regex-based pre-filtering and LLM-based reasoning.

## Features

- Pre-filters logs for errors and warnings using regex/keywords
- Uses LLM for pattern recognition and diagnostics
- Generates short incident summary reports
- Simple web-based UI

## Requirements

- Python 3.8 or higher
- OpenAI API key

## Installation

1. Clone or download the project.
2. Install dependencies:
   ```
   pip install -r requirements.txt
   ```
3. Obtain an OpenAI API key:
   - Go to [OpenAI Platform](https://platform.openai.com/)
   - Sign up or log in
   - Navigate to API Keys section
   - Create a new secret key
4. Set your OpenAI API key as an environment variable:
   
   **On Windows (Command Prompt):**
   ```
   set OPENAI_API_KEY=your-api-key-here
   ```
   
   **On Windows (PowerShell):**
   ```
   $env:OPENAI_API_KEY = "your-api-key-here"
   ```
   
   **On Linux/macOS:**
   ```
   export OPENAI_API_KEY='your-api-key-here'
   ```
   
   For permanent setting on Windows, use System Properties > Environment Variables.

## Usage

Run the application:
```
streamlit run app.py
```

Open the provided URL in your browser, upload a log file, and click "Analyze Logs".

## Architecture

### Hybrid Rule-Based + LLM System

This tool implements a two-stage analysis pipeline:

1. **Stage 1: Rule-Based Pre-Filtering (Regex)**
   - Filters logs using predefined regex patterns for:
     - Error keywords: `error`, `exception`, `fail`, `critical`
     - Warning keywords: `warn`, `warning`
   - Reduces noise and focuses on relevant entries
   - Fast, deterministic, and cost-effective

2. **Stage 2: LLM-Based Analysis**
   - Analyzes filtered logs using OpenAI's GPT-3.5-turbo
   - Performs pattern recognition and anomaly detection
   - Identifies probable root causes
   - Generates remediation steps with severity assessment

### AI Concepts Evaluated

- **Pattern Recognition**: Combines regex (rule-based) with LLM (learned patterns)
- **AI-Assisted Diagnostics**: Uses LLM reasoning to interpret complex error patterns
- **Hybrid Approach**: Rules for efficiency, AI for intelligence

## Testing

A sample log file (`sample_logs.log`) is included for testing. It contains realistic error patterns including:
- Database connection failures
- Memory/resource issues
- Performance degradation
- Authentication errors

## Project Structure

```
├── app.py              # Streamlit web interface
├── log_analyzer.py     # Core analysis logic (regex + LLM)
├── requirements.txt    # Python dependencies
├── .env.example        # Example environment configuration
├── sample_logs.log     # Sample log file for testing
└── README.md           # Documentation
```

## Troubleshooting

- Ensure your OpenAI API key is valid and has sufficient credits.
- For large log files, the analysis may take time or hit token limits; consider splitting large files.
- If no errors are detected, check the regex patterns in `log_analyzer.py`.
- Without an API key, the tool provides a demo response for testing UI/filtering.