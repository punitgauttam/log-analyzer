import re
import os
from collections import Counter, defaultdict
from datetime import datetime
from dotenv import load_dotenv
import requests
import json
from openai import OpenAI

# Load environment variables from .env file
load_dotenv()

# Initialize OpenAI client
openai_api_key = os.getenv('OPENAI_API_KEY')
openai_client = OpenAI(api_key=openai_api_key) if openai_api_key else None

# Pattern definitions for intelligent analysis
ERROR_PATTERNS = {
    'database': r'(?i)(database|db|connection|sql|mysql|postgres|mongodb|redis)',
    'memory': r'(?i)(memory|heap|outofmemory|oom|allocation)',
    'network': r'(?i)(network|socket|timeout|connection refused|unreachable)',
    'auth': r'(?i)(auth|permission|unauthorized|forbidden|credential)',
    'io': r'(?i)(disk|i/o|file|write|read|storage)',
    'performance': r'(?i)(slow|lag|delay|timeout|threshold|exceeded)',
    'service': r'(?i)(service|unavailable|down|crash|failed|critical)',
}

SEVERITY_KEYWORDS = {
    'critical': 5,
    'error': 4,
    'exception': 4,
    'fail': 4,
    'warning': 2,
    'warn': 2,
}

def pre_filter_logs(log_text):
    """Filter logs for errors, warnings, and critical issues"""
    error_pattern = r'(?i)(error|exception|fail|critical)'
    warning_pattern = r'(?i)(warn|warning)'
    lines = log_text.split('\n')
    filtered = [line for line in lines if re.search(error_pattern, line) or re.search(warning_pattern, line)]
    return '\n'.join(filtered)

def detect_error_categories(filtered_logs):
    """Categorize errors by type"""
    categories = defaultdict(list)
    lines = filtered_logs.split('\n')
    
    for line in lines:
        if line.strip():
            for category, pattern in ERROR_PATTERNS.items():
                if re.search(pattern, line):
                    categories[category].append(line)
    
    return categories

def calculate_severity(filtered_logs):
    """Calculate overall severity based on error frequency and keywords"""
    lines = filtered_logs.split('\n')
    severities = []
    
    for line in lines:
        for keyword, severity in SEVERITY_KEYWORDS.items():
            if re.search(r'\b' + keyword + r'\b', line, re.IGNORECASE):
                severities.append(severity)
    
    if not severities:
        return 1
    
    avg_severity = sum(severities) / len(severities)
    return min(5, max(1, int(avg_severity)))

def detect_anomalies(filtered_logs):
    """Detect anomalous patterns in logs"""
    lines = filtered_logs.split('\n')
    anomalies = []
    
    # Frequency analysis
    error_count = len([l for l in lines if re.search(r'(?i)error', l)])
    warning_count = len([l for l in lines if re.search(r'(?i)warning', l)])
    critical_count = len([l for l in lines if re.search(r'(?i)critical', l)])
    
    if critical_count > 2:
        anomalies.append(f"Multiple critical errors ({critical_count}) detected - high severity incident")
    
    if error_count > 5:
        anomalies.append(f"High error frequency ({error_count} errors) suggests cascading failures")
    
    if warning_count > 3 and error_count > 0:
        anomalies.append("Warnings preceded errors - may indicate early warning signs ignored")
    
    # Pattern correlation
    if re.search(r'(?i)(timeout|connection)', filtered_logs) and re.search(r'(?i)(retry|reconnect)', filtered_logs):
        anomalies.append("Connection retry pattern detected - suggests intermittent connectivity issues")
    
    if re.search(r'(?i)memory', filtered_logs) and re.search(r'(?i)(slow|lag|timeout)', filtered_logs):
        anomalies.append("Memory pressure may be causing performance degradation")
    
    return anomalies

def identify_root_causes(categories, filtered_logs):
    """Identify probable root causes based on error patterns"""
    root_causes = []
    
    if 'database' in categories and len(categories['database']) > 0:
        if any(re.search(r'(?i)timeout', line) for line in categories['database']):
            root_causes.append("Database connection timeouts - likely network latency or resource exhaustion")
        else:
            root_causes.append("Database connectivity failure - check connection strings and network access")
    
    if 'memory' in categories and len(categories['memory']) > 0:
        root_causes.append("Memory exhaustion detected - application may have a memory leak or insufficient heap allocation")
    
    if 'network' in categories and len(categories['network']) > 0:
        root_causes.append("Network connectivity issues - check firewall rules, DNS resolution, and service availability")
    
    if 'auth' in categories and len(categories['auth']) > 0:
        root_causes.append("Authentication/authorization failures - verify credentials and permissions")
    
    if 'io' in categories and len(categories['io']) > 0:
        root_causes.append("Disk I/O issues - check disk space, permissions, and system I/O performance")
    
    if 'performance' in categories and len(categories['performance']) > 0:
        root_causes.append("System performance degradation - check CPU/memory/disk usage and optimize queries")
    
    if 'service' in categories and len(categories['service']) > 0:
        root_causes.append("Service failure or crash - review logs for preceding errors and resource constraints")
    
    if not root_causes:
        root_causes.append("Unknown root cause - manual investigation required")
    
    return root_causes

def generate_remediation_steps(categories, severity):
    """Generate specific remediation steps based on error types"""
    steps = []
    
    if 'database' in categories:
        steps.extend([
            "Verify database connection strings and network connectivity",
            "Check database server status and resource utilization",
            "Review database logs for blocked queries or lock conflicts",
            "Consider implementing connection pooling and retry logic"
        ])
    
    if 'memory' in categories:
        steps.extend([
            "Increase heap memory allocation or container memory limits",
            "Profile application for memory leaks using memory analysis tools",
            "Implement garbage collection tuning or memory optimization",
            "Review for objects being kept in memory unnecessarily"
        ])
    
    if 'network' in categories:
        steps.extend([
            "Verify network connectivity and DNS resolution",
            "Check firewall rules and security group settings",
            "Implement circuit breaker pattern for external service calls",
            "Add comprehensive logging for network operations"
        ])
    
    if 'auth' in categories:
        steps.extend([
            "Reset and verify authentication credentials",
            "Check user roles and permission assignments",
            "Review access logs for unauthorized attempts",
            "Implement MFA and audit access controls"
        ])
    
    if 'performance' in categories:
        steps.extend([
            "Analyze slow queries and optimize database indexes",
            "Implement caching strategies for frequently accessed data",
            "Monitor CPU and memory usage during peak loads",
            "Consider horizontal scaling or load balancing"
        ])
    
    # Add general steps
    if not steps:
        steps.append("Review application and system logs for detailed error context")
    
    steps.append("Monitor system after fix to ensure issue is resolved")
    
    return steps

def analyze_logs_with_openai(filtered_logs):
    """Analyze logs using OpenAI"""
    try:
        prompt = f"""You are an expert system administrator and DevOps engineer. Analyze the following log entries and provide a comprehensive incident analysis.

For the logs provided:
1. Identify error categories and patterns
2. Detect anomalous behavior
3. Identify probable root causes
4. Provide specific remediation steps
5. Assess severity level (Critical, High, Medium, Low)

Format your response as a structured incident report with clear sections.

Logs:
{filtered_logs}

Provide a professional incident summary report."""
        
        response = openai_client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[
                {
                    "role": "system",
                    "content": "You are an expert log analysis AI that provides detailed incident reports for system administrators."
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=0.7,
            max_tokens=2000
        )
        
        openai_analysis = response.choices[0].message.content
        return openai_analysis, True
    
    except Exception as e:
        print(f"OpenAI error: {str(e)}")
        return None, False

def analyze_logs_with_ollama(filtered_logs):
    """Analyze logs using Ollama local LLM (Mistral)"""
    try:
        prompt = f"""You are an expert system administrator and DevOps engineer. Analyze the following log entries and provide a comprehensive incident analysis.

For the logs provided:
1. Identify error categories and patterns
2. Detect anomalous behavior
3. Identify probable root causes
4. Provide specific remediation steps
5. Assess severity level (Critical, High, Medium, Low)

Format your response as a structured incident report with clear sections.

Logs:
{filtered_logs}

Provide a professional incident summary report."""
        
        response = requests.post(
            'http://localhost:11434/api/generate',
            json={
                'model': 'mistral',
                'prompt': prompt,
                'stream': False
            },
            timeout=300
        )
        
        if response.status_code == 200:
            result = response.json()
            ollama_analysis = result.get('response', '')
            return ollama_analysis, True
        else:
            return None, False
    
    except requests.exceptions.ConnectionError:
        print("Ollama server not running on localhost:11434")
        return None, False
    except Exception as e:
        print(f"Ollama error: {str(e)}")
        return None, False

def analyze_logs(filtered_logs):
    """Main analysis function with OpenAI + fallback to rule-based system"""
    if not filtered_logs.strip():
        return "No errors or warnings to analyze."
    
    # Try OpenAI analysis first
    if openai_client:
        openai_result, success = analyze_logs_with_openai(filtered_logs)
        if success and openai_result:
            footer = f"""
---
**Analysis Method:** OpenAI GPT-3.5-Turbo - AI-Powered
**Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Lines Analyzed:** {len(filtered_logs.split(chr(10)))}
**Model:** gpt-3.5-turbo
"""
            return openai_result + footer
    
    # Fallback to rule-based system
    categories = detect_error_categories(filtered_logs)
    anomalies = detect_anomalies(filtered_logs)
    severity = calculate_severity(filtered_logs)
    severity_text = {5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Info"}[severity]
    root_causes = identify_root_causes(categories, filtered_logs)
    remediation = generate_remediation_steps(categories, severity)
    
    report = f"""**Incident Summary Report**

**Severity Level:** {severity_text} (Level {severity}/5)

**Error Categories Detected:**
"""
    
    for category, lines in categories.items():
        report += f"- {category.upper()}: {len(lines)} occurrence(s)\n"
    
    report += f"""
**Anomalous Patterns Detected:**
"""
    for anomaly in anomalies:
        report += f"- {anomaly}\n"
    
    report += f"""
**Probable Root Causes:**
"""
    for i, cause in enumerate(root_causes, 1):
        report += f"{i}. {cause}\n"
    
    report += f"""
**Remediation Steps:**
"""
    for i, step in enumerate(remediation, 1):
        report += f"{i}. {step}\n"
    
    report += f"""
---
**Analysis Method:** Hybrid Rule-Based + Pattern Recognition (Fallback - LLM unavailable)
**Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Lines Analyzed:** {len(filtered_logs.split(chr(10)))}
"""
    
    return report

def pre_filter_logs(log_text):
    """Filter logs for errors, warnings, and critical issues"""
    error_pattern = r'(?i)(error|exception|fail|critical)'
    warning_pattern = r'(?i)(warn|warning)'
    lines = log_text.split('\n')
    filtered = [line for line in lines if re.search(error_pattern, line) or re.search(warning_pattern, line)]
    return '\n'.join(filtered)

def detect_error_categories(filtered_logs):
    """Categorize errors by type"""
    categories = defaultdict(list)
    lines = filtered_logs.split('\n')
    
    for line in lines:
        if line.strip():
            for category, pattern in ERROR_PATTERNS.items():
                if re.search(pattern, line):
                    categories[category].append(line)
    
    return categories

def calculate_severity(filtered_logs):
    """Calculate overall severity based on error frequency and keywords"""
    lines = filtered_logs.split('\n')
    severities = []
    
    for line in lines:
        for keyword, severity in SEVERITY_KEYWORDS.items():
            if re.search(r'\b' + keyword + r'\b', line, re.IGNORECASE):
                severities.append(severity)
    
    if not severities:
        return 1
    
    avg_severity = sum(severities) / len(severities)
    return min(5, max(1, int(avg_severity)))

def detect_anomalies(filtered_logs):
    """Detect anomalous patterns in logs"""
    lines = filtered_logs.split('\n')
    anomalies = []
    
    # Frequency analysis
    error_count = len([l for l in lines if re.search(r'(?i)error', l)])
    warning_count = len([l for l in lines if re.search(r'(?i)warning', l)])
    critical_count = len([l for l in lines if re.search(r'(?i)critical', l)])
    
    if critical_count > 2:
        anomalies.append(f"Multiple critical errors ({critical_count}) detected - high severity incident")
    
    if error_count > 5:
        anomalies.append(f"High error frequency ({error_count} errors) suggests cascading failures")
    
    if warning_count > 3 and error_count > 0:
        anomalies.append("Warnings preceded errors - may indicate early warning signs ignored")
    
    # Pattern correlation
    if re.search(r'(?i)(timeout|connection)', filtered_logs) and re.search(r'(?i)(retry|reconnect)', filtered_logs):
        anomalies.append("Connection retry pattern detected - suggests intermittent connectivity issues")
    
    if re.search(r'(?i)memory', filtered_logs) and re.search(r'(?i)(slow|lag|timeout)', filtered_logs):
        anomalies.append("Memory pressure may be causing performance degradation")
    
    return anomalies

def identify_root_causes(categories, filtered_logs):
    """Identify probable root causes based on error patterns"""
    root_causes = []
    
    if 'database' in categories and len(categories['database']) > 0:
        if any(re.search(r'(?i)timeout', line) for line in categories['database']):
            root_causes.append("Database connection timeouts - likely network latency or resource exhaustion")
        else:
            root_causes.append("Database connectivity failure - check connection strings and network access")
    
    if 'memory' in categories and len(categories['memory']) > 0:
        root_causes.append("Memory exhaustion detected - application may have a memory leak or insufficient heap allocation")
    
    if 'network' in categories and len(categories['network']) > 0:
        root_causes.append("Network connectivity issues - check firewall rules, DNS resolution, and service availability")
    
    if 'auth' in categories and len(categories['auth']) > 0:
        root_causes.append("Authentication/authorization failures - verify credentials and permissions")
    
    if 'io' in categories and len(categories['io']) > 0:
        root_causes.append("Disk I/O issues - check disk space, permissions, and system I/O performance")
    
    if 'performance' in categories and len(categories['performance']) > 0:
        root_causes.append("System performance degradation - check CPU/memory/disk usage and optimize queries")
    
    if 'service' in categories and len(categories['service']) > 0:
        root_causes.append("Service failure or crash - review logs for preceding errors and resource constraints")
    
    if not root_causes:
        root_causes.append("Unknown root cause - manual investigation required")
    
    return root_causes

def generate_remediation_steps(categories, severity):
    """Generate specific remediation steps based on error types"""
    steps = []
    
    if 'database' in categories:
        steps.extend([
            "Verify database connection strings and network connectivity",
            "Check database server status and resource utilization",
            "Review database logs for blocked queries or lock conflicts",
            "Consider implementing connection pooling and retry logic"
        ])
    
    if 'memory' in categories:
        steps.extend([
            "Increase heap memory allocation or container memory limits",
            "Profile application for memory leaks using memory analysis tools",
            "Implement garbage collection tuning or memory optimization",
            "Review for objects being kept in memory unnecessarily"
        ])
    
    if 'network' in categories:
        steps.extend([
            "Verify network connectivity and DNS resolution",
            "Check firewall rules and security group settings",
            "Implement circuit breaker pattern for external service calls",
            "Add comprehensive logging for network operations"
        ])
    
    if 'auth' in categories:
        steps.extend([
            "Reset and verify authentication credentials",
            "Check user roles and permission assignments",
            "Review access logs for unauthorized attempts",
            "Implement MFA and audit access controls"
        ])
    
    if 'performance' in categories:
        steps.extend([
            "Analyze slow queries and optimize database indexes",
            "Implement caching strategies for frequently accessed data",
            "Monitor CPU and memory usage during peak loads",
            "Consider horizontal scaling or load balancing"
        ])
    
    # Add general steps
    if not steps:
        steps.append("Review application and system logs for detailed error context")
    
    steps.append("Monitor system after fix to ensure issue is resolved")
    
    return steps

def analyze_logs(filtered_logs):
    """Main analysis function using hybrid rule-based + pattern recognition"""
    if not filtered_logs.strip():
        return "No errors or warnings to analyze."
    
    # Stage 1: Categorize errors
    categories = detect_error_categories(filtered_logs)
    
    # Stage 2: Detect anomalies
    anomalies = detect_anomalies(filtered_logs)
    
    # Stage 3: Calculate severity
    severity = calculate_severity(filtered_logs)
    severity_text = {5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Info"}[severity]
    
    # Stage 4: Identify root causes
    root_causes = identify_root_causes(categories, filtered_logs)
    
    # Stage 5: Generate remediation
    remediation = generate_remediation_steps(categories, severity)
    
    # Stage 6: Format report
    report = f"""**Incident Summary Report**

**Severity Level:** {severity_text} (Level {severity}/5)

**Error Categories Detected:**
"""
    
    for category, lines in categories.items():
        report += f"- {category.upper()}: {len(lines)} occurrence(s)\n"
    
    report += f"""
**Anomalous Patterns Detected:**
"""
    for anomaly in anomalies:
        report += f"- {anomaly}\n"
    
    report += f"""
**Probable Root Causes:**
"""
    for i, cause in enumerate(root_causes, 1):
        report += f"{i}. {cause}\n"
    
    report += f"""
**Remediation Steps:**
"""
    for i, step in enumerate(remediation, 1):
        report += f"{i}. {step}\n"
    
    report += f"""
**Analysis Method:** Hybrid rule-based + pattern recognition system
**Lines Analyzed:** {len(filtered_logs.split(chr(10)))}
**Analysis Timestamp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
    
    return report