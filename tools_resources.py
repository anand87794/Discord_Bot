"""
Tools and Resources Module
Parses Bug Bounty Tools PDF and provides search functionality
"""

import PyPDF2
import re
from typing import List, Dict
import os

TOOLS_PDF_PATH = "tools and resources/Bug Bounty Tools.pdf"

# Cached tools data
_tools_cache = None

def parse_bug_bounty_tools_pdf() -> Dict[str, List[Dict]]:
    """Parse the Bug Bounty Tools PDF and extract tools with links"""
    global _tools_cache
    
    if _tools_cache:
        return _tools_cache
    
    tools_by_category = {
        "Subdomain Enumeration": [],
        "Port Scanning": [],
        "Screenshots": [],
        "Content Discovery": [],
        "Fuzzing": [],
        "SQL Injection": [],
        "XSS": [],
        "SSRF": [],
        "Command Injection": [],
        "CORS": [],
        "CSRF": [],
        "Directory Traversal": [],
        "File Inclusion": [],
        "Open Redirect": [],
        "Recon": [],
        "Exploitation": [],
        "Miscellaneous": []
    }
    
    try:
        if not os.path.exists(TOOLS_PDF_PATH):
            print(f"⚠️ PDF not found: {TOOLS_PDF_PATH}")
            return tools_by_category
        
        with open(TOOLS_PDF_PATH, 'rb') as pdf_file:
            reader = PyPDF2.PdfReader(pdf_file)
            full_text = ""
            
            # Extract all text
            for page in reader.pages:
                full_text += page.extract_text() + "\n"
            
            # Parse tools with GitHub links
            # Pattern: tool_name (https://github.com/...)
            pattern = r'([a-zA-Z0-9_\-\.]+)\s*\(https://github\.com/([^)]+)\)'
            matches = re.finditer(pattern, full_text)
            
            current_category = "Miscellaneous"
            
            for match in matches:
                tool_name = match.group(1).strip()
                github_path = match.group(2).strip()
                github_link = f"https://github.com/{github_path}"
                
                # Try to determine category from context
                start_pos = max(0, match.start() - 200)
                context = full_text[start_pos:match.start()]
                
                # Category detection
                if "Subdomain" in context or "subdomain" in tool_name.lower():
                    current_category = "Subdomain Enumeration"
                elif "Port" in context or "scan" in tool_name.lower():
                    current_category = "Port Scanning"
                elif "Screenshot" in context or "screenshot" in tool_name.lower():
                    current_category = "Screenshots"
                elif "Fuzz" in context or "fuzz" in tool_name.lower():
                    current_category = "Fuzzing"
                elif "SQL" in context or "sql" in tool_name.lower():
                    current_category = "SQL Injection"
                elif "XSS" in context or "xss" in tool_name.lower():
                    current_category = "XSS"
                elif "SSRF" in context:
                    current_category = "SSRF"
                elif "Command" in context or "command" in tool_name.lower():
                    current_category = "Command Injection"
                elif "CORS" in context:
                    current_category = "CORS"
                elif "CSRF" in context:
                    current_category = "CSRF"
                elif "Traversal" in context or "lfi" in tool_name.lower():
                    current_category = "Directory Traversal"
                elif "Inclusion" in context or "rfi" in tool_name.lower():
                    current_category = "File Inclusion"
                elif "Redirect" in context:
                    current_category = "Open Redirect"
                elif "Content" in context or "discovery" in tool_name.lower():
                    current_category = "Content Discovery"
                
                # Generate description based on tool name and category
                description = generate_tool_description(tool_name, current_category)
                
                tool_data = {
                    "name": tool_name,
                    "description": description,
                    "category": current_category,
                    "link": github_link,
                    "purpose": get_tool_purpose(current_category)
                }
                
                tools_by_category[current_category].append(tool_data)
        
        _tools_cache = tools_by_category
        print(f"✅ Parsed {sum(len(v) for v in tools_by_category.values())} tools from PDF")
        
    except Exception as e:
        print(f"❌ Error parsing PDF: {e}")
    
    return tools_by_category

def generate_tool_description(tool_name: str, category: str) -> str:
    """Generate concise description based on tool name and category"""
    descriptions = {
        "Subdomain Enumeration": f"Discovers subdomains for target domains",
        "Port Scanning": f"Scans network ports and services",
        "Screenshots": f"Captures website screenshots for visual recon",
        "Content Discovery": f"Finds hidden files and directories",
        "Fuzzing": f"Automated fuzzing for web vulnerabilities",
        "SQL Injection": f"Tests and exploits SQL injection flaws",
        "XSS": f"Detects cross-site scripting vulnerabilities",
        "SSRF": f"Tests for server-side request forgery",
        "Command Injection": f"Identifies command injection vulnerabilities",
        "CORS": f"Tests CORS misconfigurations",
        "CSRF": f"Tests cross-site request forgery vulnerabilities",
        "Directory Traversal": f"Tests path traversal vulnerabilities",
        "File Inclusion": f"Tests local/remote file inclusion flaws",
        "Open Redirect": f"Identifies open redirect vulnerabilities",
        "Recon": f"Reconnaissance and information gathering",
        "Exploitation": f"Security testing and exploitation",
        "Miscellaneous": f"Bug bounty and security testing tool"
    }
    
    return descriptions.get(category, "Security testing tool")

def get_tool_purpose(category: str) -> str:
    """Get the purpose/work of tool based on category"""
    purposes = {
        "Subdomain Enumeration": "Reconnaissance",
        "Port Scanning": "Network Scanning",
        "Screenshots": "Visual Recon",
        "Content Discovery": "Directory Bruteforce",
        "Fuzzing": "Vulnerability Discovery",
        "SQL Injection": "Database Exploitation",
        "XSS": "Client-Side Exploitation",
        "SSRF": "Server-Side Exploitation",
        "Command Injection": "Command Execution",
        "CORS": "Security Testing",
        "CSRF": "Security Testing",
        "Directory Traversal": "File Access",
        "File Inclusion": "Code Execution",
        "Open Redirect": "Phishing/Redirection",
        "Recon": "Information Gathering",
        "Exploitation": "Vulnerability Exploitation",
        "Miscellaneous": "Security Testing"
    }
    
    return purposes.get(category, "Security Testing")

def search_tools(query: str) -> List[Dict]:
    """Search tools by keyword in name, description, or category"""
    tools_data = parse_bug_bounty_tools_pdf()
    results = []
    
    query_lower = query.lower()
    
    for category, tools in tools_data.items():
        for tool in tools:
            # Search in name, description, category, purpose
            if (query_lower in tool["name"].lower() or 
                query_lower in tool["description"].lower() or
                query_lower in tool["category"].lower() or
                query_lower in tool["purpose"].lower()):
                
                results.append(tool)
    
    return results[:10]  # Limit to 10 results

def get_all_categories() -> List[str]:
    """Get list of all tool categories"""
    tools_data = parse_bug_bounty_tools_pdf()
    return [cat for cat, tools in tools_data.items() if tools]

def init_tools_module():
    """Initialize the tools module by parsing PDF"""
    print("📋 Initializing Tools & Resources module...")
    tools_data = parse_bug_bounty_tools_pdf()
    total_tools = sum(len(v) for v in tools_data.values())
    print(f"✅ Loaded {total_tools} tools from Bug Bounty Tools PDF")
