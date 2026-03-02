"""
Unified Cheatsheet Module - Merges PayloadsAllTheThings + Multi-Repo Cheatsheets
Combines:
  1. PayloadsAllTheThings (swisskyrepo) - primary payload source
  2. Offensive-Security-Cheat-Sheet (Totes5706) - offensive payloads
  3. Web-Attack-Cheat-Sheet (riramar) - web attack payloads

Fallback: If none of the repos have content, uses GitHub Search API + Google Dorking
to find payloads from ALL of GitHub.

Displays 15-20 payloads in 3 categories: Basic, Bypass, Advanced
"""

import aiohttp
import re
import os
import sys
import time
import json
from typing import Dict, List, Tuple, Optional
from urllib.parse import quote
from dotenv import load_dotenv

# Fix Windows console encoding for emoji characters
if sys.stdout and hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, 'reconfigure'):
    try:
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

load_dotenv()
GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')

# =================== ALL REPOS (UNIFIED) ===================

# Primary repo: PayloadsAllTheThings
PRIMARY_REPO = {"owner": "swisskyrepo", "repo": "PayloadsAllTheThings", "branch": "master"}

# Additional cheatsheet repos
CHEATSHEET_REPOS = {
    "offensive": {"owner": "Totes5706", "repo": "Offensive-Security-Cheat-Sheet"},
    "web_attack": {"owner": "riramar", "repo": "Web-Attack-Cheat-Sheet"},
    "payloads": {"owner": "swisskyrepo", "repo": "PayloadsAllTheThings"}
}

# Vulnerability to file path mapping for cheatsheet repos
VULN_TO_PATH = {
    "sql injection": ["SQLi", "SQL-Injection", "sql", "SQL Injection"],
    "xss": ["XSS", "Cross-Site-Scripting", "cross site scripting", "XSS Injection"],
    "ssti": ["SSTI", "Server-Side-Template-Injection", "template", "Server Side Template Injection"],
    "command injection": ["Command-Injection", "command", "OS Command", "Command Injection"],
    "xxe": ["XXE", "XML-External-Entity", "XXE Injection"],
    "ssrf": ["SSRF", "Server-Side-Request-Forgery", "Server Side Request Forgery"],
    "lfi": ["LFI", "Local-File-Inclusion", "File Inclusion", "File Inclusion - Path Traversal"],
    "rfi": ["RFI", "Remote-File-Inclusion", "File Inclusion"],
    "file upload": ["File-Upload", "upload", "Upload Insecure Files"],
    "nosql": ["NoSQL", "NoSQL-Injection", "NoSQL Injection"],
    "ldap": ["LDAP", "LDAP-Injection", "LDAP Injection"],
    "csrf": ["CSRF", "Cross-Site Request Forgery"],
    "idor": ["IDOR", "Insecure Direct Object References"],
    "race condition": ["Race Condition", "race-condition"],
    "path traversal": ["Directory Traversal", "Path Traversal", "File Inclusion - Path Traversal"],
    "deserialization": ["Insecure Deserialization", "deserialization"],
    "jwt": ["JSON Web Token", "JWT"],
    "cors": ["CORS Misconfiguration", "CORS"],
    "crlf": ["CRLF Injection", "CRLF"],
    "graphql": ["GraphQL Injection", "GraphQL"],
    "prototype pollution": ["Prototype Pollution"],
    "open redirect": ["Open Redirect", "Open-Redirect"]
}

# Alias Map for common acronyms (used for PayloadsAllTheThings search)
ALIAS_MAP = {
    "ssti": "Server Side Template Injection",
    "lfi": "File Inclusion",
    "rfi": "File Inclusion",
    "rce": "Command Injection",
    "sqli": "SQL Injection",
    "xss": "XSS Injection",
    "xxe": "XXE Injection",
    "csrf": "CSRF Injection",
    "ssrf": "Server Side Request Forgery",
    "idor": "Insecure Direct Object References",
    "jwt": "JSON Web Token",
    "cors": "CORS Misconfiguration",
    "crlf": "CRLF Injection",
    "csv": "CSV Injection",
    "ldap": "LDAP Injection",
    "nosql": "NoSQL Injection",
    "xpath": "XPath Injection",
    "race": "Race Condition",
    "deserialization": "Insecure Deserialization",
    "smuggling": "HTTP Request Smuggling"
}

# API URLs for primary repo
API_BASE = f"https://api.github.com/repos/{PRIMARY_REPO['owner']}/{PRIMARY_REPO['repo']}/contents"
RAW_BASE = f"https://raw.githubusercontent.com/{PRIMARY_REPO['owner']}/{PRIMARY_REPO['repo']}/{PRIMARY_REPO['branch']}"

# Skip folders (not vulnerability topics)
SKIP_FOLDERS = {
    ".github", "_template_vuln", "_LEARNING_AND_SOCIALS",
    "Methodology and Resources"
}

# Cache file & memory cache for PayloadsAllTheThings topics
CACHE_FILE = "topics_cache.json"
_topics_cache = {
    "topics": [],
    "last_fetched": 0,
    "cache_duration": 86400  # 24 hours
}


# =================== CACHE MANAGEMENT ===================

def load_cache():
    """Load topics from disk cache"""
    global _topics_cache
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                _topics_cache["topics"] = data.get("topics", [])
                _topics_cache["last_fetched"] = data.get("last_fetched", 0)
                print(f"📂 Loaded {len(_topics_cache['topics'])} topics from disk cache.")
        except Exception as e:
            print(f"⚠️ Cache load error: {e}")

def save_cache():
    """Save topics to disk cache"""
    try:
        with open(CACHE_FILE, 'w', encoding='utf-8') as f:
            json.dump(_topics_cache, f)
        print("💾 Topics cached to disk.")
    except Exception as e:
        print(f"⚠️ Cache save error: {e}")

# Load cache on import
load_cache()


# =================== GITHUB HELPERS ===================

async def _github_fetch(url: str, headers: dict = None, as_json: bool = True):
    """Generic GitHub API fetch"""
    if headers is None:
        headers = {}
    headers.setdefault("Accept", "application/json")
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers,
                                   timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status == 200:
                    return await resp.json() if as_json else await resp.text()
                elif resp.status in (403, 429):
                    print(f"⚠️ GitHub Rate Limit Hit!")
                else:
                    print(f"⚠️ GitHub API error: {resp.status} for {url}")
                return None
    except Exception as e:
        print(f"❌ GitHub fetch error: {e}")
        return None


async def fetch_github_content(owner: str, repo: str, path: str) -> Optional[str]:
    """Fetch file content from GitHub repo"""
    url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
    headers = {"Accept": "application/vnd.github.v3.raw"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers,
                                   timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    return await resp.text()
                return None
    except Exception as e:
        print(f"Error fetching {owner}/{repo}/{path}: {e}")
        return None


async def search_repo_for_topic(owner: str, repo: str, topic: str) -> Optional[str]:
    """Search repository tree for relevant file based on topic"""
    data = None
    # Try master first, then main
    for branch in ["master", "main"]:
        url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        data = await _github_fetch(url)
        if data:
            break
    
    if not data:
        return None
    
    tree = data.get("tree", [])
    topic_lower = topic.lower()
    possible_paths = VULN_TO_PATH.get(topic_lower, [topic])
    
    for item in tree:
        path = item.get("path", "").lstrip("/")  # Strip leading slash to avoid double-slash in URL
        for keyword in possible_paths:
            if keyword.lower() in path.lower() and path.endswith((".md", ".txt")):
                return path
    
    return None


# =================== PAYLOADSALLTHETHINGS TOPICS ===================

async def get_topics():
    """Fetch all vulnerability topic folders from PayloadsAllTheThings"""
    now = time.time()
    
    if _topics_cache["topics"] and (now - _topics_cache["last_fetched"]) < _topics_cache["cache_duration"]:
        return _topics_cache["topics"]
    
    data = await _github_fetch(API_BASE)
    if not data:
        return _topics_cache["topics"]
    
    topics = []
    for item in data:
        if item["type"] == "dir" and item["name"] not in SKIP_FOLDERS:
            topics.append({
                "name": item["name"],
                "path": item["path"],
                "url": item.get("html_url", "")
            })
    
    if topics:
        _topics_cache["topics"] = topics
        _topics_cache["last_fetched"] = now
        save_cache()
        print(f"✅ {len(topics)} topics loaded from GitHub & cached")
        return topics
    
    return _topics_cache["topics"]


async def search_topics(query):
    """Search for matching topics with alias support and fuzzy matching"""
    topics = await get_topics()
    if not topics:
        return []
    
    query_lower = query.lower().strip()
    query_words = query_lower.split()
    matched = []
    
    # Check alias first
    target_names = []
    if query_lower in ALIAS_MAP:
        target_names.append(ALIAS_MAP[query_lower].lower())
    
    # 1. Exact Name / Alias Match (Highest Priority)
    for topic in topics:
        topic_lower = topic["name"].lower()
        if topic_lower in target_names:
            if topic not in matched:
                matched.append(topic)
        if query_lower == topic_lower:
            if topic not in matched:
                matched.insert(0, topic)
    
    # 2. Contains Query (Medium Priority)
    for topic in topics:
        topic_lower = topic["name"].lower()
        if query_lower in topic_lower:
            if topic not in matched:
                matched.append(topic)
    
    # 3. Word-by-word Match (Lowest Priority)
    for topic in topics:
        topic_lower = topic["name"].lower()
        if all(word in topic_lower for word in query_words) and len(query_words) > 1:
            if topic not in matched:
                matched.append(topic)
    
    return matched


async def fetch_content(topic_path, max_chars=12000):
    """Fetch topic README.md content from PayloadsAllTheThings"""
    try:
        folder_url = f"{API_BASE}/{quote(topic_path)}"
        data = await _github_fetch(folder_url)
        
        if not data:
            return None, "GitHub Error"
        
        # Find README.md or any .md file
        target_file = None
        for f in data:
            if f["name"].lower() == "readme.md":
                target_file = f
                break
        
        if not target_file:
            for f in data:
                if f["type"] == "file" and f["name"].lower().endswith(".md"):
                    target_file = f
                    break
        
        if not target_file:
            return None, "No markdown documentation found for this topic."
        
        # Fetch raw content
        download_url = target_file.get("download_url")
        if not download_url:
            download_url = f"{RAW_BASE}/{quote(topic_path)}/{quote(target_file['name'])}"
        
        async with aiohttp.ClientSession() as session:
            async with session.get(download_url,
                                   timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status != 200:
                    return None, "Failed to download file content."
                content = await resp.text()
                if len(content) > max_chars:
                    content = content[:max_chars] + f"\n\n... [Truncated. Full: {target_file.get('html_url', '')}]"
                return content, None
    
    except Exception as e:
        return None, f"Error: {str(e)}"


async def get_topics_list_formatted():
    """Format all topics for Discord embed"""
    topics = await get_topics()
    if not topics:
        return "⚠️ Topics loading... Try again in 30 seconds."
    
    categories = {
        "💉 Injection": [],
        "🔐 Auth & Access": [],
        "🌐 Web Generic": [],
        "📁 File System": [],
        "☁️ Cloud & API": [],
        "⚙️ Other": []
    }
    
    for topic in topics:
        name = topic["name"]
        name_lower = name.lower()
        if any(kw in name_lower for kw in ["injection", "sqli", "xss", "xxe", "ssti", "nosql", "ldap"]):
            categories["💉 Injection"].append(name)
        elif any(kw in name_lower for kw in ["auth", "oauth", "jwt", "token", "session", "bypass", "idor"]):
            categories["🔐 Auth & Access"].append(name)
        elif any(kw in name_lower for kw in ["web", "cors", "csrf", "ssrf", "smuggling", "headers"]):
            categories["🌐 Web Generic"].append(name)
        elif any(kw in name_lower for kw in ["file", "upload", "traversal", "lfi", "rfi"]):
            categories["📁 File System"].append(name)
        elif any(kw in name_lower for kw in ["api", "cloud", "aws", "azure", "docker", "kubernetes"]):
            categories["☁️ Cloud & API"].append(name)
        else:
            categories["⚙️ Other"].append(name)
    
    result = "**📚 Available Payloads:**\n"
    for cat_name, items in categories.items():
        if items:
            result += f"\n**{cat_name}**\n"
            result += ", ".join([f"`{item}`" for item in sorted(items)]) + "\n"
    result += "\nUse `/cheatsheet <topic>` to get payloads."
    return result


async def fetch_methodology(methodology_type="web"):
    """Fetch pentest methodology from Methodology and Resources folder"""
    return None, "Methodology fetch not fully optimized yet."


# =================== UNIFIED CHEATSHEET SEARCH ===================

def extract_code_blocks(markdown_content: str) -> List[str]:
    """Extract all code blocks from markdown"""
    pattern = r'```(?:\w+)?\n(.*?)```'
    matches = re.findall(pattern, markdown_content, re.DOTALL)
    
    inline_pattern = r'`([^`\n]{10,})`'
    inline_matches = re.findall(inline_pattern, markdown_content)
    
    all_payloads = matches + inline_matches
    
    cleaned = []
    for payload in all_payloads:
        payload = payload.strip()
        if 5 < len(payload) < 2000:
            cleaned.append(payload)
    
    return cleaned


async def fetch_payloads_unified(vulnerability: str) -> Tuple[str, str]:
    """
    UNIFIED payload fetch - searches ALL repos + PayloadsAllTheThings together.
    Order:
      1. PayloadsAllTheThings (primary - folder-based search)
      2. Offensive-Security-Cheat-Sheet (tree search)
      3. Web-Attack-Cheat-Sheet (tree search)
      4. FALLBACK: GitHub Search API + Google Dorking (when repos fail)
    
    Returns (combined_raw_content, extracted_payloads_text)
    """
    all_content = []
    source_repos = []
    
    # === STEP 1: PayloadsAllTheThings (Primary) ===
    matched_topics = await search_topics(vulnerability)
    if matched_topics:
        for topic in matched_topics[:2]:
            content, error = await fetch_content(topic["path"])
            if content:
                all_content.append(f"--- PayloadsAllTheThings / {topic['name']} ---\n{content}")
                source_repos.append("PayloadsAllTheThings")
                print(f"✅ Found {vulnerability} in PayloadsAllTheThings: {topic['name']}")
    
    # === STEP 2: Cheatsheet Repos (Offensive-Security + Web-Attack) ===
    for repo_key, repo_info in CHEATSHEET_REPOS.items():
        if repo_key == "payloads":  # Skip duplicate (already searched above)
            continue
        
        owner = repo_info["owner"]
        repo = repo_info["repo"]
        
        file_path = await search_repo_for_topic(owner, repo, vulnerability)
        if file_path:
            content = await fetch_github_content(owner, repo, file_path)
            if content:
                all_content.append(f"--- {owner}/{repo} / {file_path} ---\n{content}")
                source_repos.append(f"{owner}/{repo}")
                print(f"✅ Found {vulnerability} in {owner}/{repo}: {file_path}")
    
    # === STEP 3: FALLBACK - GitHub Search API + Google Dorking ===
    if not all_content:
        print(f"⚠️ No results in hardcoded repos for '{vulnerability}'. Using fallback search...")
        try:
            from fallback_search import search_payloads_fallback
            fallback_content, fallback_payloads = await search_payloads_fallback(vulnerability)
            if fallback_content:
                all_content.append(fallback_content)
                source_repos.append("GitHub Search + Google Dork")
                print(f"✅ Fallback found content for {vulnerability}")
            else:
                print(f"❌ Fallback search also returned no content for '{vulnerability}'")
        except Exception as e:
            print(f"❌ Fallback search failed: {e}")
    
    # Combine all content
    combined_raw_content = "\n\n".join(all_content)
    
    # Extract payloads from all sources
    all_payloads_text = []
    if combined_raw_content:
        extracted = extract_code_blocks(combined_raw_content)
        all_payloads_text.extend(extracted)
        print(f"✅ Extracted {len(extracted)} payloads from raw content.")
    
    return combined_raw_content, all_payloads_text[:30]


async def clean_payloads_with_ai(raw_payloads: str, vulnerability: str, ai_function) -> str:
    """Use AI to clean and categorize payloads into 3 sections"""
    
    prompt = f"""You are a payload extraction engine. Extract ONLY executable payloads for {vulnerability}.

SOURCE PAYLOADS:
{raw_payloads[:8000]}

TASK:
Extract 15-20 BEST payloads and organize in 3 categories:
1. Basic (5-7 payloads) - Simple, foundational attacks
2. Bypass (5-7 payloads) - WAF/filter evasion techniques  
3. Advanced (5-6 payloads) - Complex exploitation

FORMAT:
### Basic
```
<payload>
```
→ <4-5 word description>

### Bypass
```
<payload>
```
→ <4-5 word description>

### Advanced
```
<payload>
```
→ <4-5 word description>

RULES:
- ONLY payloads (no explanations, no theory, no URLs)
- Each payload in separate code block
- Maximum 5 words per description
- NO markdown except code blocks and →
- NO "Note:", "Example:", "Explanation:" text
- TOTAL: 15-20 payloads across all sections"""

    response, _ = await ai_function(prompt)
    return response


# =================== AUTOCOMPLETE DATA ===================

def get_vulnerabilities() -> List[str]:
    """Get list of supported vulnerabilities for autocomplete"""
    return [
        "SQL Injection",
        "Cross-Site Scripting (XSS)",
        "Server-Side Template Injection (SSTI)",
        "Command Injection",
        "XXE Injection",
        "SSRF",
        "Local File Inclusion (LFI)",
        "Remote File Inclusion (RFI)",
        "File Upload Bypass",
        "NoSQL Injection",
        "LDAP Injection",
        "Path Traversal",
        "CSRF",
        "IDOR",
        "Race Condition",
        "Insecure Deserialization",
        "JWT Attack",
        "CORS Misconfiguration",
        "CRLF Injection",
        "GraphQL Injection",
        "Prototype Pollution",
        "Open Redirect",
        "HTTP Request Smuggling"
    ]


# =================== INIT ===================

def init_cheatsheet():
    """Initialize unified cheatsheet module"""
    global GITHUB_TOKEN
    GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')
    print("✅ Unified Cheatsheet module initialized (PayloadsAllTheThings + Multi-Repo + Fallback)")
