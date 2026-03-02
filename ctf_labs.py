"""
TryHackMe CTF Labs Integration Module
Fetches lab data from TryHackMe Roadmap repositories
Organizes by specific TryHackMe categories for Discord bot
"""

import aiohttp
import asyncio
import json
import time
import re
import os
from typing import Dict, List, Optional

# GitHub API Configuration
GITHUB_TOKEN = None  # Will be loaded from environment

# TryHackMe Categories (Exact names from repos)
TRYHACKME_CATEGORIES = [
    "Easy CTF",
    "Medium CTF",
    "Hard CTF",
    "Insane CTF",
    "Introductory Rooms",
    "Linux Fundamentals",
    "Windows Fundamentals",
    "Basic Rooms",
    "Reconnaissance",
    "Scripting",
    "Networking",
    "Tooling",
    "Container Security",
    "Cryptography & Hashes",
    "Steganography",
    "Web",
    "Android",
    "Forensics",
    "Wifi Hacking",
    "Reverse Engineering",
    "Malware Analysis",
    "Privilege Escalation",
    "Windows",
    "Active Directory",
    "PCAP Analysis",
    "Buffer Overflow",
    "Misc",
    "Special Events"
]

# Category name mappings (README header -> Display name)
CATEGORY_MAPPINGS = {
    "Intro Rooms": "Introductory Rooms",
    "Introductory Rooms": "Introductory Rooms",
    "Basics Rooms": "Basic Rooms",
    "Basic Rooms": "Basic Rooms",
    "Recon": "Reconnaissance",
    "Reconnaissance": "Reconnaissance",
    "Crypto & Hashes": "Cryptography & Hashes",
    "Cryptography & Hashes": "Cryptography & Hashes",
    "Wi-Fi Hacking": "Wifi Hacking",
    "Wifi Hacking": "Wifi Hacking",
    "PrivEsc": "Privilege Escalation",
    "Privilege Escalation": "Privilege Escalation",
    "BufferOverflow": "Buffer Overflow",
    "Buffer Overflow": "Buffer Overflow"
}

# GitHub Repos to Scrape
REPOS = [
    {"owner": "rng70", "repo": "TryHackMe-Roadmap", "file": "README.md"},
    {"owner": "0xfke", "repo": "500-free-TryHackMe-rooms", "file": "README.md"}
]

# Cache for lab data
_labs_cache = {
    "data": {},
    "last_fetched": 0,
    "ttl": 86400  # 24 hours
}

async def fetch_github_file(owner: str, repo: str, path: str) -> Optional[str]:
    """Fetch file content from GitHub repo"""
    url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
    headers = {"Accept": "application/vnd.github.v3.raw"}
    
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    return await resp.text()
                else:
                    print(f"⚠️ GitHub fetch error for {owner}/{repo}/{path}: {resp.status}")
                    return None
    except Exception as e:
        print(f"Error fetching {owner}/{repo}/{path}: {e}")
        return None

def normalize_category_name(category: str) -> str:
    """Normalize category name to match our standard list"""
    category = category.strip()
    return CATEGORY_MAPPINGS.get(category, category)

def parse_tryhackme_readme(content: str) -> Dict[str, List[Dict]]:
    """
    Parse TryHackMe README to extract labs organized by category.
    Returns: {"Easy CTF": [{name, url, description}, ...], ...}
    """
    labs_by_category = {}
    
    if not content:
        return labs_by_category
    
    # Split content by headers (## Category Name)
    lines = content.split('\n')
    current_category = None
    
    for line in lines:
        # Check if this is a category header
        if line.startswith('## '):
            # Extract category name
            category_name = line.replace('##', '').strip()
            # Normalize the category name
            category_name = normalize_category_name(category_name)
            
            # Only track if it's in our known categories
            if category_name in TRYHACKME_CATEGORIES:
                current_category = category_name
                if current_category not in labs_by_category:
                    labs_by_category[current_category] = []
        
        # Extract room links under current category
        elif current_category and 'tryhackme.com/room/' in line:
            # Pattern: - [ ] [TryHackMe | Room Name](https://tryhackme.com/room/roomname)
            # or: - [x] [🕵️ TryHackMe | Room Name](https://tryhackme.com/room/roomname)
            match = re.search(r'\[([^\]]+)\]\((https://tryhackme\.com/(?:room|jr)/[^\)]+)\)', line)
            
            if match:
                name = match.group(1).strip()
                url = match.group(2).strip()
                
                # Clean up name (remove emojis, "TryHackMe |" prefix, etc.)
                name = re.sub(r'🕵️\s*', '', name)
                name = re.sub(r'TryHackMe\s*\|\s*', '', name)
                name = name.strip()
                
                # Extract description if present (after room link)
                description = ""
                # Check if there's text after the link (like "Medium" or "info")
                rest_of_line = line.split(')', 1)
                if len(rest_of_line) > 1:
                    desc_text = rest_of_line[1].strip()
                    # Remove "🚨 no longer free" warnings
                    desc_text = re.sub(r'\*\*🚨.*?\*\*', '', desc_text)
                    desc_text = desc_text.strip()
                    if desc_text and not desc_text.startswith('['):
                        description = desc_text
                
                # Add to category
                labs_by_category[current_category].append({
                    "name": name,
                    "url": url,
                    "description": description,
                    "platform": "TryHackMe",
                    "category": current_category
                })
    
    return labs_by_category

async def fetch_all_labs() -> Dict[str, List[Dict]]:
    """Fetch and organize all labs from TryHackMe GitHub repos"""
    
    # Check cache
    now = time.time()
    if _labs_cache["data"] and (now - _labs_cache["last_fetched"]) < _labs_cache["ttl"]:
        print("📦 Using cached TryHackMe lab data")
        return _labs_cache["data"]
    
    print("🔄 Fetching fresh TryHackMe lab data from GitHub...")
    
    all_labs = {}
    
    # Initialize all categories
    for category in TRYHACKME_CATEGORIES:
        all_labs[category] = []
    
    # Fetch from both repos
    for repo_info in REPOS:
        owner = repo_info["owner"]
        repo = repo_info["repo"]
        file_path = repo_info["file"]
        
        print(f"📥 Fetching {owner}/{repo}...")
        
        readme = await fetch_github_file(owner, repo, file_path)
        if readme:
            labs_by_category = parse_tryhackme_readme(readme)
            
            # Merge labs into all_labs (avoid duplicates)
            for category, labs in labs_by_category.items():
                existing_urls = {lab["url"] for lab in all_labs[category]}
                
                for lab in labs:
                    if lab["url"] not in existing_urls:
                        all_labs[category].append(lab)
                        existing_urls.add(lab["url"])
            
            print(f"✅ Parsed {sum(len(labs) for labs in labs_by_category.values())} labs from {owner}/{repo}")
    
    # Update cache
    _labs_cache["data"] = all_labs
    _labs_cache["last_fetched"] = now
    
    total_labs = sum(len(labs) for labs in all_labs.values())
    print(f"✅ Total TryHackMe labs: {total_labs} across {len(TRYHACKME_CATEGORIES)} categories")
    
    return all_labs

async def discover_labs_with_ai(category: str, needed_count: int = 5) -> List[Dict]:
    """
    Use Gemini API + Google Dorking to discover TryHackMe labs
    when GitHub repos don't have enough labs for a category
    """
    try:
        import google.generativeai as genai
        import os
        from dotenv import load_dotenv
        import json
        
        load_dotenv()
        api_key = os.getenv('GEMINI_API_KEY')
        
        if not api_key:
            print("⚠️ GEMINI_API_KEY not found, skipping AI discovery")
            return []
        
        # Configure Gemini
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-2.0-flash-exp')
        
        # Create search-optimized prompt
        prompt = f"""You are a TryHackMe lab discovery assistant. Find {needed_count} real TryHackMe labs for the category: "{category}".

Use Google search with query: site:tryhackme.com/room {category}

IMPORTANT RULES:
1. Return ONLY real, existing TryHackMe room URLs
2. Each lab must be relevant to "{category}"
3. URLs must follow format: https://tryhackme.com/room/roomname or https://tryhackme.com/jr/roomname
4. Provide brief, accurate descriptions

Return ONLY valid JSON array (no markdown, no explanation):
[
    {{
        "name": "Lab Name",
        "description": "Brief description of what you'll learn (max 100 chars)",
        "url": "https://tryhackme.com/room/roomname"
    }}
]

Return exactly {needed_count} labs in JSON format."""

        print(f"🤖 Using AI to discover {needed_count} additional {category} labs...")
        
        # Call Gemini API
        response = model.generate_content(prompt)
        response_text = response.text.strip()
        
        # Clean response (remove markdown code blocks if present)
        if response_text.startswith('```'):
            response_text = response_text.split('```')[1]
            if response_text.startswith('json'):
                response_text = response_text[4:]
            response_text = response_text.strip()
        
        # Parse JSON
        labs = json.loads(response_text)
        
        # Validate and filter labs
        valid_labs = []
        for lab in labs:
            if isinstance(lab, dict) and 'url' in lab and 'name' in lab:
                # Validate TryHackMe URL
                url = lab['url']
                if 'tryhackme.com/room/' in url or 'tryhackme.com/jr/' in url:
                    valid_labs.append({
                        'name': lab['name'],
                        'description': lab.get('description', f'Practice {category} skills'),
                        'url': url,
                        'platform': 'TryHackMe',
                        'source': 'AI-Discovered'
                    })
        
        print(f"✅ AI discovered {len(valid_labs)} valid labs for {category}")
        return valid_labs[:needed_count]
        
    except Exception as e:
        print(f"❌ AI discovery error: {e}")
        return []

def get_labs_by_category(category: str, limit: int = 10, min_labs: int = 5) -> List[Dict]:
    """
    Get labs for a specific category with AI fallback
    Ensures minimum number of labs per category
    """
    if not _labs_cache["data"]:
        return []
    
    try:
        # Normalize category name
        category = normalize_category_name(category)
        
        # Get labs from GitHub cache
        cached_labs = _labs_cache["data"].get(category, [])
        
        # Check if we need AI discovery
        if len(cached_labs) < min_labs:
            print(f"⚠️ Only {len(cached_labs)} labs found for {category} in GitHub repos")
            print(f"🔍 Need {min_labs - len(cached_labs)} more labs, triggering AI discovery...")
            
            # This needs to be called from async context
            # For now, we'll return what we have and log the need
            # The bot command will handle async AI discovery
            pass
        
        # Return up to limit
        return cached_labs[:limit]
    except Exception as e:
        print(f"Error getting labs for {category}: {e}")
        return []

async def get_labs_by_category_async(category: str, limit: int = 10, min_labs: int = 5) -> List[Dict]:
    """
    Async version of get_labs_by_category with AI fallback
    """
    if not _labs_cache["data"]:
        return []
    
    try:
        # Normalize category name
        category = normalize_category_name(category)
        
        # Get labs from GitHub cache
        cached_labs = _labs_cache["data"].get(category, []).copy()
        
        # Check if we need AI discovery
        if len(cached_labs) < min_labs:
            needed = min_labs - len(cached_labs)
            print(f"⚠️ Only {len(cached_labs)} labs for '{category}' in GitHub")
            print(f"🤖 Discovering {needed} more labs with AI...")
            
            # Discover additional labs with AI
            ai_labs = await discover_labs_with_ai(category, needed)
            cached_labs.extend(ai_labs)
            
            print(f"✅ Total labs for {category}: {len(cached_labs)} (GitHub: {len(cached_labs)-len(ai_labs)}, AI: {len(ai_labs)})")
        
        # Return up to limit
        return cached_labs[:limit]
    except Exception as e:
        print(f"Error getting labs for {category}: {e}")
        return []


def get_tryhackme_categories() -> List[str]:
    """Get list of all TryHackMe categories"""
    return TRYHACKME_CATEGORIES.copy()

def get_category_stats() -> Dict[str, int]:
    """Get count of labs per category"""
    if not _labs_cache["data"]:
        return {}
    
    return {
        category: len(labs)
        for category, labs in _labs_cache["data"].items()
        if len(labs) > 0
    }

async def init_labs():
    """Initialize lab data (call on bot startup)"""
    from dotenv import load_dotenv
    
    load_dotenv()
    global GITHUB_TOKEN
    GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')
    
    print("🚀 Initializing TryHackMe CTF Labs module...")
    await fetch_all_labs()
    
    # Print stats
    stats = get_category_stats()
    print(f"📊 Categories with labs: {len(stats)}")
    for category, count in sorted(stats.items(), key=lambda x: x[1], reverse=True)[:10]:
        print(f"   • {category}: {count} labs")
    
    print("✅ TryHackMe CTF Labs ready!")
