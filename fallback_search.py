"""
Fallback Search Module - Google Dorking & GitHub Search API
When content is not found in hardcoded repos, this module:
1. Uses GitHub Search API to search all of GitHub
2. Uses Google Dorking (programmatic scraping) to find labs/payloads/tools

Used by: cheatsheet, labs, and tools commands as fallback
"""

import aiohttp
import re
import os
from typing import List, Dict, Optional, Tuple
from urllib.parse import quote_plus, urlencode
from dotenv import load_dotenv

load_dotenv()
GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')

# =================== GITHUB SEARCH API ===================

async def github_search_code(query: str, language: str = "markdown", per_page: int = 5) -> List[Dict]:
    """
    Search ALL of GitHub for code matching query.
    Uses GitHub Code Search API.
    Returns list of {filename, repo, path, url, content_preview}
    """
    url = "https://api.github.com/search/code"
    params = {
        "q": f"{query} language:{language}",
        "per_page": per_page,
        "sort": "indexed"
    }
    headers = {
        "Accept": "application/vnd.github.v3+json"
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, params=params,
                                   timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status != 200:
                    print(f"⚠️ GitHub Code Search error: {resp.status}")
                    return []
                
                data = await resp.json()
                results = []
                
                for item in data.get("items", [])[:per_page]:
                    results.append({
                        "filename": item.get("name", ""),
                        "repo": item.get("repository", {}).get("full_name", ""),
                        "path": item.get("path", ""),
                        "url": item.get("html_url", ""),
                        "raw_url": f"https://raw.githubusercontent.com/{item.get('repository', {}).get('full_name', '')}/master/{item.get('path', '')}"
                    })
                
                return results
                
    except Exception as e:
        print(f"❌ GitHub Code Search error: {e}")
        return []


async def github_search_repos(query: str, per_page: int = 5) -> List[Dict]:
    """
    Search GitHub repos matching query.
    Returns list of {name, full_name, url, description, stars}
    """
    url = "https://api.github.com/search/repositories"
    params = {
        "q": query,
        "per_page": per_page,
        "sort": "stars",
        "order": "desc"
    }
    headers = {
        "Accept": "application/vnd.github.v3+json"
    }
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, params=params,
                                   timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status != 200:
                    print(f"⚠️ GitHub Repo Search error: {resp.status}")
                    return []
                
                data = await resp.json()
                results = []
                
                for item in data.get("items", [])[:per_page]:
                    results.append({
                        "name": item.get("name", ""),
                        "full_name": item.get("full_name", ""),
                        "url": item.get("html_url", ""),
                        "description": item.get("description", "") or "",
                        "stars": item.get("stargazers_count", 0)
                    })
                
                return results
                
    except Exception as e:
        print(f"❌ GitHub Repo Search error: {e}")
        return []


async def github_fetch_raw_content(raw_url: str, max_chars: int = 10000) -> Optional[str]:
    """Fetch raw content from a GitHub raw URL"""
    try:
        headers = {}
        if GITHUB_TOKEN:
            headers["Authorization"] = f"token {GITHUB_TOKEN}"
        
        async with aiohttp.ClientSession() as session:
            async with session.get(raw_url, headers=headers,
                                   timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    return content[:max_chars]
                return None
    except Exception as e:
        print(f"Error fetching raw content: {e}")
        return None


# =================== GOOGLE DORK SCRAPER ===================

async def google_dork_search(dork_query: str, num_results: int = 10) -> List[Dict]:
    """
    Perform Google Dork search programmatically.
    Scrapes Google search results page.
    Returns list of {title, url, snippet}
    """
    search_url = "https://www.google.com/search"
    params = {
        "q": dork_query,
        "num": num_results
    }
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5"
    }
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(search_url, headers=headers, params=params,
                                   timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status != 200:
                    print(f"⚠️ Google search HTTP {resp.status}")
                    return []
                
                html = await resp.text()
                return _parse_google_results(html)
                
    except Exception as e:
        print(f"❌ Google Dork error: {e}")
        return []


def _parse_google_results(html: str) -> List[Dict]:
    """Parse Google search results from HTML without BeautifulSoup"""
    results = []
    
    # Pattern 1: Extract links from <a href="/url?q=..." patterns (Google redirect URLs)
    url_pattern = r'<a[^>]+href="/url\?q=(https?://[^&"]+)[^"]*"[^>]*>'
    urls_found = re.findall(url_pattern, html)
    
    # Pattern 2: Extract <h3> tags for titles (they follow the <a> tags)
    title_pattern = r'<h3[^>]*>(.*?)</h3>'
    titles_found = re.findall(title_pattern, html)
    
    # Pattern 3: Extract snippet text from result descriptions
    snippet_pattern = r'<span[^>]*class="[^"]*"[^>]*>(?:<em>)?(.*?)(?:</em>)?</span>'
    
    # Clean HTML tags from titles
    def clean_html(text):
        return re.sub(r'<[^>]+>', '', text).strip()
    
    # Filter out Google's own URLs
    filtered_urls = []
    for url in urls_found:
        if not any(skip in url for skip in ['google.com', 'googleapis.com', 'gstatic.com', 'youtube.com/results']):
            filtered_urls.append(url)
    
    clean_titles = [clean_html(t) for t in titles_found]
    
    # Combine - pair URLs with titles
    for i in range(min(len(filtered_urls), 10)):
        result = {
            "url": filtered_urls[i],
            "title": clean_titles[i] if i < len(clean_titles) else "No title",
            "snippet": ""
        }
        results.append(result)
    
    return results


# =================== SPECIALIZED SEARCH FUNCTIONS ===================

async def search_labs_google(topic: str, platform: str = "all") -> List[Dict]:
    """
    Google Dork search for CTF labs.
    Returns list of {name, url, platform, type}
    """
    dork_queries = []
    
    if platform in ["paid", "all"]:
        dork_queries.append(f'site:hackthebox.com "{topic}"')
        dork_queries.append(f'site:hackthebox.eu "{topic}" machine')
    
    if platform in ["free", "all"]:
        dork_queries.append(f'site:tryhackme.com "{topic}" room')
    
    # General CTF labs dork
    dork_queries.append(f'"{topic}" CTF lab walkthrough site:github.com')
    
    all_labs = []
    
    for dork in dork_queries:
        results = await google_dork_search(dork, num_results=5)
        
        for r in results:
            url = r.get("url", "")
            title = r.get("title", "Unknown")
            
            # Determine platform from URL
            if "tryhackme.com" in url:
                plat = "TryHackMe"
                lab_type = "room"
            elif "hackthebox" in url:
                plat = "HackTheBox"
                lab_type = "machine"
            elif "portswigger.net" in url:
                plat = "PortSwigger"
                lab_type = "lab"
            elif "github.com" in url:
                plat = "GitHub"
                lab_type = "walkthrough"
            else:
                plat = "Other"
                lab_type = "challenge"
            
            # Avoid duplicates
            if not any(lab["url"] == url for lab in all_labs):
                all_labs.append({
                    "name": title[:60],
                    "url": url,
                    "platform": plat,
                    "type": lab_type
                })
    
    return all_labs


async def search_payloads_fallback(vulnerability: str) -> Tuple[str, str]:
    """
    Fallback search for payloads when hardcoded repos don't have them.
    1. GitHub Code Search for payload files
    2. Google Dork for cheatsheets
    Returns (combined_content, extracted_payloads)
    """
    all_content = []
    
    # === Step 1: GitHub Code Search ===
    search_queries = [
        f"{vulnerability} payload",
        f"{vulnerability} cheatsheet",
        f"{vulnerability} exploit bypass"
    ]
    
    for query in search_queries:
        code_results = await github_search_code(query, language="markdown", per_page=3)
        
        for result in code_results:
            raw_url = result.get("raw_url", "")
            if raw_url:
                content = await github_fetch_raw_content(raw_url, max_chars=5000)
                if content and len(content) > 100:
                    all_content.append(f"--- {result['repo']} / {result['filename']} ---\n{content}")
                    print(f"📥 Fallback: Found {vulnerability} content in {result['repo']}")
        
        if all_content:
            break  # Got results, no need for more queries
    
    # === Step 2: Google Dork search if GitHub Search didn't find enough ===
    if len(all_content) < 2:
        dork_queries = [
            f'"{vulnerability}" payload cheatsheet filetype:md site:github.com',
            f'"{vulnerability}" payload list site:github.com',
        ]
        
        for dork in dork_queries:
            dork_results = await google_dork_search(dork, num_results=5)
            
            for r in dork_results:
                url = r.get("url", "")
                # If it's a GitHub raw/blob URL, try to fetch content
                if "github.com" in url and any(ext in url for ext in [".md", "README", "blob"]):
                    # Convert blob URL to raw URL
                    raw = url.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
                    content = await github_fetch_raw_content(raw, max_chars=5000)
                    if content and len(content) > 100:
                        all_content.append(f"--- Google Dork Result ---\n{content}")
                        print(f"📥 Dork Fallback: Found {vulnerability} content from {url}")
            
            if all_content:
                break
    
    # Combine all content
    combined = "\n\n".join(all_content)
    
    # Extract code blocks as payloads
    payloads = _extract_code_blocks(combined)
    
    return combined, "\n\n".join(payloads[:30])


async def search_exploits_fallback(query: str) -> List[Dict]:
    """
    Search GitHub for exploits/PoCs.
    Returns list of {title, description, url, cve, source}
    """
    # Search Repos first
    repos = await github_search_repos(f"{query} exploit poc", per_page=10)
    
    exploits = []
    for repo in repos:
        # Try to extract CVE from name or description
        cve_match = re.search(r'CVE-\d{4}-\d{4,}', repo["name"] + " " + repo["description"], re.IGNORECASE)
        cve = cve_match.group(0).upper() if cve_match else None
        
        exploits.append({
            "title": repo["name"],
            "description": repo["description"][:100] if repo["description"] else "Exploit/PoC Repository",
            "url": repo["url"],
            "cve": cve,
            "source": "github_search"
        })
        
    return exploits[:10]


async def search_tools_fallback(query: str) -> List[Dict]:
    """
    Fallback search for tools when PDF doesn't have them.
    Uses GitHub Search API to find relevant tools/repos.
    """
    # GitHub Repo Search for tools
    search_query = f"{query} security tool"
    repos = await github_search_repos(search_query, per_page=10)
    
    tools = []
    for repo in repos:
        tools.append({
            "name": repo["name"],
            "description": repo["description"][:100] if repo["description"] else "Security tool",
            "category": query.title(),
            "link": repo["url"],
            "purpose": f"⭐ {repo['stars']} stars",
            "source": "github_search"
        })
    
    # Also try Google Dork for tools
    if len(tools) < 5:
        dork = f'"{query}" security tool site:github.com'
        dork_results = await google_dork_search(dork, num_results=5)
        
        for r in dork_results:
            url = r.get("url", "")
            title = r.get("title", "Unknown Tool")
            if "github.com" in url and not any(t["link"] == url for t in tools):
                tools.append({
                    "name": title[:40],
                    "description": f"Found via Google Dork search",
                    "category": query.title(),
                    "link": url,
                    "purpose": "Security Testing",
                    "source": "google_dork"
                })
    
    return tools[:10]


def _extract_code_blocks(markdown_content: str) -> List[str]:
    """Extract code blocks from markdown content"""
    # Match code blocks with ```
    pattern = r'```(?:\w+)?\n(.*?)```'
    matches = re.findall(pattern, markdown_content, re.DOTALL)
    
    # Also match inline code (for one-liners)
    inline_pattern = r'`([^`\n]{10,})`'
    inline_matches = re.findall(inline_pattern, markdown_content)
    
    all_payloads = matches + inline_matches
    
    # Clean and filter
    cleaned = []
    for payload in all_payloads:
        payload = payload.strip()
        if 5 < len(payload) < 2000:
            cleaned.append(payload)
    
    return cleaned


def init_fallback_search():
    """Initialize fallback search module"""
    global GITHUB_TOKEN
    GITHUB_TOKEN = os.getenv('GITHUB_TOKEN')
    print("✅ Fallback Search module initialized (GitHub API + Google Dork)")
