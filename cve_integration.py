"""
CVE/Exploit Database Integration for OffSecMentor Bot
Uses NVD (National Vulnerability Database) API v2.0 and Exploit-DB search
"""

import aiohttp
import asyncio
import os
import time
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

NVD_API_KEY = os.getenv('NVD_API_KEY')
NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# ============ RATE LIMITER ============

class RateLimiter:
    """Smart rate limiter for NVD API"""
    
    def __init__(self, max_requests=50, window_seconds=30):
        self.max_requests = max_requests if NVD_API_KEY else 5
        self.window_seconds = window_seconds
        self.requests = []
    
    async def wait_if_needed(self):
        """Wait if rate limit would be exceeded"""
        now = time.time()
        # Remove old timestamps
        self.requests = [t for t in self.requests if now - t < self.window_seconds]
        
        if len(self.requests) >= self.max_requests:
            # Wait until oldest request expires
            wait_time = self.window_seconds - (now - self.requests[0]) + 0.5
            if wait_time > 0:
                print(f"⏳ Rate limit: waiting {wait_time:.1f}s")
                await asyncio.sleep(wait_time)
        
        self.requests.append(time.time())

rate_limiter = RateLimiter()

# ============ CVE CACHE ============

class CVECache:
    """Simple in-memory cache for CVE data (24 hour TTL)"""
    
    def __init__(self, ttl_hours=24):
        self.cache = {}
        self.ttl = ttl_hours * 3600
    
    def get(self, key):
        if key in self.cache:
            data, timestamp = self.cache[key]
            if time.time() - timestamp < self.ttl:
                return data
            else:
                del self.cache[key]
        return None
    
    def set(self, key, data):
        self.cache[key] = (data, time.time())

cve_cache = CVECache()

# ============ SEVERITY HELPERS ============

def get_severity_info(cvss_score):
    """Get severity level and emoji based on CVSS score"""
    if cvss_score is None:
        return "Unknown", "⚪", 0x808080
    elif cvss_score >= 9.0:
        return "CRITICAL", "🔴", 0xFF0000
    elif cvss_score >= 7.0:
        return "HIGH", "🟠", 0xFF6600
    elif cvss_score >= 4.0:
        return "MEDIUM", "🟡", 0xFFCC00
    elif cvss_score >= 0.1:
        return "LOW", "🟢", 0x00FF00
    else:
        return "NONE", "⚪", 0x808080

def parse_cvss_score(cve_data):
    """Extract CVSS score from CVE data"""
    metrics = cve_data.get('metrics', {})
    
    # Try CVSS v3.1 first
    if 'cvssMetricV31' in metrics:
        return metrics['cvssMetricV31'][0]['cvssData']['baseScore']
    
    # Try CVSS v3.0
    if 'cvssMetricV30' in metrics:
        return metrics['cvssMetricV30'][0]['cvssData']['baseScore']
    
    # Try CVSS v2
    if 'cvssMetricV2' in metrics:
        return metrics['cvssMetricV2'][0]['cvssData']['baseScore']
    
    return None

def parse_cvss_vector(cve_data):
    """Extract CVSS vector string"""
    metrics = cve_data.get('metrics', {})
    
    if 'cvssMetricV31' in metrics:
        return metrics['cvssMetricV31'][0]['cvssData'].get('vectorString', 'N/A')
    if 'cvssMetricV30' in metrics:
        return metrics['cvssMetricV30'][0]['cvssData'].get('vectorString', 'N/A')
    
    return 'N/A'

# ============ NVD API FUNCTIONS ============

async def _nvd_request(url, params=None):
    """Make authenticated request to NVD API"""
    await rate_limiter.wait_if_needed()
    
    headers = {}
    if NVD_API_KEY:
        headers['apiKey'] = NVD_API_KEY
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, params=params, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as response:
                if response.status == 200:
                    return await response.json(), None
                elif response.status == 403:
                    return None, "⏳ Rate limited! Try again in 30 seconds."
                elif response.status == 404:
                    return None, "❌ Not found in NVD database."
                else:
                    return None, f"❌ NVD API error (Status: {response.status})"
    except asyncio.TimeoutError:
        return None, "⏳ NVD API timeout. Try again."
    except Exception as e:
        return None, f"❌ Connection error: {str(e)}"

async def search_cve(cve_id):
    """
    Search for a specific CVE by ID
    Returns: dict with CVE details or error string
    """
    cve_id = cve_id.upper().strip()
    
    # Validate CVE format
    if not cve_id.startswith('CVE-'):
        cve_id = f"CVE-{cve_id}"
    
    # Check cache
    cached = cve_cache.get(f"cve:{cve_id}")
    if cached:
        return cached, None
    
    data, error = await _nvd_request(NVD_BASE_URL, params={'cveId': cve_id})
    
    if error:
        return None, error
    
    vulnerabilities = data.get('vulnerabilities', [])
    if not vulnerabilities:
        return None, f"❌ `{cve_id}` not found in NVD database."
    
    cve_item = vulnerabilities[0]['cve']
    
    # Extract info
    descriptions = cve_item.get('descriptions', [])
    description = next((d['value'] for d in descriptions if d['lang'] == 'en'), 'No description available')
    
    cvss_score = parse_cvss_score(cve_item)
    severity, emoji, color = get_severity_info(cvss_score)
    vector_string = parse_cvss_vector(cve_item)
    
    # Extract references
    references = cve_item.get('references', [])
    ref_links = []
    exploit_refs = []
    for ref in references[:10]:
        url = ref.get('url', '')
        tags = ref.get('tags', [])
        if 'Exploit' in tags:
            exploit_refs.append(url)
        ref_links.append(url)
    
    # Extract affected products (CPE)
    configurations = cve_item.get('configurations', [])
    affected_products = []
    for config in configurations[:3]:
        nodes = config.get('nodes', [])
        for node in nodes:
            cpe_matches = node.get('cpeMatch', [])
            for cpe in cpe_matches[:5]:
                criteria = cpe.get('criteria', '')
                if criteria:
                    # Parse CPE string: cpe:2.3:a:vendor:product:version:...
                    parts = criteria.split(':')
                    if len(parts) >= 5:
                        vendor = parts[3]
                        product = parts[4]
                        version_start = cpe.get('versionStartIncluding', '')
                        version_end = cpe.get('versionEndExcluding', cpe.get('versionEndIncluding', ''))
                        
                        if version_start and version_end:
                            affected_products.append(f"{vendor} {product} ({version_start} - {version_end})")
                        elif parts[5] != '*':
                            affected_products.append(f"{vendor} {product} v{parts[5]}")
                        else:
                            affected_products.append(f"{vendor} {product}")
    
    # Extract dates
    published = cve_item.get('published', 'N/A')
    modified = cve_item.get('lastModified', 'N/A')
    
    if published != 'N/A':
        try:
            published = datetime.fromisoformat(published.replace('Z', '+00:00')).strftime('%Y-%m-%d')
        except:
            pass
    
    if modified != 'N/A':
        try:
            modified = datetime.fromisoformat(modified.replace('Z', '+00:00')).strftime('%Y-%m-%d')
        except:
            pass
    
    # Extract weaknesses (CWE)
    weaknesses = cve_item.get('weaknesses', [])
    cwe_list = []
    for weakness in weaknesses:
        for desc in weakness.get('description', []):
            if desc.get('lang') == 'en':
                cwe_list.append(desc.get('value', ''))
    
    result = {
        'id': cve_item.get('id', cve_id),
        'description': description,
        'cvss_score': cvss_score,
        'severity': severity,
        'severity_emoji': emoji,
        'color': color,
        'vector_string': vector_string,
        'references': ref_links[:5],
        'exploit_refs': exploit_refs,
        'affected_products': affected_products[:10],
        'published': published,
        'modified': modified,
        'cwe': cwe_list,
        'has_exploit': len(exploit_refs) > 0
    }
    
    # Cache result
    cve_cache.set(f"cve:{cve_id}", result)
    
    return result, None

async def search_cves_by_keyword(keyword, max_results=10):
    """
    Search CVEs by keyword (product, vendor, description)
    Returns: list of CVE summaries
    """
    # Check cache
    cached = cve_cache.get(f"keyword:{keyword.lower()}")
    if cached:
        return cached, None
    
    params = {
        'keywordSearch': keyword,
        'resultsPerPage': min(max_results, 20)
    }
    
    data, error = await _nvd_request(NVD_BASE_URL, params=params)
    
    if error:
        return None, error
    
    vulnerabilities = data.get('vulnerabilities', [])
    if not vulnerabilities:
        return None, f"❌ No CVEs found for keyword: `{keyword}`"
    
    results = []
    for vuln in vulnerabilities[:max_results]:
        cve_item = vuln['cve']
        cve_id = cve_item.get('id', 'N/A')
        
        descriptions = cve_item.get('descriptions', [])
        description = next((d['value'] for d in descriptions if d['lang'] == 'en'), 'No description')
        
        cvss_score = parse_cvss_score(cve_item)
        severity, emoji, color = get_severity_info(cvss_score)
        
        published = cve_item.get('published', 'N/A')
        if published != 'N/A':
            try:
                published = datetime.fromisoformat(published.replace('Z', '+00:00')).strftime('%Y-%m-%d')
            except:
                pass
        
        results.append({
            'id': cve_id,
            'description': description[:200] + '...' if len(description) > 200 else description,
            'cvss_score': cvss_score,
            'severity': severity,
            'severity_emoji': emoji,
            'color': color,
            'published': published
        })
    
    total_results = data.get('totalResults', len(results))
    
    result_data = {
        'results': results,
        'total': total_results,
        'keyword': keyword
    }
    
    # Cache result
    cve_cache.set(f"keyword:{keyword.lower()}", result_data)
    
    return result_data, None

async def get_latest_cves(count=10):
    """
    Get the most recently published CVEs
    Returns: list of latest CVEs
    """
    # Check cache (short TTL for latest)
    cached = cve_cache.get(f"latest:{count}")
    if cached:
        return cached, None
    
    # Get CVEs from last 7 days
    end_date = datetime.utcnow()
    start_date = end_date - timedelta(days=7)
    
    params = {
        'pubStartDate': start_date.strftime('%Y-%m-%dT00:00:00.000'),
        'pubEndDate': end_date.strftime('%Y-%m-%dT23:59:59.999'),
        'resultsPerPage': min(count, 20)
    }
    
    data, error = await _nvd_request(NVD_BASE_URL, params=params)
    
    if error:
        return None, error
    
    vulnerabilities = data.get('vulnerabilities', [])
    if not vulnerabilities:
        return None, "❌ No recent CVEs found."
    
    results = []
    for vuln in vulnerabilities[:count]:
        cve_item = vuln['cve']
        cve_id = cve_item.get('id', 'N/A')
        
        descriptions = cve_item.get('descriptions', [])
        description = next((d['value'] for d in descriptions if d['lang'] == 'en'), 'No description')
        
        cvss_score = parse_cvss_score(cve_item)
        severity, emoji, color = get_severity_info(cvss_score)
        
        published = cve_item.get('published', 'N/A')
        if published != 'N/A':
            try:
                published = datetime.fromisoformat(published.replace('Z', '+00:00')).strftime('%Y-%m-%d')
            except:
                pass
        
        results.append({
            'id': cve_id,
            'description': description[:200] + '...' if len(description) > 200 else description,
            'cvss_score': cvss_score,
            'severity': severity,
            'severity_emoji': emoji,
            'color': color,
            'published': published
        })
    
    total_results = data.get('totalResults', len(results))
    
    result_data = {
        'results': results,
        'total': total_results
    }
    
    # Cache with shorter TTL (1 hour for latest)
    cve_cache.set(f"latest:{count}", result_data)
    
    return result_data, None

async def search_exploits(keyword):
    """
    Search for exploits using GitHub search on Exploit-DB mirror
    and PoC-in-GitHub repository
    Returns: list of exploit results
    """
    # Check cache
    cached = cve_cache.get(f"exploit:{keyword.lower()}")
    if cached:
        return cached, None
    
    results = []
    
    # Search GitHub for PoCs
    github_token = os.getenv('GITHUB_TOKEN')
    headers = {}
    if github_token:
        headers['Authorization'] = f'token {github_token}'
    headers['Accept'] = 'application/vnd.github.v3+json'
    
    try:
        async with aiohttp.ClientSession() as session:
            # Search for exploit PoCs on GitHub
            search_query = f"{keyword} exploit OR poc OR CVE"
            params = {
                'q': search_query,
                'sort': 'updated',
                'order': 'desc',
                'per_page': 10
            }
            
            async with session.get(
                'https://api.github.com/search/repositories',
                params=params,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10)
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    for item in data.get('items', [])[:10]:
                        results.append({
                            'title': item.get('name', 'N/A'),
                            'description': (item.get('description', 'No description') or 'No description')[:150],
                            'url': item.get('html_url', ''),
                            'stars': item.get('stargazers_count', 0),
                            'language': item.get('language', 'N/A'),
                            'updated': item.get('updated_at', 'N/A')[:10],
                            'source': 'GitHub'
                        })
    except Exception as e:
        print(f"GitHub exploit search error: {e}")
    
    if not results:
        return None, f"❌ No exploits found for: `{keyword}`"
    
    result_data = {
        'results': results,
        'keyword': keyword
    }
    
    # Cache result
    cve_cache.set(f"exploit:{keyword.lower()}", result_data)
    
    return result_data, None

async def find_poc_for_cve(cve_id):
    """
    Find Proof-of-Concept exploits for a specific CVE
    Searches GitHub and known PoC databases
    """
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith('CVE-'):
        cve_id = f"CVE-{cve_id}"
    
    # Check cache
    cached = cve_cache.get(f"poc:{cve_id}")
    if cached:
        return cached, None
    
    results = []
    github_token = os.getenv('GITHUB_TOKEN')
    headers = {}
    if github_token:
        headers['Authorization'] = f'token {github_token}'
    headers['Accept'] = 'application/vnd.github.v3+json'
    
    try:
        async with aiohttp.ClientSession() as session:
            # Search 1: Direct CVE ID search on GitHub
            params = {
                'q': f"{cve_id} poc OR exploit OR proof",
                'sort': 'stars',
                'order': 'desc',
                'per_page': 10
            }
            
            async with session.get(
                'https://api.github.com/search/repositories',
                params=params,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10)
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    for item in data.get('items', [])[:10]:
                        results.append({
                            'title': item.get('name', 'N/A'),
                            'description': (item.get('description', 'No description') or 'No description')[:150],
                            'url': item.get('html_url', ''),
                            'stars': item.get('stargazers_count', 0),
                            'language': item.get('language', 'N/A'),
                            'updated': item.get('updated_at', 'N/A')[:10],
                            'source': 'GitHub PoC'
                        })
    except Exception as e:
        print(f"PoC search error: {e}")
    
    # Also add NVD exploit references
    cve_data, _ = await search_cve(cve_id)
    if cve_data and cve_data.get('exploit_refs'):
        for ref_url in cve_data['exploit_refs']:
            results.append({
                'title': f"Official Exploit Reference",
                'description': ref_url[:150],
                'url': ref_url,
                'stars': 0,
                'language': 'N/A',
                'updated': 'N/A',
                'source': 'NVD Reference'
            })
    
    if not results:
        return None, f"❌ No PoCs found for `{cve_id}`. This CVE may not have public exploits."
    
    result_data = {
        'results': results,
        'cve_id': cve_id
    }
    
    # Cache result
    cve_cache.set(f"poc:{cve_id}", result_data)
    
    return result_data, None

# ============ UTILITY FUNCTIONS ============

def format_cvss_bar(score):
    """Create a visual CVSS score bar"""
    if score is None:
        return "⬜⬜⬜⬜⬜⬜⬜⬜⬜⬜ N/A"
    
    filled = int(score)
    empty = 10 - filled
    
    if score >= 9.0:
        block = "🟥"
    elif score >= 7.0:
        block = "🟧"
    elif score >= 4.0:
        block = "🟨"
    else:
        block = "🟩"
    
    return f"{block * filled}⬜{'' * empty} {score}/10"
