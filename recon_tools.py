"""
Reconnaissance Tools for OffSecMentor Bot
WHOIS Lookup, DNS Lookup, and Technology Stack Detection
"""

import aiohttp
import asyncio
import socket
import ssl
import re
import time
from datetime import datetime

# ============ CACHE ============

class ReconCache:
    """Simple cache with 1-hour TTL for recon results"""
    
    def __init__(self, ttl_seconds=3600):
        self.cache = {}
        self.ttl = ttl_seconds
    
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

recon_cache = ReconCache()

# ============ DOMAIN VALIDATION ============

def clean_domain(domain):
    """Clean and validate domain input"""
    domain = domain.strip().lower()
    # Remove Discord mentions like <@123456789>
    domain = re.sub(r'<@!?\d+>', '', domain).strip()
    # Remove any extra text after domain (e.g. "google.com some extra text")
    domain = domain.split()[0] if domain else ''
    # Remove protocol
    domain = re.sub(r'^https?://', '', domain)
    # Remove path
    domain = domain.split('/')[0]
    # Remove port
    domain = domain.split(':')[0]
    # Remove www
    if domain.startswith('www.'):
        domain = domain[4:]
    return domain

def is_valid_domain(domain):
    """Basic domain validation"""
    pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$'
    return bool(re.match(pattern, domain))

# ============ WHOIS LOOKUP ============

async def whois_lookup(domain):
    """
    WHOIS lookup using python-whois library
    Returns: dict with WHOIS data or error
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    # Check cache
    cached = recon_cache.get(f"whois:{domain}")
    if cached:
        return cached, None
    
    try:
        import whois
        
        # Run in executor to avoid blocking
        loop = asyncio.get_event_loop()
        w = await loop.run_in_executor(None, whois.whois, domain)
        
        if not w or not w.domain_name:
            return None, f"❌ No WHOIS data found for `{domain}`"
        
        # Parse dates
        def format_date(d):
            if isinstance(d, list):
                d = d[0]
            if isinstance(d, datetime):
                return d.strftime('%Y-%m-%d')
            return str(d) if d else 'N/A'
        
        # Parse list fields
        def format_list(item):
            if isinstance(item, list):
                return item
            elif item:
                return [str(item)]
            return []
        
        result = {
            'domain': domain,
            'registrar': w.registrar or 'N/A',
            'creation_date': format_date(w.creation_date),
            'expiration_date': format_date(w.expiration_date),
            'updated_date': format_date(w.updated_date),
            'name_servers': format_list(w.name_servers),
            'status': format_list(w.status),
            'org': w.org or 'N/A',
            'country': w.country or 'N/A',
            'state': w.state or 'N/A',
            'city': w.city or 'N/A',
            'registrant': w.name or 'Privacy Protected',
            'emails': format_list(w.emails),
            'dnssec': str(w.dnssec) if w.dnssec else 'N/A'
        }
        
        # Cache result
        recon_cache.set(f"whois:{domain}", result)
        
        return result, None
        
    except Exception as e:
        error_msg = str(e)
        if 'No match' in error_msg or 'NOT FOUND' in error_msg:
            return None, f"❌ Domain `{domain}` not found in WHOIS database."
        return None, f"❌ WHOIS lookup error: {error_msg[:200]}"

# ============ DNS LOOKUP ============

async def dns_lookup(domain):
    """
    DNS record lookup using dnspython
    Returns: dict with DNS records or error
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    # Check cache
    cached = recon_cache.get(f"dns:{domain}")
    if cached:
        return cached, None
    
    try:
        import dns.resolver
        
        loop = asyncio.get_event_loop()
        
        result = {
            'domain': domain,
            'a_records': [],
            'aaaa_records': [],
            'mx_records': [],
            'ns_records': [],
            'txt_records': [],
            'cname_records': [],
            'soa_records': []
        }
        
        record_types = {
            'A': 'a_records',
            'AAAA': 'aaaa_records',
            'MX': 'mx_records',
            'NS': 'ns_records',
            'TXT': 'txt_records',
            'CNAME': 'cname_records',
            'SOA': 'soa_records'
        }
        
        for rtype, key in record_types.items():
            try:
                def resolve_record(rt=rtype):
                    return dns.resolver.resolve(domain, rt)
                
                answers = await loop.run_in_executor(None, resolve_record)
                
                for rdata in answers:
                    if rtype == 'MX':
                        result[key].append({
                            'priority': rdata.preference,
                            'server': str(rdata.exchange).rstrip('.')
                        })
                    elif rtype == 'SOA':
                        result[key].append({
                            'mname': str(rdata.mname).rstrip('.'),
                            'rname': str(rdata.rname).rstrip('.'),
                            'serial': rdata.serial
                        })
                    else:
                        result[key].append(str(rdata).strip('"').rstrip('.'))
                        
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                return None, f"❌ Domain `{domain}` does not exist."
            except Exception:
                pass
        
        # Check if we got any results
        has_data = any(result[key] for key in record_types.values())
        if not has_data:
            return None, f"❌ No DNS records found for `{domain}`"
        
        # Cache result
        recon_cache.set(f"dns:{domain}", result)
        
        return result, None
        
    except Exception as e:
        return None, f"❌ DNS lookup error: {str(e)[:200]}"

# ============ TECHNOLOGY STACK DETECTION ============

async def detect_techstack(domain):
    """
    Detect technology stack by analyzing HTTP headers, HTML content, and cookies
    Returns: dict with detected technologies or error
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    # Check cache
    cached = recon_cache.get(f"tech:{domain}")
    if cached:
        return cached, None
    
    url = f"https://{domain}"
    
    result = {
        'domain': domain,
        'server': 'N/A',
        'powered_by': 'N/A',
        'cdn': [],
        'cms': [],
        'frontend': [],
        'backend': [],
        'security': [],
        'analytics': [],
        'hosting': [],
        'headers': {},
        'ssl_info': {},
        'status_code': 0
    }
    
    try:
        # Try HTTPS first, then HTTP
        for attempt_url in [f"https://{domain}", f"http://{domain}"]:
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(
                        attempt_url,
                        timeout=aiohttp.ClientTimeout(total=10),
                        allow_redirects=True,
                        headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
                    ) as response:
                        result['status_code'] = response.status
                        headers = dict(response.headers)
                        result['headers'] = {k: v for k, v in headers.items()}
                        html = await response.text(errors='ignore')
                        
                        # ── Server Detection ──
                        server = headers.get('Server', headers.get('server', ''))
                        result['server'] = server if server else 'Hidden'
                        
                        powered_by = headers.get('X-Powered-By', headers.get('x-powered-by', ''))
                        result['powered_by'] = powered_by if powered_by else 'N/A'
                        
                        # ── CDN Detection ──
                        cdn_signatures = {
                            'Cloudflare': ['cloudflare', 'cf-ray', 'cf-cache-status'],
                            'AWS CloudFront': ['cloudfront', 'x-amz-cf'],
                            'Akamai': ['akamai', 'x-akamai'],
                            'Fastly': ['fastly', 'x-fastly'],
                            'Google Cloud CDN': ['via.*google', 'x-goog'],
                            'Azure CDN': ['x-azure', 'x-ms'],
                            'Vercel': ['x-vercel', 'vercel'],
                            'Netlify': ['x-nf', 'netlify'],
                            'KeyCDN': ['keycdn'],
                            'StackPath': ['stackpath'],
                            'Sucuri': ['x-sucuri', 'sucuri']
                        }
                        
                        headers_str = str(headers).lower()
                        for cdn_name, signatures in cdn_signatures.items():
                            if any(sig in headers_str for sig in signatures):
                                result['cdn'].append(cdn_name)
                        
                        # ── CMS Detection ──
                        cms_patterns = {
                            'WordPress': ['/wp-content/', '/wp-includes/', 'wp-json', 'wordpress'],
                            'Drupal': ['drupal', '/sites/default/', 'X-Drupal'],
                            'Joomla': ['joomla', '/components/com_'],
                            'Shopify': ['shopify', 'cdn.shopify.com'],
                            'Wix': ['wix.com', '_wix'],
                            'Squarespace': ['squarespace', 'static.squarespace'],
                            'Ghost': ['ghost', 'ghost-'],
                            'Magento': ['magento', 'mage'],
                            'PrestaShop': ['prestashop'],
                            'HubSpot': ['hubspot', 'hs-scripts'],
                            'Webflow': ['webflow'],
                        }
                        
                        html_lower = html[:50000].lower()
                        for cms_name, patterns in cms_patterns.items():
                            if any(pat.lower() in html_lower or pat.lower() in headers_str for pat in patterns):
                                result['cms'].append(cms_name)
                        
                        # ── Frontend Framework Detection ──
                        frontend_patterns = {
                            'React': ['react', '__react', '_reactRoot', 'data-reactroot'],
                            'Vue.js': ['vue.js', 'vue.min.js', '__vue__', 'data-v-'],
                            'Angular': ['angular', 'ng-version', 'ng-app'],
                            'jQuery': ['jquery', 'jquery.min.js'],
                            'Bootstrap': ['bootstrap', 'bootstrap.min'],
                            'Tailwind CSS': ['tailwind', 'tailwindcss'],
                            'Next.js': ['_next/', '__NEXT_DATA__', 'next.js'],
                            'Nuxt.js': ['_nuxt/', '__nuxt'],
                            'Svelte': ['svelte', '__svelte'],
                            'Gatsby': ['gatsby'],
                            'Alpine.js': ['alpine.js', 'x-data', 'x-bind'],
                            'HTMX': ['htmx.org', 'hx-get', 'hx-post'],
                        }
                        
                        for fw_name, patterns in frontend_patterns.items():
                            if any(pat.lower() in html_lower for pat in patterns):
                                result['frontend'].append(fw_name)
                        
                        # ── Backend Detection ──
                        backend_patterns = {
                            'PHP': ['x-powered-by.*php', '.php', 'PHPSESSID'],
                            'ASP.NET': ['asp.net', 'x-aspnet', '__viewstate', '.aspx'],
                            'Node.js': ['express', 'x-powered-by.*express'],
                            'Python/Django': ['django', 'csrfmiddlewaretoken', 'djangoproject'],
                            'Python/Flask': ['flask', 'werkzeug'],
                            'Ruby on Rails': ['x-powered-by.*phusion', 'ruby', 'rails'],
                            'Java/Spring': ['jsessionid', 'spring', 'java'],
                            'Laravel': ['laravel', 'laravel_session'],
                            'Nginx': ['nginx'],
                            'Apache': ['apache'],
                            'IIS': ['microsoft-iis'],
                            'LiteSpeed': ['litespeed'],
                        }
                        
                        combined = (html_lower + ' ' + headers_str).lower()
                        for tech_name, patterns in backend_patterns.items():
                            if any(re.search(pat, combined) for pat in patterns):
                                result['backend'].append(tech_name)
                        
                        # ── Security Headers Detection ──
                        security_headers = {
                            'HSTS': 'Strict-Transport-Security',
                            'CSP': 'Content-Security-Policy',
                            'X-Frame-Options': 'X-Frame-Options',
                            'X-XSS-Protection': 'X-XSS-Protection',
                            'X-Content-Type-Options': 'X-Content-Type-Options',
                            'Referrer-Policy': 'Referrer-Policy',
                            'Permissions-Policy': 'Permissions-Policy'
                        }
                        
                        for sec_name, header_name in security_headers.items():
                            if header_name.lower() in headers_str:
                                result['security'].append(f"✅ {sec_name}")
                            else:
                                result['security'].append(f"❌ {sec_name}")
                        
                        # ── Analytics Detection ──
                        analytics_patterns = {
                            'Google Analytics': ['google-analytics', 'googletagmanager', 'ga.js', 'gtag'],
                            'Google Tag Manager': ['googletagmanager.com/gtm'],
                            'Facebook Pixel': ['facebook.com/tr', 'fbevents.js'],
                            'Hotjar': ['hotjar'],
                            'Mixpanel': ['mixpanel'],
                            'Segment': ['segment.com/analytics'],
                            'Matomo': ['matomo', 'piwik'],
                        }
                        
                        for tool_name, patterns in analytics_patterns.items():
                            if any(pat.lower() in html_lower for pat in patterns):
                                result['analytics'].append(tool_name)
                        
                        # ── Hosting Detection ──
                        hosting_patterns = {
                            'AWS': ['amazonaws.com', 'aws', 'x-amz'],
                            'Google Cloud': ['google.com', 'gstatic', 'googleapis'],
                            'Azure': ['azure', 'microsoft', 'windows.net'],
                            'DigitalOcean': ['digitalocean'],
                            'Heroku': ['heroku', 'herokuapp'],
                            'GitHub Pages': ['github.io', 'githubusercontent'],
                            'Firebase': ['firebase', 'firebaseapp'],
                        }
                        
                        for host_name, patterns in hosting_patterns.items():
                            if any(pat.lower() in combined for pat in patterns):
                                result['hosting'].append(host_name)
                        
                        break  # Success, don't try HTTP
                        
            except Exception:
                continue
        
        # ── SSL/TLS Info ──
        try:
            loop = asyncio.get_event_loop()
            
            def get_ssl_info():
                context = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        return {
                            'issuer': dict(x[0] for x in cert.get('issuer', [])).get('organizationName', 'N/A'),
                            'subject': dict(x[0] for x in cert.get('subject', [])).get('commonName', 'N/A'),
                            'expires': cert.get('notAfter', 'N/A'),
                            'protocol': ssock.version(),
                            'san': [x[1] for x in cert.get('subjectAltName', [])][:5]
                        }
            
            ssl_info = await loop.run_in_executor(None, get_ssl_info)
            result['ssl_info'] = ssl_info
        except Exception:
            result['ssl_info'] = {'error': 'Could not retrieve SSL info'}
        
        if result['status_code'] == 0:
            return None, f"❌ Could not connect to `{domain}`. Is the domain correct?"
        
        # Cache result
        recon_cache.set(f"tech:{domain}", result)
        
        return result, None
        
    except Exception as e:
        return None, f"❌ TechStack detection error: {str(e)[:200]}"

# ============ DIG LOOKUP ============

async def dig_lookup(domain, record_type='ALL'):
    """
    Dig-style DNS lookup — shows TTLs, record details, query stats.
    Like 'dig' command on Linux.
    record_type: 'ALL', 'A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME'
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    cache_key = f"dig:{domain}:{record_type}"
    cached = recon_cache.get(cache_key)
    if cached:
        return cached, None
    
    try:
        import dns.resolver
        import dns.rdatatype
        
        loop = asyncio.get_event_loop()
        start_time = time.time()
        
        records = []
        query_types = []
        
        if record_type == 'ALL':
            query_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME']
        else:
            query_types = [record_type.upper()]
        
        for qtype in query_types:
            try:
                def resolve(qt=qtype):
                    return dns.resolver.resolve(domain, qt)
                
                answers = await loop.run_in_executor(None, resolve)
                
                for rdata in answers:
                    rec = {
                        'name': domain,
                        'ttl': answers.rrset.ttl,
                        'class': 'IN',
                        'type': qtype,
                        'value': ''
                    }
                    
                    if qtype == 'A':
                        rec['value'] = str(rdata)
                    elif qtype == 'AAAA':
                        rec['value'] = str(rdata)
                    elif qtype == 'MX':
                        rec['value'] = f"{rdata.preference} {rdata.exchange}"
                    elif qtype == 'NS':
                        rec['value'] = str(rdata.target)
                    elif qtype == 'TXT':
                        rec['value'] = str(rdata).strip('"')[:120]
                    elif qtype == 'SOA':
                        rec['value'] = f"{rdata.mname} {rdata.rname} (serial: {rdata.serial})"
                    elif qtype == 'CNAME':
                        rec['value'] = str(rdata.target)
                    
                    records.append(rec)
                    
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except Exception:
                continue
        
        query_time = round((time.time() - start_time) * 1000, 1)
        
        if not records:
            return None, f"❌ No DNS records found for `{domain}`"
        
        # Get authoritative nameserver
        auth_ns = 'N/A'
        try:
            def resolve_ns():
                return dns.resolver.resolve(domain, 'NS')
            ns_answers = await loop.run_in_executor(None, resolve_ns)
            auth_ns = str(list(ns_answers)[0].target)
        except Exception:
            pass
        
        result = {
            'domain': domain,
            'records': records,
            'query_time_ms': query_time,
            'query_type': record_type,
            'auth_ns': auth_ns,
            'record_count': len(records),
            'types_queried': query_types
        }
        
        recon_cache.set(cache_key, result)
        return result, None
        
    except Exception as e:
        return None, f"❌ Dig error: {str(e)[:200]}"

# ============ WHATWEB SCAN ============

async def whatweb_scan(domain):
    """
    WhatWeb-style fingerprinting — deep web tech detection.
    Analyzes headers, HTML, scripts, meta tags, cookies, redirects.
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    cached = recon_cache.get(f"whatweb:{domain}")
    if cached:
        return cached, None
    
    try:
        url = f"https://{domain}"
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15), allow_redirects=True, ssl=False) as resp:
                    status = resp.status
                    resp_headers = dict(resp.headers)
                    body = await resp.text()
                    final_url = str(resp.url)
                    redirect_chain = [str(h.url) for h in resp.history] if resp.history else []
            except Exception:
                # Try HTTP
                url = f"http://{domain}"
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15), allow_redirects=True) as resp:
                    status = resp.status
                    resp_headers = dict(resp.headers)
                    body = await resp.text()
                    final_url = str(resp.url)
                    redirect_chain = [str(h.url) for h in resp.history] if resp.history else []
        
        body_lower = body.lower()
        
        # ── Meta Generator ──
        meta_generator = 'Not detected'
        gen_match = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', body, re.IGNORECASE)
        if not gen_match:
            gen_match = re.search(r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*name=["\']generator["\']', body, re.IGNORECASE)
        if gen_match:
            meta_generator = gen_match.group(1).strip()
        
        # ── Page Title ──
        title = 'N/A'
        title_match = re.search(r'<title>([^<]+)</title>', body, re.IGNORECASE)
        if title_match:
            title = title_match.group(1).strip()[:80]
        
        # ── JavaScript Libraries ──
        js_libs = []
        js_patterns = {
            'jQuery': [r'jquery[.-](\d+\.\d+\.?\d*)', r'jquery\.min\.js'],
            'React': [r'react[.-](\d+\.\d+)', r'react\.production\.min'],
            'Vue.js': [r'vue[.-](\d+\.\d+)', r'vue\.min\.js', r'vue\.runtime'],
            'Angular': [r'angular[.-](\d+\.\d+)', r'ng-version="([^"]+)"'],
            'Bootstrap': [r'bootstrap[.-](\d+\.\d+)', r'bootstrap\.min'],
            'Lodash': [r'lodash[.-](\d+\.\d+)', r'lodash\.min'],
            'Moment.js': [r'moment[.-](\d+\.\d+)', r'moment\.min'],
            'Axios': [r'axios[.-](\d+\.\d+)', r'axios\.min'],
            'Three.js': [r'three[.-](\d+\.\d+)', r'three\.min'],
            'D3.js': [r'd3[.-](\d+\.\d+)', r'd3\.min'],
            'GSAP': [r'gsap[.-](\d+\.\d+)', r'gsap\.min'],
            'Tailwind': [r'tailwindcss', r'tailwind\.min'],
            'Alpine.js': [r'alpine[.-](\d+\.\d+)', r'alpinejs'],
            'htmx': [r'htmx[.-](\d+\.\d+)', r'htmx\.min'],
            'Next.js': [r'_next/static', r'__NEXT_DATA__'],
            'Nuxt.js': [r'_nuxt/', r'__NUXT__'],
            'Gatsby': [r'gatsby', r'/page-data/'],
        }
        for lib_name, patterns in js_patterns.items():
            for pat in patterns:
                match = re.search(pat, body, re.IGNORECASE)
                if match:
                    version = match.group(1) if match.lastindex else ''
                    js_libs.append(f"{lib_name} {version}".strip())
                    break
        
        # ── CMS Detection (deeper) ──
        cms_detected = []
        cms_checks = {
            'WordPress': ['wp-content', 'wp-includes', 'wp-json', '/xmlrpc.php'],
            'Drupal': ['drupal.js', 'sites/default', 'drupal.settings'],
            'Joomla': ['joomla', '/administrator/', 'com_content'],
            'Magento': ['magento', 'mage/', '/skin/frontend/', 'Magento_'],
            'Shopify': ['cdn.shopify.com', 'shopify.com', 'Shopify.theme'],
            'Wix': ['wix.com', 'wixsite.com', '_wix_browser_sess'],
            'Squarespace': ['squarespace.com', 'squarespace-cdn'],
            'Ghost': ['ghost.org', 'ghost-portal'],
            'PrestaShop': ['prestashop', 'presta'],
            'Webflow': ['webflow.com', 'wf-page'],
            'Hugo': ['hugo-', '/hugo/'],
            'Jekyll': ['jekyll', '/jekyll/'],
        }
        for cms_name, indicators in cms_checks.items():
            for ind in indicators:
                if ind.lower() in body_lower:
                    cms_detected.append(cms_name)
                    break
        
        # ── Cookie Analysis ──
        cookies = []
        set_cookie_headers = []
        for key, val in resp_headers.items():
            if key.lower() == 'set-cookie':
                set_cookie_headers.append(val)
        # Parse cookie names and flags
        for cookie_str in set_cookie_headers:
            cookie_name = cookie_str.split('=')[0].strip()
            flags = []
            c_lower = cookie_str.lower()
            if 'httponly' in c_lower: flags.append('HttpOnly')
            if 'secure' in c_lower: flags.append('Secure')
            if 'samesite' in c_lower: flags.append('SameSite')
            cookies.append({
                'name': cookie_name[:30],
                'flags': flags
            })
        
        # ── HTTP Headers Analysis ──
        interesting_headers = {}
        header_keys = ['Server', 'X-Powered-By', 'X-Frame-Options', 'X-XSS-Protection',
                       'Content-Security-Policy', 'Strict-Transport-Security',
                       'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy',
                       'X-Generator', 'X-AspNet-Version', 'X-AspNetMvc-Version',
                       'X-Drupal-Cache', 'X-Varnish', 'X-Cache', 'CF-Ray',
                       'X-Served-By', 'X-Runtime', 'X-Request-Id']
        for hk in header_keys:
            for rk, rv in resp_headers.items():
                if rk.lower() == hk.lower():
                    interesting_headers[hk] = rv[:80]
                    break
        
        # ── Emails Found ──
        emails_found = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)))[:5]
        
        # ── IP from headers ──
        ip_header = interesting_headers.get('X-Served-By', 'N/A')
        
        # ── Language/Charset ──
        charset = 'N/A'
        ct = resp_headers.get('Content-Type', '')
        charset_match = re.search(r'charset=([^\s;]+)', ct, re.IGNORECASE)
        if charset_match:
            charset = charset_match.group(1)
        
        result = {
            'domain': domain,
            'status': status,
            'final_url': final_url,
            'title': title,
            'meta_generator': meta_generator,
            'server': interesting_headers.get('Server', 'N/A'),
            'powered_by': interesting_headers.get('X-Powered-By', 'N/A'),
            'cms': cms_detected,
            'js_libraries': js_libs,
            'cookies': cookies[:6],
            'headers': interesting_headers,
            'emails': emails_found,
            'charset': charset,
            'redirect_chain': redirect_chain,
            'redirect_count': len(redirect_chain)
        }
        
        recon_cache.set(f"whatweb:{domain}", result)
        return result, None
        
    except Exception as e:
        return None, f"❌ WhatWeb error: {str(e)[:200]}"

# ============ SUBDOMAIN ENUMERATION ============

async def subdomain_enum(domain):
    """
    Subdomain enumeration using crt.sh (Certificate Transparency).
    Only returns VALID, ACTIVE subdomains verified via DNS resolution.
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    cached = recon_cache.get(f"subdomains:{domain}")
    if cached:
        return cached, None
    
    try:
        # Step 1: Get subdomains from crt.sh
        raw_subdomains = set()
        
        async with aiohttp.ClientSession() as session:
            try:
                url = f"https://crt.sh/?q=%.{domain}&output=json"
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=20), ssl=False) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for entry in data:
                            name = entry.get('name_value', '')
                            # Handle wildcard and multi-line entries
                            for sub in name.split('\n'):
                                sub = sub.strip().lower()
                                sub = sub.replace('*.', '')
                                if sub.endswith(f'.{domain}') or sub == domain:
                                    if '*' not in sub and ' ' not in sub:
                                        raw_subdomains.add(sub)
            except Exception as e:
                return None, f"❌ crt.sh lookup failed: {str(e)[:100]}"
        
        if not raw_subdomains:
            return None, f"❌ No subdomains found for `{domain}`"
        
        # Step 2: DNS verify — only keep subdomains that resolve
        import dns.resolver
        
        async def verify_subdomain(subdomain):
            """Verify subdomain resolves to an IP (is alive)."""
            try:
                loop = asyncio.get_event_loop()
                def resolve():
                    return dns.resolver.resolve(subdomain, 'A')
                answers = await asyncio.wait_for(
                    loop.run_in_executor(None, resolve),
                    timeout=5
                )
                ips = [str(rdata) for rdata in answers]
                return {
                    'subdomain': subdomain,
                    'ip': ips[0] if ips else 'N/A',
                    'all_ips': ips,
                    'status': 'active'
                }
            except Exception:
                return None
        
        # Verify all subdomains in parallel (limit concurrent)
        verified = []
        subdomain_list = sorted(raw_subdomains)
        
        # Process in batches of 20 to avoid overwhelming DNS
        batch_size = 20
        for i in range(0, len(subdomain_list), batch_size):
            batch = subdomain_list[i:i + batch_size]
            tasks = [verify_subdomain(sub) for sub in batch]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if r and isinstance(r, dict):
                    verified.append(r)
        
        if not verified:
            return None, f"❌ Found {len(raw_subdomains)} subdomains for `{domain}` but none are currently active"
        
        # Sort by subdomain name
        verified.sort(key=lambda x: x['subdomain'])
        
        result = {
            'domain': domain,
            'total_found': len(raw_subdomains),
            'active_count': len(verified),
            'subdomains': verified,
            'source': 'crt.sh (Certificate Transparency)'
        }
        
        recon_cache.set(f"subdomains:{domain}", result)
        return result, None
        
    except Exception as e:
        return None, f"❌ Subdomain enumeration error: {str(e)[:200]}"

# ============ DMARC LOOKUP ============

async def dmarc_lookup(domain):
    """
    DMARC record lookup
    Queries _dmarc.<domain> TXT record
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    cached = recon_cache.get(f"dmarc:{domain}")
    if cached:
        return cached, None
    
    try:
        import dns.resolver
        
        loop = asyncio.get_event_loop()
        dmarc_domain = f"_dmarc.{domain}"
        
        def resolve_dmarc():
            return dns.resolver.resolve(dmarc_domain, 'TXT')
        
        try:
            answers = await loop.run_in_executor(None, resolve_dmarc)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return None, f"❌ No DMARC record found for `{domain}`"
        except Exception:
            return None, f"❌ No DMARC record found for `{domain}`"
        
        dmarc_raw = None
        for rdata in answers:
            txt = str(rdata).strip('"')
            if txt.lower().startswith('v=dmarc1'):
                dmarc_raw = txt
                break
        
        if not dmarc_raw:
            return None, f"❌ No DMARC record found for `{domain}`"
        
        # Parse DMARC tags
        tags = {}
        for part in dmarc_raw.split(';'):
            part = part.strip()
            if '=' in part:
                key, value = part.split('=', 1)
                tags[key.strip().lower()] = value.strip()
        
        # Interpret policy
        policy_map = {'none': '⚠️ None (monitoring only)', 'quarantine': '🟡 Quarantine', 'reject': '✅ Reject (strongest)'}
        policy = tags.get('p', 'not set')
        policy_display = policy_map.get(policy, policy)
        
        sp_policy = tags.get('sp', policy)
        sp_display = policy_map.get(sp_policy, sp_policy)
        
        pct = tags.get('pct', '100')
        rua = tags.get('rua', 'Not configured')
        ruf = tags.get('ruf', 'Not configured')
        adkim = tags.get('adkim', 'r')
        aspf = tags.get('aspf', 'r')
        
        # Security score
        score = 0
        if policy == 'reject': score = 3
        elif policy == 'quarantine': score = 2
        elif policy == 'none': score = 1
        
        if rua != 'Not configured': score += 1
        if pct == '100': score += 1
        max_score = 5
        
        result = {
            'domain': domain,
            'raw': dmarc_raw,
            'policy': policy,
            'policy_display': policy_display,
            'sp_policy': sp_display,
            'pct': pct,
            'rua': rua,
            'ruf': ruf,
            'adkim': 'Strict' if adkim == 's' else 'Relaxed',
            'aspf': 'Strict' if aspf == 's' else 'Relaxed',
            'score': score,
            'max_score': max_score,
            'tags': tags
        }
        
        recon_cache.set(f"dmarc:{domain}", result)
        return result, None
        
    except Exception as e:
        return None, f"❌ DMARC lookup error: {str(e)[:200]}"

# ============ SPF LOOKUP ============

async def spf_lookup(domain):
    """
    SPF record lookup
    Queries TXT records for SPF (v=spf1)
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    cached = recon_cache.get(f"spf:{domain}")
    if cached:
        return cached, None
    
    try:
        import dns.resolver
        
        loop = asyncio.get_event_loop()
        
        def resolve_spf():
            return dns.resolver.resolve(domain, 'TXT')
        
        try:
            answers = await loop.run_in_executor(None, resolve_spf)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return None, f"❌ No SPF record found for `{domain}`"
        except Exception:
            return None, f"❌ No SPF record found for `{domain}`"
        
        spf_raw = None
        for rdata in answers:
            txt = str(rdata).strip('"')
            if txt.lower().startswith('v=spf1'):
                spf_raw = txt
                break
        
        if not spf_raw:
            return None, f"❌ No SPF record found for `{domain}`"
        
        # Parse SPF mechanisms
        parts = spf_raw.split()
        includes = []
        ip4s = []
        ip6s = []
        mechanisms = []
        all_qualifier = 'not set'
        
        for part in parts[1:]:  # Skip v=spf1
            p = part.lower()
            if p.startswith('include:'):
                includes.append(part.split(':', 1)[1])
            elif p.startswith('ip4:'):
                ip4s.append(part.split(':', 1)[1])
            elif p.startswith('ip6:'):
                ip6s.append(part.split(':', 1)[1])
            elif p.startswith('a:') or p == 'a':
                mechanisms.append(f"A: {part.split(':', 1)[1] if ':' in part else domain}")
            elif p.startswith('mx') or p == 'mx':
                mechanisms.append(f"MX: {part.split(':', 1)[1] if ':' in part else domain}")
            elif p.startswith('redirect='):
                mechanisms.append(f"Redirect: {part.split('=', 1)[1]}")
            elif p.endswith('all'):
                all_qualifier = part
        
        # Interpret all qualifier
        all_map = {
            '+all': '⚠️ Pass All (UNSAFE - allows any server)',
            '-all': '✅ Hard Fail (strongest - only listed servers)',
            '~all': '🟡 Soft Fail (recommended - tag but deliver)',
            '?all': '⚠️ Neutral (no policy)',
        }
        all_display = all_map.get(all_qualifier, all_qualifier)
        
        # Security score
        score = 0
        if all_qualifier == '-all': score = 3
        elif all_qualifier == '~all': score = 2
        elif all_qualifier == '?all': score = 1
        
        if includes: score += 1
        if ip4s or ip6s: score += 1
        max_score = 5
        
        result = {
            'domain': domain,
            'raw': spf_raw,
            'includes': includes,
            'ip4': ip4s,
            'ip6': ip6s,
            'mechanisms': mechanisms,
            'all_qualifier': all_qualifier,
            'all_display': all_display,
            'score': score,
            'max_score': max_score
        }
        
        recon_cache.set(f"spf:{domain}", result)
        return result, None
        
    except Exception as e:
        return None, f"❌ SPF lookup error: {str(e)[:200]}"

# ============ FULL RECON ============

async def full_recon(domain):
    """
    Run all recon tools: WHOIS + DNS + TechStack + DMARC + SPF + Dig + WhatWeb
    Returns: combined results dict
    """
    domain = clean_domain(domain)
    
    if not is_valid_domain(domain):
        return None, f"❌ Invalid domain: `{domain}`"
    
    # Run all lookups
    whois_result, whois_error = await whois_lookup(domain)
    dns_result, dns_error = await dns_lookup(domain)
    tech_result, tech_error = await detect_techstack(domain)
    dmarc_result, dmarc_error = await dmarc_lookup(domain)
    spf_result, spf_error = await spf_lookup(domain)
    dig_result, dig_error = await dig_lookup(domain)
    whatweb_result, whatweb_error = await whatweb_scan(domain)
    
    if not whois_result and not dns_result and not tech_result:
        return None, f"❌ Could not gather any recon data for `{domain}`"
    
    result = {
        'domain': domain,
        'whois': whois_result,
        'whois_error': whois_error,
        'dns': dns_result,
        'dns_error': dns_error,
        'techstack': tech_result,
        'techstack_error': tech_error,
        'dmarc': dmarc_result,
        'dmarc_error': dmarc_error,
        'spf': spf_result,
        'spf_error': spf_error,
        'dig': dig_result,
        'dig_error': dig_error,
        'whatweb': whatweb_result,
        'whatweb_error': whatweb_error
    }
    
    return result, None
