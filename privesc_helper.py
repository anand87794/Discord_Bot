"""
Privilege Escalation Helper Module
Fetches data from GitHub repos and uses AI for structured explanations
"""

import aiohttp
import re
import os
from typing import Dict, List, Tuple, Optional

# GitHub repos for privilege escalation content
PRIVESC_REPOS = {
    "payloads": {
        "owner": "swisskyrepo",
        "repo": "PayloadsAllTheThings",
        "branch": "master"
    },
    "awesome": {
        "owner": "m0nad",
        "repo": "awesome-privilege-escalation",
        "branch": "master"
    },
    "linux": {
        "owner": "usamaelshazly",
        "repo": "Linux-Privilege-Escalation",
        "branch": "main"
    },
    "windows": {
        "owner": "geeksniper",
        "repo": "windows-privilege-escalation",
        "branch": "main"
    }
}

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")

# ========== TOPIC DEFINITIONS ==========

WINDOWS_TOPICS = {
    "windows-privesc-checklist": {"title": "Windows Privesc Checklist", "keywords": ["checklist", "enumeration", "windows", "privilege escalation"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "winpeas-guide": {"title": "WinPEAS Guide", "keywords": ["winpeas", "enumeration", "automated"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "token-impersonation": {"title": "Token Impersonation (Potato Attacks)", "keywords": ["token", "impersonation", "potato", "juicy", "rotten", "seimpersonate"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "always-install-elevated": {"title": "AlwaysInstallElevated Abuse", "keywords": ["alwaysinstallelevated", "msi", "installer"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "unquoted-service-path": {"title": "Unquoted Service Path Exploit", "keywords": ["unquoted", "service path", "service"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "registry-exploit": {"title": "Registry Key Abuse", "keywords": ["registry", "autorun", "autoruns"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "dpapi-decrypt": {"title": "DPAPI Credential Decryption", "keywords": ["dpapi", "credential", "decrypt"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "runas-abuse": {"title": "RunAs Abuse", "keywords": ["runas", "saved credentials", "cmdkey"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "dll-hijacking": {"title": "DLL Hijacking Technique", "keywords": ["dll", "hijacking", "dll hijack", "search order"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "scheduled-tasks-abuse": {"title": "Scheduled Task Misconfiguration", "keywords": ["scheduled task", "schtasks", "task scheduler"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "sam-dump": {"title": "SAM Database Dumping", "keywords": ["sam", "database", "hash", "dump"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "lsass-dump": {"title": "LSASS Memory Dump", "keywords": ["lsass", "memory", "dump", "procdump"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "pass-the-hash": {"title": "Pass the Hash Attack", "keywords": ["pass the hash", "pth", "ntlm"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "gpo-abuse": {"title": "Group Policy Object Abuse", "keywords": ["gpo", "group policy", "gpupdate"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
    "seimpersonate": {"title": "SeImpersonatePrivilege Abuse", "keywords": ["seimpersonate", "privilege", "impersonate"], "search_paths": ["Methodology and Resources/Windows - Privilege Escalation.md"]},
}

LINUX_TOPICS = {
    "linux-privesc-checklist": {"title": "Linux Privesc Checklist", "keywords": ["checklist", "enumeration", "linux", "privilege escalation"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "suid-finder": {"title": "SUID Binary Finder", "keywords": ["suid", "sgid", "setuid", "binary"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "cron-check": {"title": "Cron Job Misconfiguration", "keywords": ["cron", "crontab", "scheduled", "cronjob"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "kernel-exploit-suggest": {"title": "Kernel Exploit Suggester", "keywords": ["kernel", "exploit", "dirty cow", "dirty pipe"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "linpeas-guide": {"title": "LinPEAS Guide", "keywords": ["linpeas", "automated", "enumeration"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "writable-paths": {"title": "Writable Directories/Files", "keywords": ["writable", "world-writable", "write", "permission"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "sudo-abuse": {"title": "Sudo Misconfigurations", "keywords": ["sudo", "sudoers", "nopasswd", "sudo -l"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "capabilities-check": {"title": "Linux Capabilities Abuse", "keywords": ["capabilities", "cap_setuid", "getcap"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "passwd-writeable": {"title": "/etc/passwd Writable Exploit", "keywords": ["passwd", "/etc/passwd", "writable"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "nfs-exploit": {"title": "NFS Misconfiguration", "keywords": ["nfs", "no_root_squash", "mount"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "docker-escape": {"title": "Docker Container Escape", "keywords": ["docker", "container", "escape", "mount"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "lxd-exploit": {"title": "LXD/LXC Privilege Escalation", "keywords": ["lxd", "lxc", "container"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "env-variables": {"title": "Environment Variable Abuse", "keywords": ["environment", "variable", "env", "LD_PRELOAD"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "path-hijacking": {"title": "PATH Hijacking Technique", "keywords": ["path", "hijacking", "$PATH"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
    "weak-service-perms": {"title": "Weak Service Permissions", "keywords": ["service", "permission", "systemd", "init.d"], "search_paths": ["Methodology and Resources/Linux - Privilege Escalation.md"]},
}

GENERAL_TOPICS = {
    "pspy-guide": {"title": "Pspy - Process Monitoring", "keywords": ["pspy", "process", "monitor", "snoop"], "search_paths": []},
    "gtfobins": {"title": "GTFOBins Reference", "keywords": ["gtfobins", "binary", "sudo", "suid"], "search_paths": []},
    "lolbas": {"title": "LOLBAS (Living off the Land)", "keywords": ["lolbas", "living off the land", "lolbin"], "search_paths": []},
    "bloodhound-guide": {"title": "BloodHound AD Enumeration", "keywords": ["bloodhound", "active directory", "sharphound"], "search_paths": []},
    "mimikatz-guide": {"title": "Mimikatz Usage Guide", "keywords": ["mimikatz", "sekurlsa", "logonpasswords", "credential"], "search_paths": []},
}

# Cache for fetched GitHub content
_content_cache = {}

# ========== GITHUB FETCHING ==========

async def fetch_github_content(owner: str, repo: str, path: str, branch: str = "master") -> str:
    """Fetch content from a GitHub repository"""
    cache_key = f"{owner}/{repo}/{path}"
    if cache_key in _content_cache:
        return _content_cache[cache_key]
    
    url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={branch}"
    headers = {"Accept": "application/vnd.github.v3.raw"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"token {GITHUB_TOKEN}"
    
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    _content_cache[cache_key] = content
                    return content
                else:
                    print(f"⚠️ GitHub fetch error for {owner}/{repo}/{path}: {resp.status}")
                    return ""
    except Exception as e:
        print(f"❌ Error fetching {owner}/{repo}/{path}: {e}")
        return ""




async def fetch_repo_readme(repo_key: str) -> str:
    """Fetch README from a specific repo"""
    repo = PRIVESC_REPOS.get(repo_key)
    if not repo:
        return ""
    return await fetch_github_content(repo["owner"], repo["repo"], "README.md", repo["branch"])


async def fetch_privesc_content(platform: str, topic_key: str) -> str:
    """Fetch relevant content for a specific privesc topic from all repos"""
    all_content = []
    
    # Get topic data
    if platform == "windows":
        topic = WINDOWS_TOPICS.get(topic_key, {})
    elif platform == "linux":
        topic = LINUX_TOPICS.get(topic_key, {})
    else:
        topic = GENERAL_TOPICS.get(topic_key, {})
    
    if not topic:
        return ""
    
    keywords = list(topic.get("keywords", []))
    search_paths = list(topic.get("search_paths", []))
    
    # 1. Fetch from PayloadsAllTheThings (main source)
    for path in search_paths:
        content = await fetch_github_content(
            "swisskyrepo", "PayloadsAllTheThings", path, "master"
        )
        if content:
            # Extract relevant sections based on keywords
            relevant = extract_relevant_sections(content, keywords)
            if relevant:
                all_content.append(f"[PayloadsAllTheThings]\n{relevant}")
    
    # 2. Fetch from platform-specific repos
    if platform == "linux":
        content = await fetch_github_content(
            "usamaelshazly", "Linux-Privilege-Escalation", "README.md", "main"
        )
        if content:
            relevant = extract_relevant_sections(content, keywords)
            if relevant:
                all_content.append(f"[Linux-Privilege-Escalation]\n{relevant}")
    
    elif platform == "windows":
        content = await fetch_github_content(
            "geeksniper", "windows-privilege-escalation", "README.md", "main"
        )
        if content:
            relevant = extract_relevant_sections(content, keywords)
            if relevant:
                all_content.append(f"[Windows-Privilege-Escalation]\n{relevant}")
    
    # 3. Fetch from awesome-privilege-escalation
    content = await fetch_github_content(
        "m0nad", "awesome-privilege-escalation", "README.md", "master"
    )
    if content:
        relevant = extract_relevant_sections(content, keywords)
        if relevant:
            all_content.append(f"[Awesome-Privilege-Escalation]\n{relevant}")
            
    # 4. FALLBACK: Live GitHub Search
    if not all_content:
        print(f"⚠️ No hardcoded content for {topic_key}, trying live GitHub search...")
        try:
            from fallback_search import search_payloads_fallback
            # Construct a search query
            title = topic.get("title", topic_key)
            query = f"{platform} {title} privilege escalation"
            fallback_content, _ = await search_payloads_fallback(query)
            
            if fallback_content:
                all_content.append(f"[Live GitHub Search Results]\n{fallback_content}")
                print(f"✅ Found live GitHub content for {topic_key}")
        except Exception as e:
            print(f"❌ Fallback privesc search failed: {e}")
    
    return "\n\n---\n\n".join(all_content)


def extract_relevant_sections(content: str, keywords: List[str]) -> str:
    """Extract sections from markdown content that match keywords"""
    lines = content.split('\n')
    relevant_sections = []
    in_relevant_section = False
    current_section = []
    section_level = 0
    
    for line in lines:
        # Check if this is a header
        header_match = re.match(r'^(#{1,4})\s+(.+)', line)
        
        if header_match:
            # Save previous section if relevant
            if in_relevant_section and current_section:
                relevant_sections.append('\n'.join(current_section))
            
            header_level = len(header_match.group(1))
            header_text = header_match.group(2).lower()
            
            # Check if header matches any keyword
            matches = any(kw.lower() in header_text for kw in keywords)
            
            if matches:
                in_relevant_section = True
                section_level = header_level
                current_section = [line]
            elif in_relevant_section and header_level <= section_level:
                in_relevant_section = False
                current_section = []
            elif in_relevant_section:
                current_section.append(line)
        elif in_relevant_section:
            current_section.append(line)
    
    # Don't forget last section
    if in_relevant_section and current_section:
        relevant_sections.append('\n'.join(current_section))
    
    result = '\n\n'.join(relevant_sections)
    # Limit content to prevent token overflow
    if not result:
        return ""
    return str(result)[:3000]


# ========== AI-POWERED EXPLANATION ==========

async def generate_privesc_explanation(topic_title: str, topic_key: str, platform: str, raw_content: str, ai_func) -> str:
    """Use AI (Gemini/Groq) to generate structured explanation"""
    
    prompt = f"""You are an elite Red Team Operator and Privilege Escalation Master.
    
    TOPIC: {topic_title}
    PLATFORM: {platform.upper()}
    
    RAW REFERENCE DATA:
    {raw_content[:4000]}
    
    Generate a "Master Class" guide for this specific privilege escalation technique. 
    It MUST be systematic, professional, and explain the deep technical concept behind the vulnerability.
    
    Follow this EXACT structure:
    
    # 🔓 {topic_title}
    
    ## 🧐 Concept & Root Cause
    [Deep technical explanation: Why does this happen? What is the underlying OS/protocol mechanic? Explain the SECURITY FLAW in detail, not just a summary.]
    
    ## ⚙️ How It Works
    [Step-by-step internal breakdown of the escalation process. Use technical terminology (e.g., syscalls, registry keys, permissions, memory objects).]
    
    ## 🎯 Attack Vector
    *   **Prerequisite:** [What specific condition is needed?]
    *   **Probability:** [Low/Medium/High/Critical]
    *   **Impact:** [Immediate root/SYSTEM, Credential theft, etc.]
    
    ## ⚔️ Exploitation Guide (Copy-Paste Ready)
    [Provide well-commented, practical commands.]
    
    ### 1. Discovery
    ```bash
    [Commands to identify the vulnerability]
    ```
    
    ### 2. Exploitation
    ```bash
    [Payloads or commands to trigger the exploit]
    ```
    
    ### 3. Verification
    ```bash
    [Commands to confirm success]
    ```
    
    ## 💡 Pro Tips & Advanced Payload
    > [Share expert-level bypasses or automated one-liners.]
    
    ## 🛡️ Mitigation & Defense
    [Detailed technical explanation on how to patch or detect this attack.]
    
    STYLE RULES:
    *   Use professional hacker aesthetics (💀, 💻, 🔓).
    *   Explain CONCEPTS clearly so the user understands the "WHY", not just the "HOW".
    *   Be exhaustive but concise. No fluff.
    *   Ensure all code blocks are accurate and syntax-highlighted.
    """

    try:
        # ai_func returns (text, model_name) tuple
        result = await ai_func(prompt)
        
        response = ""
        if isinstance(result, tuple):
            response = result[0]
        else:
            response = str(result)
            
        if response:
            # Clean up potential markdown formatting issues
            response = response.replace("```markdown", "").replace("```\n", "```").strip()
            # Ensure it starts with the header if AI forgot
            if not response.startswith("#") and not response.startswith("🔓"):
                 response = f"# 🔓 {topic_title}\n\n{response}"
            return response[:4000]
            
    except Exception as e:
        print(f"❌ AI generation error: {e}")
    
    # Fallback: return formatted raw content
    return f"## 🔐 {topic_title}\n\n*AI Generation Failed - Showing Raw Data*\n\n{raw_content[:2000]}"


# ========== HELPER FUNCTIONS ==========

def get_platform_topics(platform: str) -> Dict:
    """Get all topics for a platform"""
    if platform == "windows":
        return WINDOWS_TOPICS
    elif platform == "linux":
        return LINUX_TOPICS
    elif platform == "general":
        return GENERAL_TOPICS
    return {}

def get_topic_title(platform: str, topic_key: str) -> str:
    """Get the display title of a topic"""
    topics = get_platform_topics(platform)
    topic = topics.get(topic_key, {})
    return topic.get("title", topic_key)

def get_all_topic_keys(platform: str) -> List[str]:
    """Get all topic keys for a platform"""
    return list(get_platform_topics(platform).keys())

def init_privesc_module():
    """Initialize the privilege escalation module"""
    print("🔐 Privilege Escalation Helper module initialized")
    print(f"   📋 Windows topics: {len(WINDOWS_TOPICS)}")
    print(f"   📋 Linux topics: {len(LINUX_TOPICS)}")
    print(f"   📋 General topics: {len(GENERAL_TOPICS)}")
