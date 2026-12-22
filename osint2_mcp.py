from fastmcp import FastMCP
import httpx
import os
import dns.resolver
import dns.reversename
import hashlib
import json
import re
from urllib.parse import quote
from typing import Optional

mcp = FastMCP("OSINT Public Data Server", stateless_http=True)

# ============ Domain Intelligence ============

@mcp.tool
def domain_recon(domain: str) -> dict:
    """
    Perform passive recon on a domain:
    RDAP registration info, DNS records, subdomains from crt.sh.
    """
    result = {"domain": domain, "whois": None, "dns": {}, "subdomains": []}
    
    # RDAP (no API key needed)
    try:
        r = httpx.get(f"https://rdap.org/domain/{domain}", timeout=15, follow_redirects=True)
        if r.status_code == 200:
            data = r.json()
            result["whois"] = {
                "handle": data.get("handle"),
                "status": data.get("status"),
                "events": data.get("events"),
                "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", [])],
                "entities": [
                    {
                        "roles": e.get("roles"),
                        "vcard": e.get("vcardArray", [None, []])[1] if e.get("vcardArray") else []
                    }
                    for e in data.get("entities", [])
                ]
            }
    except Exception as e:
        result["whois_error"] = str(e)
    
    # DNS records
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"]:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            result["dns"][rtype] = [str(a) for a in answers]
        except Exception:
            result["dns"][rtype] = []
    
    # Subdomains from crt.sh
    try:
        r = httpx.get(
            f"https://crt.sh/?q=%25.{quote(domain)}&output=json",
            timeout=20
        )
        if r.status_code == 200:
            certs = r.json()
            subs = set()
            for c in certs:
                name = c.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(domain) and "*" not in line:
                        subs.add(line)
            result["subdomains"] = sorted(subs)[:100]
    except Exception as e:
        result["subdomains_error"] = str(e)
    
    return result


# ============ IP Intelligence ============

@mcp.tool
def ip_recon(ip: str) -> dict:
    """
    Passive recon on an IP:
    RDAP network info, reverse DNS, ASN via RIPEstat.
    """
    result = {"ip": ip, "rdap": None, "ptr": None, "asn": None}
    
    # RDAP
    try:
        r = httpx.get(f"https://rdap.org/ip/{ip}", timeout=15, follow_redirects=True)
        if r.status_code == 200:
            data = r.json()
            result["rdap"] = {
                "name": data.get("name"),
                "handle": data.get("handle"),
                "country": data.get("country"),
                "startAddress": data.get("startAddress"),
                "endAddress": data.get("endAddress"),
                "entities": [
                    {
                        "roles": e.get("roles"),
                        "vcard": e.get("vcardArray", [None, []])[1] if e.get("vcardArray") else []
                    }
                    for e in data.get("entities", [])
                ]
            }
    except Exception as e:
        result["rdap_error"] = str(e)
    
    # Reverse DNS
    try:
        rev = dns.reversename.from_address(ip)
        answers = dns.resolver.resolve(rev, "PTR", lifetime=5)
        result["ptr"] = [str(a) for a in answers]
    except Exception:
        result["ptr"] = None
    
    # ASN via RIPEstat
    try:
        r = httpx.get(
            f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}",
            timeout=15
        )
        if r.status_code == 200:
            data = r.json().get("data", {})
            result["asn"] = {
                "asns": data.get("asns"),
                "prefix": data.get("resource"),
                "holder": data.get("holder")
            }
    except Exception as e:
        result["asn_error"] = str(e)
    
    return result


# ============ File Hash Analysis ============

@mcp.tool
def file_hash_analysis(file_hash: str) -> dict:
    """
    Analyze a file hash (MD5/SHA1/SHA256) using keyless public sources:
    CIRCL hashlookup (NSRL known-good) + AlienVault OTX.
    """
    file_hash = file_hash.strip().lower()
    result = {"hash": file_hash, "hash_type": None, "verdict": "unknown", "sources": {}}
    
    # Detect hash type
    if re.fullmatch(r"[a-f0-9]{32}", file_hash):
        result["hash_type"] = "md5"
    elif re.fullmatch(r"[a-f0-9]{40}", file_hash):
        result["hash_type"] = "sha1"
    elif re.fullmatch(r"[a-f0-9]{64}", file_hash):
        result["hash_type"] = "sha256"
    else:
        return {"error": "Invalid hash format"}
    
    # CIRCL hashlookup
    try:
        r = httpx.get(f"https://hashlookup.circl.lu/lookup/{result['hash_type']}/{file_hash}", timeout=15)
        if r.status_code == 200:
            data = r.json()
            result["sources"]["circl"] = {
                "known": True,
                "filename": data.get("FileName"),
                "product": data.get("ProductName"),
                "hashlookup_score": data.get("hashlookup:score")
            }
            if data.get("FileName"):
                result["verdict"] = "known_good"
        elif r.status_code == 404:
            result["sources"]["circl"] = {"known": False}
    except Exception as e:
        result["sources"]["circl_error"] = str(e)
    
    # AlienVault OTX (keyless)
    try:
        r = httpx.get(
            f"https://otx.alienvault.com/api/v1/indicators/file/{file_hash}/general",
            timeout=15
        )
        if r.status_code == 200:
            data = r.json()
            pulse_count = data.get("pulse_info", {}).get("count", 0)
            result["sources"]["otx"] = {
                "pulse_count": pulse_count,
                "malicious": pulse_count > 0
            }
            if pulse_count > 0:
                result["verdict"] = "suspicious_or_malicious"
    except Exception as e:
        result["sources"]["otx_error"] = str(e)
    
    return result


# ============ Email Intelligence ============

@mcp.tool
def email_recon(email: str) -> dict:
    """
    Passive email intelligence:
    DNS MX/SPF/DMARC checks, Gravatar existence.
    No API keys required.
    """
    result = {"email": email, "domain": None, "dns": {}, "gravatar": None}
    
    if "@" not in email:
        return {"error": "Invalid email"}
    
    domain = email.split("@")[1]
    result["domain"] = domain
    
    # MX
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=5)
        result["dns"]["MX"] = [str(a) for a in answers]
    except Exception:
        result["dns"]["MX"] = []
    
    # SPF (TXT records containing v=spf1)
    try:
        answers = dns.resolver.resolve(domain, "TXT", lifetime=5)
        txts = [str(a) for a in answers]
        result["dns"]["SPF"] = [t for t in txts if "v=spf1" in t]
        result["dns"]["DMARC"] = None
    except Exception:
        result["dns"]["SPF"] = []
    
    # DMARC
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=5)
        result["dns"]["DMARC"] = [str(a) for a in answers]
    except Exception:
        result["dns"]["DMARC"] = []
    
    # Gravatar (MD5 of email)
    try:
        md5 = hashlib.md5(email.lower().encode()).hexdigest()
        r = httpx.get(f"https://www.gravatar.com/avatar/{md5}?d=404", timeout=10)
        result["gravatar"] = {"exists": r.status_code == 200}
    except Exception:
        result["gravatar"] = {"exists": None}
    
    return result


# ============ Phone Number Intelligence ============

@mcp.tool
def phone_recon(phone: str, country_code: str = "US") -> dict:
    """
    Offline phone number parsing (carrier, region, line type)
    plus optional public web page search for associations.
    """
    result = {"phone": phone, "valid": False, "info": None, "web_mentions": []}
    
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, number_type
        
        parsed = phonenumbers.parse(phone, country_code)
        result["valid"] = phonenumbers.is_valid_number(parsed)
        
        if result["valid"]:
            result["info"] = {
                "country_code": parsed.country_code,
                "national_number": parsed.national_number,
                "carrier": carrier.name_for_number(parsed, "en"),
                "region": geocoder.description_for_number(parsed, "en"),
                "line_type": str(number_type(parsed)),
                "formatted_e164": phonenumbers.format_number(
                    parsed, phonenumbers.PhoneNumberFormat.E164
                )
            }
    except ImportError:
        result["error"] = "phonenumbers not installed"
    except Exception as e:
        result["error"] = str(e)
    
    # Optional: search public pages via DuckDuckGo HTML (no API)
    # Note: This is fragile and may be rate-limited
    if result["valid"]:
        try:
            e164 = result["info"]["formatted_e164"]
            r = httpx.get(
                f"https://html.duckduckgo.com/html/?q={quote(e164)}",
                headers={"User-Agent": "Mozilla/5.0"},
                timeout=15
            )
            if r.status_code == 200:
                # Extract result snippets crudely
                snippets = re.findall(r'class="result__snippet"[^>]*>(.*?)</a>', r.text, re.S)
                result["web_mentions"] = [
                    re.sub(r"<[^>]+>", "", s).strip()[:200]
                    for s in snippets[:5]
                ]
        except Exception:
            pass
    
    return result


# ============ Google Search (optional, fragile) ============

@mcp.tool
def google_search_osint(query: str, num_results: int = 5) -> dict:
    """
    Scrape Google search results for OSINT queries.
    WARNING: May trigger CAPTCHAs. Use sparingly.
    Requires stealth-google-search package + local Chrome.
    """
    try:
        from stealth_google_search import get_search
        results = get_search(query, pages=1, headless=True)
        items = results.get("results", [])[:num_results]
        return {
            "query": query,
            "results": [
                {
                    "title": item.get("title"),
                    "url": item.get("url"),
                    "snippet": item.get("description")
                }
                for item in items
            ]
        }
    except ImportError:
        return {"error": "stealth-google-search not installed"}
    except Exception as e:
        return {"error": str(e), "note": "Google may have blocked the request"}


if __name__ == "__main__":
    # Run with HTTP transport for ChatGPT compatibility
    port = int(os.environ.get("PORT", 8000))
    mcp.run(
        transport="http",
        host="0.0.0.0",
        port=port
    )
