import re
from urllib.parse import urlparse

# List of suspicious words commonly found in phishing URLs
SUSPICIOUS_WORDS = [
    'login', 'verify', 'secure', 'account', 'bank', 'update', 'signin', 
    'webscr', 'admin', 'ebayisapi', 'verification', 'recover', 'wallet',
    'password', 'credential', 'validate', 'login-page', 'free', 'giftcard',
    'support', 'service', 'billing', 'activity'
]

def get_hostname(url):
    """
    Extracts the hostname from a URL.
    Handles URLs with or without scheme (e.g., http/https).
    """
    url = url.strip()
    if not re.match(r'^https?://', url, re.IGNORECASE):
        url = 'http://' + url
    
    try:
        parsed = urlparse(url)
        return parsed.netloc.split(':')[0]  # Remove port if present
    except Exception:
        return ""

def is_ip_address(hostname):
    """
    Checks if a hostname is an IP address (IPv4 or IPv6).
    """
    # Check for IPv4
    ipv4_pattern = r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$'
    if re.match(ipv4_pattern, hostname):
        parts = hostname.split('.')
        return int(all(0 <= int(part) <= 255 for part in parts))
        
    # Check for IPv6 (simplified check for presence of colons and valid hex characters)
    ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
    if ':' in hostname:
        return 1
        
    return 0

def count_subdomains(hostname):
    """
    Counts the number of subdomains in the hostname.
    E.g., 'www.google.com' -> 'google.com' has 0 subdomains (after stripping www).
    'mail.google.com' -> 1 subdomain.
    'sports.news.co.uk' -> 1 subdomain (treating 'co.uk' as suffix).
    """
    if not hostname or is_ip_address(hostname):
        return 0
        
    # Remove 'www.' from the beginning
    if hostname.lower().startswith('www.'):
        hostname = hostname[4:]
        
    parts = hostname.split('.')
    if len(parts) <= 2:
        return 0
        
    # Common double suffixes
    double_suffixes = {'co.uk', 'org.uk', 'gov.uk', 'com.br', 'net.br', 'org.br', 'co.in', 'net.in', 'org.in', 'co.jp'}
    
    # Check if the last two parts form a double suffix
    last_two = '.'.join(parts[-2:]).lower()
    if last_two in double_suffixes:
        # For co.uk, main domain is part[-3]
        # E.g. sports.news.co.uk -> parts: ['sports', 'news', 'co', 'uk']. Last 3: 'news.co.uk'. Subdomains: 'sports' (1)
        return max(0, len(parts) - 3)
        
    return max(0, len(parts) - 2)

def extract_features(url):
    """
    Extracts features from a URL for phishing detection.
    
    Parameters:
        url (str): The raw URL to analyze.
        
    Returns:
        dict: A dictionary of feature names and their values.
    """
    url = url.strip()
    
    # Feature 1: URL length
    url_length = len(url)
    
    # Feature 2: Number of dots
    num_dots = url.count('.')
    
    # Feature 3: Number of hyphens
    num_hyphens = url.count('-')
    
    # Feature 4: Number of special characters
    special_chars = ['@', '?', '=', '&', '_', '%']
    num_special_chars = sum(url.count(char) for char in special_chars)
    
    # Extract hostname for specific hostname features
    hostname = get_hostname(url)
    
    # Feature 5: Presence of IP address
    has_ip = is_ip_address(hostname)
    
    # Feature 6: Presence of HTTPS (secure scheme)
    # Check if URL starts with https (case-insensitive)
    has_https = 1 if url.lower().startswith('https://') else 0
    
    # Feature 7: Number of subdomains
    num_subdomains = count_subdomains(hostname)
    
    # Feature 8: Presence of suspicious words (case-insensitive search in the entire URL)
    url_lower = url.lower()
    suspicious_words = 1 if any(word in url_lower for word in SUSPICIOUS_WORDS) else 0
    
    return {
        'url_length': url_length,
        'num_dots': num_dots,
        'num_hyphens': num_hyphens,
        'num_special_chars': num_special_chars,
        'has_ip': has_ip,
        'has_https': has_https,
        'num_subdomains': num_subdomains,
        'suspicious_words': suspicious_words
    }
