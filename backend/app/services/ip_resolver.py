import re
import httpx

def is_local_ip(ip: str) -> bool:
    if not ip:
        return True
    ip = ip.strip().lower()
    if ip in ("127.0.0.1", "::1", "localhost", "unknown"):
        return True
    # Check for private IPv4 patterns (10.x.x.x, 192.168.x.x, 172.16.x.x-172.31.x.x)
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)", ip):
        return True
    # Check for private/local IPv6 patterns (fe80:, fc00:, fd00:)
    if ip.startswith("fe80:") or ip.startswith("fc00:") or ip.startswith("fd00:"):
        return True
    return False

def get_public_ipv4() -> str:
    # 1. Try api.ipify.org (IPv4 only)
    try:
        with httpx.Client(timeout=1.2) as client:
            resp = client.get("https://api.ipify.org")
            if resp.status_code == 200:
                val = resp.text.strip()
                if val:
                    return val
    except Exception:
        pass

    # 2. Try ipv4.icanhazip.com (IPv4 only)
    try:
        with httpx.Client(timeout=1.2) as client:
            resp = client.get("https://ipv4.icanhazip.com")
            if resp.status_code == 200:
                val = resp.text.strip()
                if val:
                    return val
    except Exception:
        pass

    return "Not Available"

def get_public_ipv6() -> str:
    # 1. Try api6.ipify.org (IPv6 only)
    try:
        with httpx.Client(timeout=1.2) as client:
            resp = client.get("https://api6.ipify.org")
            if resp.status_code == 200:
                val = resp.text.strip()
                if val:
                    return val
    except Exception:
        pass

    # 2. Try ipv6.icanhazip.com (IPv6 only)
    try:
        with httpx.Client(timeout=1.2) as client:
            resp = client.get("https://ipv6.icanhazip.com")
            if resp.status_code == 200:
                val = resp.text.strip()
                if val:
                    return val
    except Exception:
        pass

    return "Not Available"

def resolve_real_ip(detected_ip: str) -> str:
    """
    If the detected_ip is a local or loopback IP, resolve the machine's external public IPs.
    Otherwise, return the detected_ip.
    """
    cleaned = (detected_ip or "").strip()
    if is_local_ip(cleaned):
        v4 = get_public_ipv4()
        v6 = get_public_ipv6()
        
        parts = []
        if v4 and v4 != "Not Available":
            parts.append(v4)
        if v6 and v6 != "Not Available":
            parts.append(f"IPv6: {v6}")
            
        if parts:
            return " / ".join(parts)
        return "unknown_public_ip"
    return cleaned
