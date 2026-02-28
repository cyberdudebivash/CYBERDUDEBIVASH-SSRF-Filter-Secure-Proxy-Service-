# cyberdudebivash_ssrf_filter/secure_proxy.py
# Secure proxy fetcher with built-in SSRF protection
# Copyright © 2026 Bivash Kumar (CyberDudeBivash) - All Rights Reserved

import requests
import asyncio
import logging
from typing import Optional, Dict
from .ssrf_filter import CyberDudeBivashSSRFFilter

logger = logging.getLogger(__name__)

class SecureProxyFetcher:
    """
    Safe URL fetching service that applies SSRF filter before any network request.
    """
    def __init__(self, filter_obj: CyberDudeBivashSSRFFilter, timeout: int = 10):
        self.filter = filter_obj
        self.timeout = timeout

    async def fetch(self, url: str, headers: Optional[Dict] = None) -> Optional[str]:
        """Fetch URL only if it passes SSRF filter."""
        if not self.filter.is_safe_url(url):
            logger.warning(f"Fetch blocked by SSRF filter: {url}")
            return None

        try:
            response = requests.get(url, headers=headers or {}, timeout=self.timeout)
            response.raise_for_status()
            return response.text
        except Exception as e:
            logger.error(f"Safe fetch failed for {url}: {e}")
            return None


# CLI example
if __name__ == "__main__":
    import sys
    filter_obj = CyberDudeBivashSSRFFilter()
    fetcher = SecureProxyFetcher(filter_obj)
    if len(sys.argv) > 1:
        content = asyncio.run(fetcher.fetch(sys.argv[1]))
        print(content or "Blocked or failed")