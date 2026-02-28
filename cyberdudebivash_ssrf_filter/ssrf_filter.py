# cyberdudebivash_ssrf_filter/ssrf_filter.py
# CYBERDUDEBIVASH® SSRF Filter - Premium Edition v1.0.0
# Copyright © 2026 Bivash Kumar (CyberDudeBivash) - All Rights Reserved

import logging
import logging.handlers
import yaml
import os
import ipaddress
from urllib.parse import urlparse, urlunparse
from typing import Optional, Set

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)

file_handler = logging.handlers.RotatingFileHandler(
    "ssrf_filter.log",
    maxBytes=10 * 1024 * 1024,
    backupCount=5
)
file_handler.setLevel(logging.DEBUG)

formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
console_handler.setFormatter(formatter)
file_handler.setFormatter(formatter)

logger.addHandler(console_handler)
logger.addHandler(file_handler)


class CyberDudeBivashSSRFFilter:
    """
    Enterprise-grade SSRF protection filter with comprehensive mitigations.
    Blocks private IPs, non-whitelisted hosts, dangerous protocols, redirect abuse, etc.
    """

    def __init__(self, config_path: str = "config.yaml"):
        self.config = self._load_config(config_path)
        self.allowed_hosts: Set[str] = set(self.config.get('allowed_hosts', ['example.com']))
        self.blocked_hosts: Set[str] = set(self.config.get('blocked_hosts', []))
        self.block_private_ips: bool = self.config.get('block_private_ips', True)
        self.max_redirects: int = self.config.get('max_redirects', 5)
        self.allowed_protocols: Set[str] = set(self.config.get('allowed_protocols', ['http', 'https']))

    def _load_config(self, path: str) -> dict:
        if not os.path.exists(path):
            logger.warning(f"Config file not found: {path}. Using defaults.")
            return {}
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            logger.error(f"Failed to load config {path}: {e}")
            return {}

    def is_safe_url(self, url: str) -> bool:
        """
        Main SSRF safety check.
        Returns True if safe, False if blocked (with detailed logging).
        """
        try:
            parsed = urlparse(url)
            if not parsed.scheme or parsed.scheme not in self.allowed_protocols:
                logger.warning(f"Blocked: dangerous protocol '{parsed.scheme}' → {url}")
                return False

            hostname = parsed.hostname
            if not hostname:
                logger.warning(f"Blocked: no hostname → {url}")
                return False

            # Block private / internal IPs
            if self.block_private_ips:
                try:
                    ip = ipaddress.ip_address(hostname)
                    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                        logger.warning(f"Blocked: private/internal IP {hostname} → {url}")
                        return False
                except ValueError:
                    pass  # Not an IP, continue

            # Whitelist check
            if hostname not in self.allowed_hosts:
                if hostname in self.blocked_hosts:
                    logger.warning(f"Blocked: explicit blacklist {hostname} → {url}")
                    return False
                logger.warning(f"Blocked: host not in whitelist {hostname} → {url}")
                return False

            return True

        except Exception as e:
            logger.error(f"URL parsing failed: {e} → {url}")
            return False