import pytest
from cyberdudebivash_ssrf_filter.ssrf_filter import CyberDudeBivashSSRFFilter


def test_safe_url_allowed():
    filter_obj = CyberDudeBivashSSRFFilter()
    filter_obj.allowed_hosts = {'example.com'}
    assert filter_obj.is_safe_url("https://example.com/path") is True


def test_blocked_private_ip():
    filter_obj = CyberDudeBivashSSRFFilter()
    filter_obj.block_private_ips = True
    assert filter_obj.is_safe_url("http://192.168.1.1") is False
    assert filter_obj.is_safe_url("http://10.0.0.1") is False


def test_blocked_protocol():
    filter_obj = CyberDudeBivashSSRFFilter()
    filter_obj.allowed_protocols = {'https'}
    assert filter_obj.is_safe_url("http://example.com") is False
    assert filter_obj.is_safe_url("file:///etc/passwd") is False


def test_blocked_host():
    filter_obj = CyberDudeBivashSSRFFilter()
    filter_obj.blocked_hosts = {'evil.com'}
    assert filter_obj.is_safe_url("https://evil.com") is False