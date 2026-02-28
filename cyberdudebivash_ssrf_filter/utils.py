# cyberdudebivash_ssrf_filter/utils.py
# Utility functions for STIX, OpenCTI, logging, etc.
# Copyright © 2026 Bivash Kumar (CyberDudeBivash) - All Rights Reserved

import json
from datetime import datetime
from uuid import uuid4
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)

def export_stix_bundle(anomalies: List[Dict], bundle_id: str = None) -> Dict:
    """Generate STIX 2.1 bundle for detected SSRF attempts."""
    if not bundle_id:
        bundle_id = f"bundle--{uuid4()}"

    objects = []
    for anomaly in anomalies:
        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid4()}",
            "created_by_ref": "identity--cyberdudebivash",
            "created": datetime.utcnow().isoformat() + "Z",
            "modified": datetime.utcnow().isoformat() + "Z",
            "name": "SSRF Attempt Detected",
            "description": f"Blocked SSRF attempt: {anomaly.get('url', 'unknown')}",
            "pattern_type": "stix",
            "pattern": f"[url:value = '{anomaly.get('url', 'unknown')}']",
            "valid_from": datetime.utcnow().isoformat() + "Z",
            "labels": ["ssrf", "blocked"]
        }
        objects.append(indicator)

    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects
    }