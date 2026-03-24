import os
import requests
import logging
import io
import zipfile
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

class BYOVDScraper:
    def __init__(self):
        # Fetch URLs from .env
        self.lol_url = os.getenv('URL_LOLDRIVERS')
        self.ms_url = os.getenv('URL_MICROSOFT')
        
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'BYOVD-Collector-Service/1.0'})

    def get_loldrivers(self):
        """Fetch raw JSON from LOLDrivers."""
        if not self.lol_url:
            logger.error("URL_LOLDRIVERS not found in .env")
            return []
        try:
            resp = self.session.get(self.lol_url, timeout=30)
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            logger.error(f"LOLDrivers fetch error: {e}")
            return []

    def get_microsoft_blocklist(self):
        """Download Microsoft ZIP and return XML content."""
        if not self.ms_url:
            logger.error("URL_MICROSOFT not found in .env")
            return None
        try:
            resp = self.session.get(self.ms_url, timeout=60)
            resp.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
                xml_files = [f for f in z.namelist() if f.lower().endswith('.xml')]
                return z.read(xml_files[0]) if xml_files else None
        except Exception as e:
            logger.error(f"Microsoft fetch error: {e}")
            return None