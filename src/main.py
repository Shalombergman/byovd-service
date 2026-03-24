import os
import time
import logging
import xml.etree.ElementTree as ET
import pandas as pd
from dotenv import load_dotenv

from src.scraper import BYOVDScraper
from src.processor import clean_driver_name, aggregate_drivers

load_dotenv()

logging.basicConfig(
    level=os.getenv('LOG_LEVEL', 'INFO'),
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def parse_ms_xml(xml_content):
    """Parse Microsoft XML into raw list of dicts."""
    drivers = []
    root = ET.fromstring(xml_content)
    for elem in root.iter():
        tag = elem.tag.split('}')[-1].lower()
        if tag in ['deny', 'filerule', 'fileattrib']:
            at = {k.lower(): v for k, v in elem.attrib.items()}
            h = at.get('hash', '').upper()
            drivers.append({
                'Source': 'Microsoft',
                'Driver_Name': clean_driver_name(at.get('filename') or at.get('internalname')),
                'SHA256': h if len(h) == 64 else '',
                'SHA1': h if len(h) == 40 else '',
                'MD5': h if len(h) == 32 else '',
                'Publisher': 'Microsoft', 'Description': 'Blocked by WDAC', 'Category': 'vulnerable'
            })
    return drivers

def run_sync():
    scraper = BYOVDScraper()
    output_path = os.getenv('OUTPUT_PATH', '/app/data/output.csv')
    
    logger.info("Starting Sync...")
    
    # 1. Fetch
    lol_raw = scraper.get_loldrivers()
    ms_xml = scraper.get_microsoft_blocklist()
    
    # 2. Extract LOLDrivers
    all_data = []
    for item in lol_raw:
        for sample in item.get('KnownVulnerableSamples', []):
            all_data.append({
                'Source': 'LOLDrivers.io',
                'Driver_Name': clean_driver_name(sample.get('Filename')),
                'SHA256': (sample.get('SHA256') or '').upper(),
                'MD5': (sample.get('MD5') or '').upper(),
                'SHA1': (sample.get('SHA1') or '').upper(),
                'Publisher': sample.get('Publisher', ''),
                'Description': item.get('Description', ''),
                'Category': item.get('Category', 'vulnerable')
            })
    
    # 3. Extract Microsoft
    if ms_xml:
        all_data.extend(parse_ms_xml(ms_xml))

    if not all_data:
        logger.warning("No data found to process.")
        return

    # 4. Process & Save
    final_list = aggregate_drivers(all_data)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    pd.DataFrame(final_list).to_csv(output_path, index=False)
    logger.info(f"Saved {len(final_list)} drivers to {output_path}")

def main():
    interval = int(os.getenv('SYNC_INTERVAL_SECONDS', 86400))
    while True:
        try:
            run_sync()
        except Exception as e:
            logger.error(f"Sync loop error: {e}")
        
        logger.info(f"Sleeping for {interval} seconds...")
        time.sleep(interval)

if __name__ == "__main__":
    main()