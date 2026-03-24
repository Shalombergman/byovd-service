import re
import pandas as pd
import logging

logger = logging.getLogger(__name__)

def clean_driver_name(name):
    """Clean technical noise from driver filenames."""
    if not name or str(name).lower() in ['unknown', 'nan']:
        return "Unknown"
    
    name = str(name)
    # Remove Microsoft prefixes
    prefixes = r'^(ID_DENY_|ID_FILE_RULE_|ID_FILEPUBLISHER_|ID_ALLOW_|ID_FILE_ATTRIB_|ID\sDENY\s)'
    name = re.sub(prefixes, '', name, flags=re.IGNORECASE)
    
    # Remove hash suffixes
    suffixes = r'\sHash\s(Page\s)?(Sha256|Sha1|Sha384|Sha)$'
    name = re.sub(suffixes, '', name, flags=re.IGNORECASE)
    
    return name.replace('_', ' ').strip()

def aggregate_drivers(all_rows):
    """Aggregate records using Pandas grouping logic."""
    if not all_rows:
        return []

    df = pd.DataFrame(all_rows)
    df['name_key'] = df['Driver_Name'].str.lower()
    
    # Avoid over-merging 'Unknown' drivers
    mask = df['name_key'] == 'unknown'
    df.loc[mask, 'name_key'] = 'unknown_' + df.loc[mask, 'SHA256'].str[:8]

    # Grouping rules
    agg_logic = {
        'Source': lambda x: ' & '.join(sorted(set(x))),
        'SHA256': lambda x: ', '.join(sorted(set(filter(None, x)))),
        'SHA1': lambda x: ', '.join(sorted(set(filter(None, x)))),
        'MD5': lambda x: ', '.join(sorted(set(filter(None, x)))),
        'Publisher': 'first',
        'Description': 'first',
        'Category': 'first',
        'Driver_Name': 'first'
    }

    final_df = df.groupby('name_key').agg(agg_logic).reset_index(drop=True)
    logger.info(f"Aggregation: {len(df)} -> {len(final_df)} unique records.")
    return final_df.to_dict('records')