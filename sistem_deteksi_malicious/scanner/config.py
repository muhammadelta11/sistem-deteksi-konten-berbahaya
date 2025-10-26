# config.py
"""
Menyimpan semua konstanta dan konfigurasi aplikasi.
"""

DATA_FILE = 'dashboard_ranking_data_multi.csv'
DATASET_FILE = 'labeling_judol_dan_aman-26.csv'
MODEL_FILE = 'seo_poisoning_best_model.joblib'

MALICIOUS_KEYWORDS = [
    "slot", "gacor", "judi", "poker", "casino", "togel", "sbobet",
    "deposit pulsa", "bokep", "porn", "xxx", "nonton film dewasa",
    "hacked", "defaced", "deface", "gambling", "betting", "taruhan"
]

# Blacklist API Configuration
ABUSEIPDB_API_KEY = 'your_abuseipdb_api_key_here'  # Replace with actual API key or load from env
BLACKLIST_SOURCES = [
    'abuseipdb',  # Add more sources if needed, e.g., 'virustotal'
]
