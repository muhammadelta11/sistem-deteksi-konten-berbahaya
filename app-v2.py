import streamlit as st
import pandas as pd
import joblib
from serpapi.google_search import GoogleSearch
import time
import os
import requests
from bs4 import BeautifulSoup
import re
from datetime import datetime, timedelta
import whois
from urllib.parse import urljoin, urlparse
import urllib.robotparser
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
import warnings
warnings.filterwarnings('ignore')
import json
import csv
import sqlite3
import plotly.express as px
import plotly.graph_objects as go
from fpdf import FPDF
import schedule
from threading import Thread
import time as time_module
import hashlib

# --- Konfigurasi Halaman ---
st.set_page_config(
    page_title="Detektor SEO Poisoning Komprehensif",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- Konstanta ---
DATA_FILE = 'dashboard_ranking_data_multi.csv'
DATASET_FILE = 'labeling_judol_dan_aman-26.csv'
DB_FILE = 'seo_poisoning.db'
MALICIOUS_KEYWORDS = [
    "slot", "gacor", "judi", "poker", "casino", "togel", "sbobet", 
    "deposit pulsa", "bokep", "porn", "xxx", "nonton film dewasa",
    "hacked", "defaced", "deface", "gambling", "betting", "taruhan"
]

# --- Inisialisasi Database ---
def init_database():
    """Menginisialisasi database SQLite"""
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    
    # Tabel untuk hasil scan
    c.execute('''CREATE TABLE IF NOT EXISTS scan_results
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT NOT NULL,
                  url TEXT NOT NULL,
                  title TEXT,
                  description TEXT,
                  label TEXT,
                  confidence REAL,
                  keywords_found TEXT,
                  suspicious_links TEXT,
                  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                  UNIQUE(domain, url))''')
    
    # Tabel untuk dashboard ranking
    c.execute('''CREATE TABLE IF NOT EXISTS domain_rankings
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT UNIQUE NOT NULL,
                  jumlah_kasus INTEGER DEFAULT 0,
                  hack_judol INTEGER DEFAULT 0,
                  pornografi INTEGER DEFAULT 0,
                  hacked INTEGER DEFAULT 0,
                  last_scan DATETIME)''')
    
    # Tabel untuk dataset training
    c.execute('''CREATE TABLE IF NOT EXISTS training_data
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  url TEXT UNIQUE NOT NULL,
                  title TEXT,
                  description TEXT,
                  label_status TEXT,
                  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)''')
    
    # Tabel untuk scheduled scans
    c.execute('''CREATE TABLE IF NOT EXISTS scheduled_scans
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT NOT NULL,
                  frequency TEXT NOT NULL,
                  next_scan DATETIME,
                  is_active INTEGER DEFAULT 1)''')
    
    conn.commit()
    conn.close()

# Panggil inisialisasi database
init_database()

# --- Fungsi Database ---
def save_scan_result(domain, url, title, description, label, confidence, keywords_found, suspicious_links):
    """Menyimpan hasil scan ke database"""
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        
        # Convert dictionaries to JSON strings
        keywords_json = json.dumps(keywords_found) if keywords_found else "{}"
        links_json = json.dumps(suspicious_links) if suspicious_links else "[]"
        
        c.execute('''INSERT OR REPLACE INTO scan_results 
                     (domain, url, title, description, label, confidence, keywords_found, suspicious_links)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                     (domain, url, title, description, label, confidence, keywords_json, links_json))
        
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        st.error(f"Error saving to database: {str(e)}")
        return False

def get_scan_history(domain=None, limit=50):
    """Mengambil riwayat scan dari database"""
    try:
        conn = sqlite3.connect(DB_FILE)
        
        if domain:
            query = "SELECT * FROM scan_results WHERE domain = ? ORDER BY timestamp DESC LIMIT ?"
            df = pd.read_sql_query(query, conn, params=(domain, limit))
        else:
            query = "SELECT * FROM scan_results ORDER BY timestamp DESC LIMIT ?"
            df = pd.read_sql_query(query, conn, params=(limit,))
        
        conn.close()
        
        # Parse JSON fields
        if 'keywords_found' in df.columns:
            df['keywords_found'] = df['keywords_found'].apply(lambda x: json.loads(x) if x else {})
        if 'suspicious_links' in df.columns:
            df['suspicious_links'] = df['suspicious_links'].apply(lambda x: json.loads(x) if x else [])
            
        return df
    except Exception as e:
        st.error(f"Error retrieving scan history: {str(e)}")
        return pd.DataFrame()

# --- Fungsi untuk mengelola dataframe ---
def ensure_dataframe_columns(df):
    """Memastikan semua kolom yang diperlukan ada dalam dataframe"""
    required_columns = ['domain', 'jumlah_kasus', 'hack_judol', 'pornografi', 'hacked', 'last_scan']
    
    for col in required_columns:
        if col not in df.columns:
            if col == 'domain':
                df[col] = ''
            elif col == 'last_scan':
                df[col] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            else:
                df[col] = 0
    
    return df

def load_or_create_dataframe():
    """Memuat atau membuat dataframe dengan kolom yang benar"""
    if os.path.exists(DATA_FILE):
        df = pd.read_csv(DATA_FILE)
        df = ensure_dataframe_columns(df)
    else:
        df = pd.DataFrame(columns=['domain', 'jumlah_kasus', 'hack_judol', 'pornografi', 'hacked', 'last_scan'])
    
    return df

def load_or_create_dataset():
    """Memuat atau membuat dataset untuk training dari database"""
    try:
        conn = sqlite3.connect(DB_FILE)
        query = "SELECT * FROM training_data"
        df = pd.read_sql_query(query, conn)
        conn.close()
        
        # Pastikan kolom yang diperlukan ada
        required_cols = ["url", "title", "description", "timestamp", "label_status"]
        for col in required_cols:
            if col not in df.columns:
                df[col] = ""
                
        return df
    except:
        return pd.DataFrame(columns=["url", "title", "description", "timestamp", "label_status"])

def add_to_dataset(url, title, description, label_status):
    """Menambahkan data baru ke dataset di database"""
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        
        # Cek jika URL sudah ada
        c.execute("SELECT COUNT(*) FROM training_data WHERE url = ?", (url,))
        if c.fetchone()[0] > 0:
            st.warning(f"URL sudah ada dalam dataset: {url}")
            conn.close()
            return False
        
        # Tambahkan data baru
        c.execute('''INSERT INTO training_data (url, title, description, label_status)
                     VALUES (?, ?, ?, ?)''',
                     (url, title[:500], description[:1000], label_status))
        
        conn.commit()
        conn.close()
        
        st.success(f"Data berhasil ditambahkan ke dataset dengan label: {label_status}")
        return True
        
    except Exception as e:
        st.error(f"Gagal menambahkan data ke dataset: {str(e)}")
        return False

# --- Fungsi Utama ---

@st.cache_resource
def load_resources():
    """Memuat model ML, mapping label, dan data dashboard."""
    try:
        model_data = joblib.load('seo_poisoning_best_model.joblib')
    except:
        st.error("Model ML tidak ditemukan. Pastikan file 'seo_poisoning_best_model.joblib' ada.")
        model_data = {'model': None, 'label_mapping': {}}
    
    ranking_data = load_or_create_dataframe()
    
    return model_data['model'], model_data['label_mapping'], ranking_data

def setup_selenium_driver():
    """Setup Selenium WebDriver"""
    chrome_options = Options()
    chrome_options.add_argument("--headless")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument("user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
    
    try:
        driver = webdriver.Chrome(options=chrome_options)
        driver.set_page_load_timeout(30)
        return driver
    except Exception as e:
        st.warning(f"Selenium tidak dapat diinisialisasi: {e}")
        return None

def domain_intelligence(domain):
    """Analisis informasi domain"""
    try:
        w = whois.whois(domain)
        
        # Handle date conversion untuk menghindari serialization error
        creation_date = w.creation_date
        expiration_date = w.expiration_date
        
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]
        
        # Convert to string untuk menghindari serialization issues
        creation_str = creation_date.strftime("%Y-%m-%d") if creation_date else "Unknown"
        expiration_str = expiration_date.strftime("%Y-%m-%d") if expiration_date else "Unknown"
        
        info = {
            'creation_date': creation_str,
            'expiration_date': expiration_str,
            'registrar': str(w.registrar) if w.registrar else "Unknown",
            'name_servers': [str(ns) for ns in w.name_servers] if w.name_servers else [],
            'status': str(w.status) if w.status else "Unknown",
            'emails': [str(email) for email in w.emails] if w.emails else []
        }
        
        if creation_date:
            age_days = (datetime.now() - creation_date).days
            info['age_days'] = age_days
            # Deteksi domain baru (potensial untuk abuse)
            if age_days < 30:
                info['red_flag'] = 'new_domain'
        
        return info
    except Exception as e:
        return {'error': str(e)}

def domain_crawler(domain, max_pages=50):
    """Crawler khusus untuk menemukan lebih banyak halaman dalam domain"""
    driver = setup_selenium_driver()
    if not driver:
        return []
    
    try:
        # Check robots.txt
        rp = urllib.robotparser.RobotFileParser()
        rp.set_url(f"https://{domain}/robots.txt")
        try:
            rp.read()
        except:
            st.warning(f"Robots.txt tidak dapat diakses untuk {domain}")
        
        visited = set()
        to_visit = [f"https://{domain}"]
        suspicious_pages = []
        
        progress_bar = st.progress(0, text="Crawling domain...")
        
        while to_visit and len(visited) < max_pages:
            if not to_visit:
                break
                
            url = to_visit.pop(0)
            if url in visited:
                continue
            
            if not rp.can_fetch("*", url) if rp else True:
                continue
            
            try:
                driver.get(url)
                WebDriverWait(driver, 10).until(
                    EC.presence_of_element_located((By.TAG_NAME, "body"))
                )
                
                # Ekstrak semua link
                links = driver.find_elements(By.TAG_NAME, "a")
                for link in links:
                    try:
                        href = link.get_attribute("href")
                        if href and domain in href and href not in visited and href not in to_visit:
                            to_visit.append(href)
                    except:
                        continue
                
                # Analisis konten halaman
                page_content = driver.page_source.lower()
                if any(keyword in page_content for keyword in MALICIOUS_KEYWORDS):
                    soup = BeautifulSoup(page_content, 'html.parser')
                    title = soup.find('title')
                    suspicious_pages.append({
                        "url": url,
                        "title": title.get_text() if title else "No Title",
                        "snippet": soup.get_text()[:200] + "..." if soup.get_text() else "No content",
                        "source": "crawler"
                    })
                
                visited.add(url)
                progress_bar.progress(len(visited)/max_pages, text=f"Crawled {len(visited)} pages...")
                
            except Exception as e:
                continue
                
        return suspicious_pages
        
    finally:
        driver.quit()

def search_google(domain, api_key):
    """Mencari konten mencurigakan di domain target."""
    queries = [
        f'site:{domain} "slot gacor" OR "situs judi" OR "deposit pulsa" OR "judi online"',
        f'site:{domain} "bokep" OR "video dewasa" OR "nonton film dewasa" OR "porn"',
        f'site:{domain} "hacked" OR "defaced" OR "deface" OR "hack"',
        f'site:{domain} "casino" OR "poker" OR "togel" OR "gambling"'
    ]
    
    all_results = []
    unique_links = set() 
    
    for i, query in enumerate(queries):
        try:
            params = {
                "engine": "google",
                "q": query,
                "api_key": api_key,
                "num": 20
            }
            
            search = GoogleSearch(params)
            results = search.get_dict().get('organic_results', [])
            
            for result in results:
                link = result.get('link')
                if link and link not in unique_links:
                    unique_links.add(link)
                    all_results.append({
                        "url": link,
                        "title": result.get('title', 'No Title'),
                        "snippet": result.get('snippet', 'No snippet'),
                        "source": f"google_query_{i+1}"
                    })
                    
        except Exception as e:
            st.error(f"Error saat mencari query '{query}': {e}")
    
    return all_results

def deep_analysis(url):
    """Mengunjungi URL dan menganalisis konten HTML-nya secara mendalam."""
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Connection': 'keep-alive',
        }
        
        response = requests.get(url, timeout=15, headers=headers, verify=False)
        response.raise_for_status()

        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Hapus tag script dan style
        for script in soup(["script", "style", "meta", "link"]):
            script.extract()
        
        page_text = soup.get_text().lower()
        
        # Analisis kata kunci
        keywords_found = {}
        for keyword in MALICIOUS_KEYWORDS:
            count = page_text.count(keyword)
            if count > 0:
                keywords_found[keyword] = int(count)  # Convert ke int biasa
        
        # Temukan tautan mencurigakan
        suspicious_links = []
        scam_domains = ["sbobet", "judi", "poker", "casino", "togel", "slot", "bokep", "porn", "xxx"]
        
        for link in soup.find_all('a', href=True):
            href = link['href'].lower()
            if any(scam_domain in href for scam_domain in scam_domains):
                suspicious_links.append({
                    "url": href,
                    "text": link.get_text(strip=True)[:50]
                })
        
        # Analisis meta tags
        meta_tags = {}
        for meta in soup.find_all('meta'):
            name = meta.get('name', meta.get('property', ''))
            content = meta.get('content', '')
            if name and content:
                meta_tags[name] = content.lower()
        
        # Check redirect
        redirect_history = [resp.url for resp in response.history]
        
        return {
            "status": "success",
            "keywords_found": keywords_found,
            "suspicious_links": suspicious_links[:10],
            "meta_tags": meta_tags,
            "redirects": redirect_history,
            "content_length": int(len(response.text)),  # Convert ke int biasa
            "response_time": float(response.elapsed.total_seconds())  # Convert ke float
        }

    except Exception as e:
        return {"status": "error", "message": f"Gagal mengakses URL: {str(e)}"}

def analyze_backlinks(domain, api_key):
    """Analisis backlink untuk menemukan pola mencurigakan"""
    try:
        params = {
            "engine": "google_search",
            "q": f"link:{domain}",
            "api_key": api_key,
            "num": 20
        }
        
        search = GoogleSearch(params)
        results = search.get_dict().get('organic_results', [])
        
        suspicious_backlinks = []
        for result in results:
            link = result.get('link')
            link_domain = urlparse(link).netloc.lower() if link else ''
            
            # Cek domain mencurigakan
            scam_indicators = ['casino', 'porn', 'gambling', 'judi', 'slot', 'bokep']
            if any(indicator in link_domain for indicator in scam_indicators):
                suspicious_backlinks.append({
                    "url": link,
                    "title": result.get('title'),
                    "domain": link_domain
                })
        
        return suspicious_backlinks
    except Exception as e:
        return []

def generate_comprehensive_report(domain, scan_data):
    """Generate laporan komprehensif"""
    total_malicious = sum(len(data['items']) for data in scan_data['categories'].values())
    
    report = {
        'scan_date': datetime.now().isoformat(),
        'domain': domain,
        'summary': {
            'total_pages_scanned': int(scan_data['total_pages']),
            'malicious_pages': int(total_malicious),
            'risk_score': int(min(100, total_malicious * 10)),
            'backlinks_analyzed': int(len(scan_data['backlinks'])),
            'suspicious_backlinks': int(len([b for b in scan_data['backlinks'] if b.get('suspicious', False)]))
        },
        'categories': scan_data['categories'],
        'domain_info': scan_data['domain_info'],
        'backlinks': scan_data['backlinks'],
        'recommendations': []
    }
    
    # Generate recommendations berdasarkan risk score
    if report['summary']['risk_score'] > 70:
        report['recommendations'].extend([
            "🚨 Immediate security audit required",
            "🔍 Investigate all suspicious pages",
            "🛡️ Implement WAF protection",
            "📧 Contact hosting provider"
        ])
    elif report['summary']['risk_score'] > 30:
        report['recommendations'].extend([
            "⚠️ Security review recommended",
            "🔍 Monitor domain regularly",
            "📊 Update security protocols"
        ])
    
    return report

def generate_pdf_report(report_data):
    """Generate PDF report dari hasil scan"""
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    
    # Hapus emoji dari teks
    title = f"SEO Poisoning Report for {report_data['domain']}"
    pdf.cell(0, 10, title, 0, 1, 'C')
    pdf.ln(10)
    
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(0, 10, "Scan Summary", 0, 1)
    pdf.set_font("Arial", '', 12)
    
    summary = report_data['summary']
    pdf.cell(0, 10, f"Scan Date: {report_data['scan_date']}", 0, 1)
    pdf.cell(0, 10, f"Total Pages Scanned: {summary['total_pages_scanned']}", 0, 1)
    pdf.cell(0, 10, f"Malicious Pages Found: {summary['malicious_pages']}", 0, 1)
    pdf.cell(0, 10, f"Risk Score: {summary['risk_score']}/100", 0, 1)
    pdf.cell(0, 10, f"Suspicious Backlinks: {summary['suspicious_backlinks']}", 0, 1)
    pdf.ln(10)
    
    # Add recommendations (tanpa emoji)
    pdf.set_font("Arial", 'B', 14)
    pdf.cell(0, 10, "Recommendations", 0, 1)
    pdf.set_font("Arial", '', 12)
    
    # Hapus emoji dari rekomendasi
    recommendations = [
        "Immediate security audit required",
        "Investigate all suspicious pages", 
        "Implement WAF protection",
        "Contact hosting provider",
        "Security review recommended",
        "Monitor domain regularly",
        "Update security protocols"
    ]
    
    # Pilih rekomendasi berdasarkan risk score
    if report_data['summary']['risk_score'] > 70:
        selected_recs = recommendations[:4]
    elif report_data['summary']['risk_score'] > 30:
        selected_recs = recommendations[4:]
    else:
        selected_recs = ["No immediate action required"]
    
    for rec in selected_recs:
        pdf.cell(0, 10, f"- {rec}", 0, 1)
    
    # Save the PDF
    filename = f"seo_report_{report_data['domain']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    pdf.output(filename)
    return filename

# --- Inisialisasi Session State ---
if 'scan_results' not in st.session_state:
    st.session_state.scan_results = None
if 'scanned_domain' not in st.session_state:
    st.session_state.scanned_domain = None
if 'scan_in_progress' not in st.session_state:
    st.session_state.scan_in_progress = False
if 'dark_mode' not in st.session_state:
    st.session_state.dark_mode = False

# --- Antarmuka Aplikasi ---
model, label_mapping, ranking_data = load_resources()
reverse_mapping = {v: k for k, v in label_mapping.items()} if label_mapping else {}

# Sidebar dengan navigasi dan settings
with st.sidebar:
    st.title("🛡️ SEO Poisoning Detector")
    
    # Dark mode toggle
    st.session_state.dark_mode = st.checkbox("Dark Mode", value=st.session_state.dark_mode)
    
    # Navigation
    page = st.radio("Navigasi", ["🔍 Pemindai Domain", "📊 Dashboard", "📈 Visualisasi", "⚙️ Konfigurasi", "📋 Riwayat Scan"])
    
    # API Key Input
    api_key = st.text_input("SerpApi API Key", type="password", help="Kunci API dari SerpApi untuk melakukan pencarian Google.")
    
    # Info Sistem
    st.divider()
    st.info(
        "🛡️ **Sistem Deteksi SEO Poisoning v2.0**\n\n"
        "Alat ini membantu mendeteksi dan menganalisis konten berbahaya "
        "pada domain yang menjadi korban SEO poisoning."
    )

# Terapkan dark mode jika dipilih
if st.session_state.dark_mode:
    st.markdown("""
        <style>
        .stApp {
            background-color: #0E1117;
            color: #FAFAFA;
        }
        </style>
    """, unsafe_allow_html=True)

# --- HALAMAN: PEMINDAI DOMAIN ---
if page == "🔍 Pemindai Domain":
    st.header("🔍 Pindai Domain Komprehensif")
    
    col1, col2 = st.columns([1, 2])
    with col1:
        scan_type = st.selectbox("Tipe Scan", ["Cepat (Google Only)", "Komprehensif (Google + Crawling)"], 
                               help="Scan komprehensif akan memakan waktu lebih lama tetapi lebih akurat")
    with col2:
        domain_input = st.text_input("Domain Target", placeholder="contoh: uns.ac.id", help="Masukkan domain tanpa http://")
        enable_backlink_analysis = st.checkbox("Aktifkan Analisis Backlink", value=True)

    if st.button("Mulai Pemindaian Komprehensif", type="primary", disabled=st.session_state.scan_in_progress):
        if not all([api_key, domain_input]):
            st.warning("Harap isi API Key dan Domain")
        else:
            st.session_state.scan_in_progress = True
            st.session_state.scan_results = None 
            st.session_state.scanned_domain = domain_input
            
            with st.spinner(f"Memulai scan komprehensif untuk {domain_input}..."):
                # Langkah 1: Domain Intelligence
                domain_info = domain_intelligence(domain_input)
                
                # Langkah 2: Google Search
                google_results = search_google(domain_input, api_key)
                
                # Langkah 3: Domain Crawling (jika dipilih)
                crawled_results = []
                if scan_type == "Komprehensif (Google + Crawling)":
                    crawled_results = domain_crawler(domain_input, max_pages=30)
                
                # Langkah 4: Backlink Analysis
                backlinks = []
                if enable_backlink_analysis:
                    backlinks = analyze_backlinks(domain_input, api_key)
                
                # Gabungkan hasil
                all_results = google_results + crawled_results
                
                if not all_results:
                    st.session_state.scan_results = {"status": "clean", "message": "Tidak ditemukan hasil"}
                else:
                    # Kategorisasi hasil
                    categories = {label_code: {"name": label_name.replace("_", " ").title(), "items": []} 
                                for label_code, label_name in reverse_mapping.items() if label_name != 'aman'}
                    
                    progress_bar = st.progress(0, text="Menganalisis konten...")
                    
                    for i, result in enumerate(all_results):
                        text = f"{result.get('title', '')} {result.get('snippet', '')}"
                        if model:
                            # Dapatkan confidence score jika model mendukung
                            if hasattr(model, 'predict_proba'):
                                pred_proba = model.predict_proba([text])[0]
                                confidence = max(pred_proba)
                                pred = model.predict([text])[0]
                                result['confidence'] = float(confidence)
                            else:
                                pred = model.predict([text])[0]
                                result['confidence'] = 1.0  # Default confidence
                                
                            if pred in categories:
                                result['deep_analysis'] = deep_analysis(result['url'])
                                categories[pred]["items"].append(result)
                                
                                # Simpan ke database
                                save_scan_result(
                                    domain_input, 
                                    result['url'], 
                                    result.get('title', ''),
                                    result.get('snippet', ''),
                                    reverse_mapping.get(pred, 'unknown'),
                                    result.get('confidence', 0.0),
                                    result['deep_analysis'].get('keywords_found', {}) if 'deep_analysis' in result else {},
                                    result['deep_analysis'].get('suspicious_links', []) if 'deep_analysis' in result else []
                                )
                        else:
                            # Fallback jika model tidak ada
                            if any(keyword in text.lower() for keyword in MALICIOUS_KEYWORDS):
                                result['deep_analysis'] = deep_analysis(result['url'])
                                categories.get(1, {"name": "Unknown", "items": []})["items"].append(result)
                        
                        progress_bar.progress((i+1)/len(all_results), 
                                           text=f"Menganalisis URL {i+1}/{len(all_results)}")
                        time.sleep(0.1)
                    
                    # Siapkan data hasil
                    st.session_state.scan_results = {
                        'categories': categories,
                        'domain_info': domain_info,
                        'backlinks': backlinks,
                        'total_pages': len(all_results)
                    }
            
            st.session_state.scan_in_progress = False
            st.rerun()

    if st.session_state.scan_in_progress:
        st.warning("Scan sedang berlangsung... Harap tunggu.")

    if st.session_state.scan_results is not None:
        st.divider()
        st.subheader(f"📋 Hasil Pemindaian untuk: `{st.session_state.scanned_domain}`")
        
        if isinstance(st.session_state.scan_results, dict) and 'categories' in st.session_state.scan_results:
            results = st.session_state.scan_results
            total_dangerous = sum(len(cat_data['items']) for cat_data in results['categories'].values())
            
            # Tampilkan Summary
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total Halaman Di-scan", results['total_pages'])
            with col2:
                st.metric("Halaman Berbahaya", total_dangerous)
            with col3:
                st.metric("Backlink Mencurigakan", len(results['backlinks']))
            with col4:
                risk_score = min(100, total_dangerous * 10)
                st.metric("Risk Score", f"{risk_score}/100", 
                         delta="Tinggi" if risk_score > 70 else "Menengah" if risk_score > 30 else "Rendah")
            
            # Tampilkan Domain Info
            if results['domain_info']:
                with st.expander("ℹ️ Informasi Domain"):
                    st.json(results['domain_info'])
            
            # Tampilkan Hasil per Kategori
            for cat_id, cat_data in results['categories'].items():
                if cat_data["items"]:
                    with st.expander(f"🚨 {cat_data['name']} ({len(cat_data['items'])} hasil)", expanded=True):
                        for item in cat_data["items"]:
                            with st.container(border=True):
                                col_a, col_b = st.columns([3, 1])
                                with col_a:
                                    st.markdown(f"**{item['title']}**")
                                    st.markdown(f"🔗 [{item['url']}]({item['url']})")
                                    st.caption(item['snippet'][:200] + "..." if len(item['snippet']) > 200 else item['snippet'])
                                    
                                    # Tampilkan confidence score jika ada
                                    if 'confidence' in item:
                                        st.metric("Confidence Score", f"{item['confidence']*100:.2f}%")
                                    
                                with col_b:
                                    if st.button("Analisis Mendalam 🔬", key=item['url'], type="secondary"):
                                        st.session_state[f"analyze_{item['url']}"] = True
                                    # Tombol untuk validasi dan tambah ke dataset
                                    
                                    label_options = list(label_mapping.keys()) if label_mapping else ["hack_judol", "pornografi", "hacked", "aman"]
                                    selected_label = st.selectbox(
                                        "Validasi Label",
                                        options=label_options,
                                        key=f"label_{item['url']}",
                                        help="Pilih label yang sesuai untuk data ini",
                                        index=label_options.index(reverse_mapping.get(cat_id, 'aman')) if cat_id in reverse_mapping else 0
                                    )
                                    
                                    if st.button("✅ Tambah ke Dataset", key=f"add_{item['url']}"):
                                        if add_to_dataset(
                                            url=item['url'],
                                            title=item['title'],
                                            description=item['snippet'],
                                            label_status=selected_label
                                        ):
                                            st.rerun()
                                if st.session_state.get(f"analyze_{item['url']}", False):
                                    with st.container(border=True):
                                        st.markdown("##### 🔬 Hasil Analisis Mendalam")
                                        if 'deep_analysis' in item and item['deep_analysis']['status'] == 'success':
                                            analysis = item['deep_analysis']
                                            if analysis['keywords_found']:
                                                st.write("✅ **Kata Kunci Ditemukan:**")
                                                keywords_df = pd.DataFrame(list(analysis['keywords_found'].items()), 
                                                                         columns=['Kata Kunci', 'Jumlah'])
                                                st.dataframe(keywords_df, hide_index=True)
                                            
                                            if analysis['suspicious_links']:
                                                st.write("✅ **Tautan Mencurigakan Ditemukan:**")
                                                for link in analysis['suspicious_links']:
                                                    st.code(f"{link['text']} -> {link['url']}", language=None)
                                        else:
                                            st.error("Gagal melakukan analisis mendalam")
            
            # Tampilkan Backlink Analysis
            if results['backlinks']:
                with st.expander("🔗 Analisis Backlink Mencurigakan"):
                    for backlink in results['backlinks']:
                        st.write(f"**{backlink['domain']}**")
                        st.caption(f"{backlink['title']}")
                        st.code(backlink['url'], language=None)
            
            # Tombol Simpan ke Dashboard dan Generate Report
            st.divider()
            col1, col2 = st.columns(2)
            with col1:
                if st.button("💾 Simpan Hasil ke Dashboard", type="primary"):
                    current_df = load_or_create_dataframe()
                    
                    domain_to_update = st.session_state.scanned_domain
                    if domain_to_update in current_df['domain'].values:
                        domain_idx = current_df.index[current_df['domain'] == domain_to_update][0]
                    else:
                        new_row = {
                            'domain': domain_to_update, 
                            'jumlah_kasus': 0, 
                            'hack_judol': 0, 
                            'pornografi': 0, 
                            'hacked': 0,
                            'last_scan': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        }
                        current_df = pd.concat([current_df, pd.DataFrame([new_row])], ignore_index=True)
                        domain_idx = current_df.index[current_df['domain'] == domain_to_update][0]
                    
                    # Update counts - pastikan tipe data int biasa
                    for cat_id, cat_data in results['categories'].items():
                        label_name = reverse_mapping.get(cat_id, '').replace(' ', '_')
                        count = len(cat_data["items"])
                        if count > 0 and label_name in current_df.columns:
                            current_value = current_df.loc[domain_idx, label_name]
                            if pd.isna(current_value):
                                current_value = 0
                            current_df.loc[domain_idx, label_name] = int(current_value) + count
                    
                    # Hitung total kasus
                    hack_judol = current_df.loc[domain_idx, 'hack_judol'] if not pd.isna(current_df.loc[domain_idx, 'hack_judol']) else 0
                    pornografi = current_df.loc[domain_idx, 'pornografi'] if not pd.isna(current_df.loc[domain_idx, 'pornografi']) else 0
                    hacked = current_df.loc[domain_idx, 'hacked'] if not pd.isna(current_df.loc[domain_idx, 'hacked']) else 0
                    
                    current_df.loc[domain_idx, 'jumlah_kasus'] = int(hack_judol + pornografi + hacked)
                    current_df.loc[domain_idx, 'last_scan'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    
                    # Konversi semua kolom numerik ke int
                    for col in ['jumlah_kasus', 'hack_judol', 'pornografi', 'hacked']:
                        if col in current_df.columns:
                            current_df[col] = current_df[col].fillna(0).astype(int)
                    
                    current_df.to_csv(DATA_FILE, index=False)
                    st.success("✅ Data berhasil disimpan ke dashboard!")
                    time.sleep(2)
                    st.rerun()
            
            with col2:
                if st.button("📄 Generate PDF Report", type="secondary"):
                    report = generate_comprehensive_report(st.session_state.scanned_domain, results)
                    pdf_file = generate_pdf_report(report)
                    with open(pdf_file, "rb") as file:
                        st.download_button(
                            label="⬇️ Download PDF Report",
                            data=file,
                            file_name=pdf_file,
                            mime="application/pdf"
                        )
        
        else:
            st.success("✅ Tidak ditemukan konten mencurigakan")

# --- HALAMAN: DASHBOARD ---
elif page == "📊 Dashboard":
    st.header("📊 Dashboard Peringkat Domain")
    
    # Load data from database
    try:
        conn = sqlite3.connect(DB_FILE)
        query = """
        SELECT domain, SUM(jumlah_kasus) as jumlah_kasus, 
               SUM(hack_judol) as hack_judol, SUM(pornografi) as pornografi, 
               SUM(hacked) as hacked, MAX(last_scan) as last_scan
        FROM domain_rankings 
        GROUP BY domain
        ORDER BY jumlah_kasus DESC
        """
        df = pd.read_sql_query(query, conn)
        conn.close()
    except:
        df = load_or_create_dataframe()
    
    if not df.empty:
        # Konversi kolom numerik ke int untuk menghindari int64
        for col in ['jumlah_kasus', 'hack_judol', 'pornografi', 'hacked']:
            if col in df.columns:
                df[col] = df[col].fillna(0).astype(int)
        
        # Summary Statistics
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Total Domain", len(df))
        with col2:
            st.metric("Total Kasus", int(df['jumlah_kasus'].sum()))
        with col3:
            infected_domains = len(df[df['jumlah_kasus'] > 0])
            st.metric("Domain Terinfeksi", infected_domains)
        with col4:
            max_cases = int(df['jumlah_kasus'].max()) if not df.empty else 0
            st.metric("Kasus Tertinggi", max_cases)
        
        # Main Dataframe
        st.subheader("Peringkat Domain")
        
        # Buat dataframe untuk display dengan kolom yang aman
        display_df = df.copy()
        
        # Pastikan semua kolom yang diperlukan ada
        for col in ['hack_judol', 'pornografi', 'hacked']:
            if col not in display_df.columns:
                display_df[col] = 0
        
        st.dataframe(
            display_df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "domain": st.column_config.TextColumn("Domain", width="medium"),
                "jumlah_kasus": st.column_config.NumberColumn("Total Kasus", format="%d"),
                "hack_judol": st.column_config.NumberColumn("Judi", format="%d"),
                "pornografi": st.column_config.NumberColumn("Porno", format="%d"),
                "hacked": st.column_config.NumberColumn("Hacked", format="%d"),
                "last_scan": st.column_config.DatetimeColumn("Terakhir Scan")
            }
        )
    else:
        st.info("Belum ada data di dashboard. Lakukan pemindaian dan simpan hasilnya.")

# --- HALAMAN: VISUALISASI ---
elif page == "📈 Visualisasi":
    st.header("📈 Visualisasi Data")
    
    # Load data
    try:
        conn = sqlite3.connect(DB_FILE)
        query = """
        SELECT domain, SUM(jumlah_kasus) as jumlah_kasus, 
               SUM(hack_judol) as hack_judol, SUM(pornografi) as pornografi, 
               SUM(hacked) as hacked, MAX(last_scan) as last_scan
        FROM domain_rankings 
        GROUP BY domain
        ORDER BY jumlah_kasus DESC
        """
        df = pd.read_sql_query(query, conn)
        conn.close()
    except:
        df = load_or_create_dataframe()
    
    if not df.empty and len(df) > 0:
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Distribusi Kasus (Top 10)")
            top_10 = df.head(10).copy()
            
            # Pastikan kolom yang diperlukan ada
            chart_cols = []
            for col in ['hack_judol', 'pornografi', 'hacked']:
                if col in top_10.columns:
                    chart_cols.append(col)
            
            if chart_cols:
                chart_data = top_10.set_index('domain')[chart_cols].astype(int)
                st.bar_chart(chart_data)
            else:
                st.info("Tidak ada data untuk ditampilkan di chart")
        
        with col2:
            st.subheader("Pie Chart Kasus")
            # Kumpulkan data untuk pie chart
            case_data = {}
            for col in ['hack_judol', 'pornografi', 'hacked']:
                if col in df.columns:
                    case_data[col] = int(df[col].sum())
            
            if case_data:
                fig = px.pie(
                    values=list(case_data.values()), 
                    names=list(case_data.keys()),
                    title="Distribusi Jenis Konten Berbahaya"
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Tidak ada data untuk pie chart")
        
        # Time series analysis jika ada data timestamp
        if 'last_scan' in df.columns and not df['last_scan'].isnull().all():
            st.subheader("Aktivitas Scan Berdasarkan Waktu")
            
            # Convert to datetime and extract date
            df['scan_date'] = pd.to_datetime(df['last_scan']).dt.date
            
            # Group by date
            daily_scans = df.groupby('scan_date').size().reset_index(name='scan_count')
            
            if not daily_scans.empty:
                fig = px.line(
                    daily_scans, 
                    x='scan_date', 
                    y='scan_count',
                    title="Jumlah Scan Harian",
                    labels={'scan_date': 'Tanggal', 'scan_count': 'Jumlah Scan'}
                )
                st.plotly_chart(fig, use_container_width=True)
        
        # Word cloud simulation using bar chart
        st.subheader("Kata Kunci Paling Sering Ditemukan")
        
        # Get keywords from scan results
        try:
            conn = sqlite3.connect(DB_FILE)
            keywords_data = pd.read_sql_query(
                "SELECT keywords_found FROM scan_results WHERE keywords_found != '{}'", 
                conn
            )
            conn.close()
            
            # Parse JSON and count keywords
            keyword_counts = {}
            for _, row in keywords_data.iterrows():
                keywords = json.loads(row['keywords_found'])
                for keyword, count in keywords.items():
                    if keyword in keyword_counts:
                        keyword_counts[keyword] += count
                    else:
                        keyword_counts[keyword] = count
            
            if keyword_counts:
                # Create dataframe for visualization
                keywords_df = pd.DataFrame(
                    list(keyword_counts.items()), 
                    columns=['Keyword', 'Count']
                ).sort_values('Count', ascending=False).head(10)
                
                fig = px.bar(
                    keywords_df, 
                    x='Keyword', 
                    y='Count',
                    title="10 Kata Kunci Paling Sering Ditemukan"
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Belum ada data kata kunci yang terkumpul")
                
        except Exception as e:
            st.info("Belum ada data kata kunci yang terkumpul")
    
    else:
        st.info("Tidak cukup data untuk menampilkan visualisasi")

# --- HALAMAN: KONFIGURASI ---
elif page == "⚙️ Konfigurasi":
    st.header("⚙️ Konfigurasi Sistem")
    
    st.subheader("Pengaturan Scanner")
    max_pages = st.slider("Jumlah Maksimum Halaman untuk Crawling", 10, 100, 50)
    timeout = st.slider("Timeout Request (detik)", 5, 30, 15)
    
    st.subheader("Kata Kunci Deteksi")
    st.info("Kata kunci yang digunakan untuk deteksi konten berbahaya:")
    keywords_df = pd.DataFrame(MALICIOUS_KEYWORDS, columns=["Kata Kunci"])
    st.dataframe(keywords_df, use_container_width=True, hide_index=True)
    
    # Manajemen kata kunci
    with st.expander("✏️ Tambah/Edit Kata Kunci"):
        new_keyword = st.text_input("Kata kunci baru")
        if st.button("Tambah Kata Kunci"):
            if new_keyword and new_keyword not in MALICIOUS_KEYWORDS:
                MALICIOUS_KEYWORDS.append(new_keyword)
                st.success(f"Kata kunci '{new_keyword}' ditambahkan")
                st.rerun()
        
        # Tampilkan daftar kata kunci yang dapat dihapus
        keyword_to_remove = st.selectbox("Pilih kata kunci untuk dihapus", MALICIOUS_KEYWORDS)
        if st.button("Hapus Kata Kunci"):
            MALICIOUS_KEYWORDS.remove(keyword_to_remove)
            st.success(f"Kata kunci '{keyword_to_remove}' dihapus")
            st.rerun()
    
    st.subheader("Informasi Sistem")
    st.write(f"Model ML: {'Tersedia' if model else 'Tidak Tersedia'}")
    
    # Info database
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        
        # Count records in each table
        c.execute("SELECT COUNT(*) FROM scan_results")
        scan_count = c.fetchone()[0]
        
        c.execute("SELECT COUNT(*) FROM training_data")
        training_count = c.fetchone()[0]
        
        c.execute("SELECT COUNT(DISTINCT domain) FROM domain_rankings")
        domain_count = c.fetchone()[0]
        
        conn.close()
        
        st.write(f"Total Scan: {scan_count}")
        st.write(f"Total Data Training: {training_count}")
        st.write(f"Total Domain Terpantau: {domain_count}")
        
    except:
        st.write("Tidak dapat mengakses informasi database")
    
    st.write(f"Versi: 2.0 - Comprehensive Scanner")
    
    # Backup and restore
    st.subheader("Backup & Restore")
    if st.button("🔧 Ekspor Data", help="Ekspor semua data ke file CSV"):
        try:
            # Export scan results
            scan_df = get_scan_history(limit=10000)
            scan_csv = scan_df.to_csv(index=False)
            
            # Export training data
            training_df = load_or_create_dataset()
            training_csv = training_df.to_csv(index=False)
            
            # Create zip file
            import zipfile
            with zipfile.ZipFile('seo_detector_backup.zip', 'w') as zipf:
                zipf.writestr('scan_results.csv', scan_csv)
                zipf.writestr('training_data.csv', training_csv)
            
            with open('seo_detector_backup.zip', 'rb') as f:
                st.download_button(
                    label="⬇️ Download Backup",
                    data=f,
                    file_name="seo_detector_backup.zip",
                    mime="application/zip"
                )
                
        except Exception as e:
            st.error(f"Gagal membuat backup: {str(e)}")

# --- HALAMAN: RIWAYAT SCAN ---
elif page == "📋 Riwayat Scan":
    st.header("📋 Riwayat Scan")
    
    # Filter options
    col1, col2 = st.columns(2)
    with col1:
        filter_domain = st.text_input("Filter berdasarkan domain")
    with col2:
        limit = st.slider("Jumlah record", 10, 1000, 100)
    
    # Load scan history
    scan_history = get_scan_history(filter_domain if filter_domain else None, limit)
    
    if not scan_history.empty:
        st.dataframe(
            scan_history,
            use_container_width=True,
            hide_index=True,
            column_config={
                "timestamp": st.column_config.DatetimeColumn("Waktu Scan"),
                "domain": st.column_config.TextColumn("Domain"),
                "url": st.column_config.LinkColumn("URL"),
                "label": st.column_config.TextColumn("Label"),
                "confidence": st.column_config.NumberColumn("Confidence", format="%.2f")
            }
        )
        
        # Opsi ekspor
        if st.button("📊 Ekspor Riwayat ke CSV"):
            csv = scan_history.to_csv(index=False)
            st.download_button(
                label="⬇️ Download CSV",
                data=csv,
                file_name="scan_history.csv",
                mime="text/csv"
            )
    else:
        st.info("Belum ada riwayat scan")