import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import SVC
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score
import joblib
from Sastrawi.Stemmer.StemmerFactory import StemmerFactory # <-- IMPORT SASTRAWI

print("Mempersiapkan alat bantu pra-pemrosesan (stemmer)...")
# --- Persiapan Stemmer untuk Bahasa Indonesia ---
factory = StemmerFactory()
stemmer = factory.create_stemmer()

# --- Fungsi untuk Stemming ---
def stem_indonesian_text(text):
    return stemmer.stem(text)

# 1. Muat dataset
try:
    df = pd.read_csv('labeling_judol_dan_aman-26.csv')
    print("Dataset berhasil dimuat.")
except FileNotFoundError:
    print("Error: File 'labeling_judol_dan_aman-26.csv' tidak ditemukan.")
    exit()

# 2. Pra-pemrosesan Data
df['text'] = df['title'].fillna('') + ' ' + df['description'].fillna('')
df = df[df['text'].str.strip() != ''].copy()

# --- Terapkan Stemming pada Teks ---
print("Memulai proses stemming pada data teks (mungkin butuh waktu)...")
df['text_stemmed'] = df['text'].apply(stem_indonesian_text)
print("Proses stemming selesai.")


# Mapping label
label_mapping = {'aman': 0, 'hack judol': 1, 'pornografi': 2, 'hacked': 3}
valid_labels = list(label_mapping.keys())
df = df[df['label_status'].isin(valid_labels)].copy()
df['label'] = df['label_status'].map(label_mapping)

# 3. Split data (Gunakan kolom 'text_stemmed' yang baru)
X = df['text_stemmed'] # <-- GUNAKAN TEKS YANG SUDAH DI-STEM
y = df['label']
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# 4. Pipeline
pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(max_features=10000, ngram_range=(1, 2))),
    ('clf', SVC(kernel='linear', C=1.0, class_weight='balanced'))
])

# 5. Pelatihan model
print("\nMemulai pelatihan model dengan data yang sudah di-stem...")
pipeline.fit(X_train, y_train)
print("Pelatihan selesai.")

# 6. Evaluasi
y_pred = pipeline.predict(X_test)
print("\n=== Laporan Klasifikasi ===")
print(classification_report(y_test, y_pred, target_names=label_mapping.keys()))
print(f"Akurasi: {accuracy_score(y_test, y_pred):.2f}")

# 7. Simpan model
model_data = {
    'model': pipeline,
    'label_mapping': label_mapping,
    'version': '1.1.0_stemmed' # Versi baru
}
model_filename = 'seo_poisoning_multi_class_model.joblib'
joblib.dump(model_data, model_filename)
print(f"\n✅ Model baru yang lebih pintar berhasil disimpan sebagai '{model_filename}'")