# seo_project/urls.py (DI DALAM FOLDER PROYEK UTAMA)
from django.contrib import admin
from django.urls import path, include
from django.views.generic import RedirectView # Import RedirectView

urlpatterns = [
    path('admin/', admin.site.urls), # URL Admin tetap di sini
    path('scanner/', include('scanner.urls')), # Include app scanner di /scanner/
    # Redirect URL root ('') ke halaman index aplikasi scanner
    path('', RedirectView.as_view(pattern_name='scanner:index', permanent=False)),
    path('accounts/profile/', RedirectView.as_view(pattern_name='scanner:index', permanent=False)),
]
