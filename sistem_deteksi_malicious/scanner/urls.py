# scanner/urls.py
from django.urls import path
from django.contrib.auth import views as auth_views
from . import views # Import view dari aplikasi scanner kita

app_name = 'scanner' # Namespace untuk URL aplikasi scanner

urlpatterns = [
    # URL Autentikasi
    path('login/', auth_views.LoginView.as_view(template_name='scanner/login.html', next_page='scanner:scanner_page'), name='login'),
    path('logout/', auth_views.LogoutView.as_view(next_page='scanner:scanner_page'), name='logout'),

    # URL Aplikasi Scanner
    path('dashboard/', views.dashboard, name='dashboard'),
    path('scan/', views.scanner_view, name='scanner_page'),
    path('profile/', views.profile_view, name='profile'),

    # URL root aplikasi scanner (misal: arahkan ke halaman scan)
    path('', views.scanner_view, name='index'),

    # Separate pages for admin features
    path('config/', views.config_view, name='config'),
    path('audit/', views.audit_view, name='audit'),
    path('users/', views.users_view, name='users'),

    # User management URLs
    path('users/create/', views.user_create_view, name='user_create'),
    path('users/<int:user_id>/edit/', views.user_edit_view, name='user_edit'),
    path('users/<int:user_id>/delete/', views.user_delete_view, name='user_delete'),
    path('users/<int:user_id>/reset-password/', views.user_reset_password_view, name='user_reset_password'),

    # API endpoints untuk AJAX calls (opsional, untuk future enhancement)
    path('api/scan-status/<str:scan_id>/', views.get_scan_status, name='scan_status'),
    path('api/validate-result/', views.validate_scan_result, name='validate_result'),
]
