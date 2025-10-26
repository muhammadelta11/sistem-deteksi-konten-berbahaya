# scanner/views.py
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.conf import settings # Untuk akses settings.py
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.core.cache import cache
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.core.paginator import Paginator
import json
import threading
import time # <-- Tambahkan import time
import os # <-- Tambahkan import os
import logging # <-- Tambahkan import logging
import sqlite3
from datetime import datetime

# --- Import fungsi inti dari modul lokal (gunakan relative import) ---
from . import core_scanner
from . import data_manager
from .models import ActivityLog
from .forms import ScanForm, KeywordForm, CustomUserCreationForm, CustomUserChangeForm, UserPasswordResetForm
from django.contrib.auth import get_user_model

User = get_user_model()
# from .config import MALICIOUS_KEYWORDS # Import jika diperlukan di view ini

# Setup logger untuk file ini
logger = logging.getLogger(__name__)

# --- Dictionary sementara untuk scan jobs (Sama seperti sebelumnya) ---
scan_jobs = cache.get('scan_jobs', {})

# --- View Dashboard (Enhanced dengan tabs seperti Streamlit) ---
@login_required(login_url='scanner:login')
def dashboard(request):
    user = request.user
    organization = user.organization_name if hasattr(user, 'organization_name') else 'N/A'

    # Load resources
    model, label_mapping, ranking_data = data_manager.load_resources()

    # Calculate dashboard stats
    stats = None
    chart_data = None
    if ranking_data is not None and not ranking_data.empty:
        total_domains = len(ranking_data)
        total_cases = ranking_data['jumlah_kasus'].sum()
        infected_domains = len(ranking_data[ranking_data['jumlah_kasus'] > 0])
        max_cases = ranking_data['jumlah_kasus'].max() if not ranking_data.empty else 0

        stats = {
            'total_domains': total_domains,
            'total_cases': total_cases,
            'infected_domains': infected_domains,
            'max_cases': max_cases,
        }

        # Prepare chart data for Chart.js
        if len(ranking_data) > 0:
            # Top 10 domains for bar chart
            top_10 = ranking_data.nlargest(10, 'jumlah_kasus').copy()
            chart_cols = []
            for col in ['hack_judol', 'pornografi', 'hacked']:
                if col in top_10.columns:
                    chart_cols.append(col)

            if chart_cols:
                bar_chart_data = {
                    'labels': top_10['domain'].tolist(),
                    'datasets': []
                }

                colors = ['#FF6384', '#36A2EB', '#FFCE56']  # Red, Blue, Yellow
                for i, col in enumerate(chart_cols):
                    bar_chart_data['datasets'].append({
                        'label': col.replace('_', ' ').title(),
                        'data': top_10[col].astype(int).tolist(),
                        'backgroundColor': colors[i % len(colors)],
                        'borderColor': colors[i % len(colors)],
                        'borderWidth': 1
                    })

                # Pie chart data - distribution of cases by category
                case_distribution = {}
                for col in ['hack_judol', 'pornografi', 'hacked']:
                    if col in ranking_data.columns:
                        case_distribution[col.replace('_', ' ').title()] = int(ranking_data[col].sum())

                pie_chart_data = {
                    'labels': list(case_distribution.keys()),
                    'datasets': [{
                        'data': list(case_distribution.values()),
                        'backgroundColor': ['#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF'],
                        'hoverBackgroundColor': ['#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0', '#9966FF']
                    }]
                }

                chart_data = {
                    'bar_chart': bar_chart_data,
                    'pie_chart': pie_chart_data
                }

    # Get audit logs for admin users
    audit_logs = None
    if user.is_staff or user.is_superuser:
        from .models import ActivityLog
        audit_logs = ActivityLog.objects.all().order_by('-timestamp')[:50]

    # Get keywords count
    from .config import MALICIOUS_KEYWORDS
    keywords_count = len(MALICIOUS_KEYWORDS)

    context = {
        'username': user.username,
        'organization': organization,
        'user': user,
        'stats': stats,
        'chart_data': chart_data,
        'ranking_data': ranking_data.to_dict('records') if ranking_data is not None else None,
        'audit_logs': audit_logs,
        'model': model,
        'keywords': MALICIOUS_KEYWORDS,
    }
    return render(request, 'scanner/dashboard.html', context)

# --- View Scanner ---
@login_required(login_url='scanner:login')
def scanner_view(request):
    context = {'form': ScanForm()}

    if request.method == 'POST':
        form = ScanForm(request.POST)
        if form.is_valid():
            domain = form.cleaned_data['domain']
            scan_type = form.cleaned_data['scan_type']
            enable_verification = form.cleaned_data['enable_verification']
            show_all_results = form.cleaned_data.get('show_all_results', False)
            user = request.user

            # --- Logika API Key ---
            # Coba ambil dari settings.py dulu
            admin_key = getattr(settings, 'ADMIN_SERPAPI_KEY', None)
            # Jika tidak ada di settings, fallback ke environment variable
            if not admin_key:
                 admin_key = os.getenv("SERPAPI_API_KEY", None)

            user_key = user.user_api_key if hasattr(user, 'user_api_key') and user.user_api_key else None

            # Tentukan primary key (utamakan user key jika user bukan staff/admin)
            primary_key = user_key if not user.is_staff and not user.is_superuser and user_key else admin_key
            fallback_key = admin_key # Fallback selalu ke admin key

            if not primary_key:
                 messages.error(request, "API Key (Admin/User) tidak tersedia. Scan tidak dapat dimulai.")
                 return render(request, 'scanner/scanner_page.html', {'form': form})

            key_type_used = 'user_key' if primary_key == user_key and not user.is_staff and not user.is_superuser else 'admin_key'

            # --- Memulai Scan di Background Thread ---
            scan_id = f"scan_{domain.replace('.', '_')}_{int(time.time())}" # Buat ID lebih aman
            scan_jobs[scan_id] = {'status': 'processing', 'domain': domain, 'results': None, 'user': user.username, 'start_time': time.time()}
            cache.set('scan_jobs', scan_jobs, timeout=None)  # Persist to cache

            messages.success(request, f"Pemindaian untuk '{domain}' dimulai (ID: {scan_id}).")
            logger.info(f"Memulai scan background (ID: {scan_id}) oleh user: {user.username} menggunakan key: {key_type_used}")

            # Panggil fungsi inti di thread terpisah
            thread = threading.Thread(
                target=run_scan_thread,
                args=(scan_id, domain, primary_key, fallback_key, scan_type, False, enable_verification, user, show_all_results)
            )
            thread.start()

            context['scan_id'] = scan_id
            context['scan_status'] = 'processing'

        else:
            messages.error(request, "Silakan perbaiki error pada form.")
            context['form'] = form

    # Ambil semua scan milik user ini dari dictionary sementara
    user_scans = {sid: data for sid, data in scan_jobs.items() if data.get('user') == request.user.username}
    # Urutkan berdasarkan waktu mulai (jika ada), terbaru dulu
    context['user_scans'] = dict(sorted(user_scans.items(), key=lambda item: item[1].get('start_time', 0), reverse=True))


    return render(request, 'scanner/scanner_page.html', context)

# --- Fungsi Wrapper Thread (Perlu Log Activity) ---
def log_activity_db(user_obj, action, details=""):
    """Mencatat aktivitas user ke database Django (versi thread-safe)."""
    try:
        ActivityLog.objects.create(
            user=user_obj,
            organization_name=user_obj.organization_name if hasattr(user_obj, 'organization_name') else 'N/A',
            action=action,
            details=details
        )
        logger.info(f"Activity logged: {action} for user {user_obj.username}")
    except Exception as e:
        logger.error(f"Gagal mencatat log dari thread: {e}")

def run_scan_thread(scan_id, domain, primary_key, fallback_key, scan_type, enable_backlink, enable_verification, user_obj, show_all_results=False):
    logger.info(f"Thread {scan_id}: Memulai pemindaian inti...")
    try:
        # Load model & mapping di dalam thread
        model, label_mapping, _ = data_manager.load_resources()
        if not label_mapping: # Fallback jika gagal load
             label_mapping = {1: 'hack judol', 2: 'pornografi', 3: 'hacked', 0: 'aman'}

        scan_results_data = core_scanner.perform_verified_scan(
            domain, primary_key, fallback_key, scan_type, enable_backlink,
            model, label_mapping, enable_verification, show_all_results
        )
        logger.info(f"Thread {scan_id}: Pemindaian inti selesai.")

        # --- Update dictionary scan_jobs ---
        scan_jobs[scan_id]['results'] = scan_results_data
        scan_jobs[scan_id]['status'] = 'completed'
        scan_jobs[scan_id]['end_time'] = time.time()
        cache.set('scan_jobs', scan_jobs, timeout=None)  # Persist to cache

        # --- Log Aktivitas Sukses ---
        log_details = f"domain: {domain}, type: {scan_type}, status: completed"
        log_activity_db(user_obj, 'SCAN_COMPLETE', log_details)

    except Exception as e:
        logger.error(f"Thread {scan_id}: Error saat pemindaian - {e}", exc_info=True)
        scan_jobs[scan_id]['status'] = 'failed'
        scan_jobs[scan_id]['error'] = str(e)
        scan_jobs[scan_id]['end_time'] = time.time()
        cache.set('scan_jobs', scan_jobs, timeout=None)  # Persist to cache

        # --- Log Aktivitas Gagal ---
        log_details = f"domain: {domain}, error: {str(e)}"
        log_activity_db(user_obj, 'SCAN_FAIL', log_details)

    finally:
         logger.info(f"Thread {scan_id}: Selesai.")

# --- API View untuk AJAX status check ---
@login_required
def get_scan_status(request, scan_id):
    """API endpoint untuk mendapatkan status scan via AJAX"""
    if scan_id not in scan_jobs:
        return JsonResponse({'error': 'Scan ID tidak ditemukan'}, status=404)

    scan_data = scan_jobs[scan_id]

    # Pastikan hanya user yang membuat scan yang bisa melihat statusnya
    if scan_data.get('user') != request.user.username:
        return JsonResponse({'error': 'Akses ditolak'}, status=403)

    response_data = {
        'status': scan_data['status'],
        'domain': scan_data['domain'],
        'start_time': scan_data.get('start_time'),
        'end_time': scan_data.get('end_time'),
    }

    if scan_data['status'] == 'completed' and scan_data['results']:
        # Sertakan summary hasil scan
        results = scan_data['results']
        response_data['summary'] = {
            'total_pages': results.get('total_pages', 0),
            'categories_count': len(results.get('categories', {})),
            'verified_scan': results.get('verified_scan', False),
        }
        # Sertakan status blacklist dari domain_info
        domain_info = results.get('domain_info', {})
        blacklist_check = domain_info.get('blacklist_check', {})
        response_data['blacklist_status'] = blacklist_check

    elif scan_data['status'] == 'failed':
        response_data['error'] = scan_data.get('error')

    return JsonResponse(response_data)

# --- Separate Admin Views ---
@login_required(login_url='scanner:login')
def config_view(request):
    """Dedicated view for configuration page with keyword management"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    user = request.user
    organization = user.organization_name if hasattr(user, 'organization_name') else 'N/A'

    # Load resources
    model, label_mapping, ranking_data = data_manager.load_resources()

    # Calculate basic stats
    stats = None
    if ranking_data is not None and not ranking_data.empty:
        total_domains = len(ranking_data)
        stats = {'total_domains': total_domains}

    # Get keywords from database
    from .models import MaliciousKeyword
    keywords = MaliciousKeyword.objects.filter(is_active=True).order_by('category', 'keyword')

    # Handle keyword CRUD operations
    if request.method == 'POST':
        action = request.POST.get('action')

        if action == 'add':
            form = KeywordForm(request.POST)
            if form.is_valid():
                form.save()
                messages.success(request, "Kata kunci berhasil ditambahkan.")
                log_activity_db(user, 'KEYWORD_ADD', f"Added keyword: {form.cleaned_data['keyword']}")
                return redirect('scanner:config')
        elif action == 'edit':
            keyword_id = request.POST.get('keyword_id')
            try:
                keyword = MaliciousKeyword.objects.get(id=keyword_id)
                form = KeywordForm(request.POST, instance=keyword)
                if form.is_valid():
                    form.save()
                    messages.success(request, "Kata kunci berhasil diperbarui.")
                    log_activity_db(user, 'KEYWORD_EDIT', f"Edited keyword: {keyword.keyword}")
                    return redirect('scanner:config')
            except MaliciousKeyword.DoesNotExist:
                messages.error(request, "Kata kunci tidak ditemukan.")
        elif action == 'delete':
            keyword_id = request.POST.get('keyword_id')
            try:
                keyword = MaliciousKeyword.objects.get(id=keyword_id)
                keyword_name = keyword.keyword
                keyword.delete()
                messages.success(request, "Kata kunci berhasil dihapus.")
                log_activity_db(user, 'KEYWORD_DELETE', f"Deleted keyword: {keyword_name}")
                return redirect('scanner:config')
            except MaliciousKeyword.DoesNotExist:
                messages.error(request, "Kata kunci tidak ditemukan.")

    # Prepare forms for modals
    add_form = KeywordForm()
    edit_form = KeywordForm()  # Will be populated via AJAX if needed

    context = {
        'username': user.username,
        'organization': organization,
        'user': user,
        'stats': stats,
        'model': model,
        'keywords': keywords,
        'add_form': add_form,
        'edit_form': edit_form,
    }
    return render(request, 'scanner/config.html', context)

@login_required(login_url='scanner:login')
def audit_view(request):
    """Dedicated view for audit log page"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    user = request.user
    organization = user.organization_name if hasattr(user, 'organization_name') else 'N/A'

    # Get audit logs
    audit_logs = ActivityLog.objects.all().order_by('-timestamp')[:50]

    context = {
        'username': user.username,
        'organization': organization,
        'user': user,
        'audit_logs': audit_logs,
    }
    return render(request, 'scanner/audit.html', context)

@login_required(login_url='scanner:login')
def users_view(request):
    """Dedicated view for user management page"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    user = request.user
    organization = user.organization_name if hasattr(user, 'organization_name') else 'N/A'

    # Get all users for management
    from .models import CustomUser
    all_users = CustomUser.objects.all().order_by('username')

    context = {
        'username': user.username,
        'organization': organization,
        'user': user,
        'all_users': all_users,
    }
    return render(request, 'scanner/users.html', context)

# --- Profile View ---
@login_required(login_url='scanner:login')
def profile_view(request):
    """User profile page"""
    user = request.user
    organization = user.organization_name if hasattr(user, 'organization_name') else 'N/A'

    context = {
        'username': user.username,
        'organization': organization,
        'user': user,
        'email': user.email if hasattr(user, 'email') else None,
        'is_staff': user.is_staff,
        'is_superuser': user.is_superuser,
        'date_joined': user.date_joined,
        'last_login': user.last_login,
    }
    return render(request, 'scanner/profile.html', context)

# --- New View for Admin Validation ---
@login_required(login_url='scanner:login')
@require_POST
def validate_scan_result(request):
    """Handle admin validation of scan results to add to dataset"""
    if not (request.user.is_staff or request.user.is_superuser):
        return JsonResponse({'success': False, 'error': 'Akses ditolak'}, status=403)

    try:
        scan_id = request.POST.get('scan_id')
        item_index = int(request.POST.get('item_index', 0))
        category_id = request.POST.get('category_id')
        label_status = request.POST.get('label_status')
        url = request.POST.get('url')
        title = request.POST.get('title', '')
        description = request.POST.get('description', '')

        if not all([scan_id, category_id, label_status, url]):
            return JsonResponse({'success': False, 'error': 'Parameter tidak lengkap'}, status=400)

        # Validate scan_id exists and belongs to user or is admin
        if scan_id not in scan_jobs:
            return JsonResponse({'success': False, 'error': 'Scan ID tidak ditemukan'}, status=404)

        scan_data = scan_jobs[scan_id]
        if scan_data.get('user') != request.user.username and not (request.user.is_staff or request.user.is_superuser):
            return JsonResponse({'success': False, 'error': 'Akses ditolak'}, status=403)

        # Add to dataset using the data passed from frontend
        success = data_manager.add_to_dataset(
            url=url,
            title=title,
            description=description,
            label_status=label_status
        )

        if success:
            # Log activity
            log_details = f"Validated scan result: {url} -> {label_status}"
            log_activity_db(request.user, 'DATASET_ADD', log_details)

            return JsonResponse({
                'success': True,
                'message': f'Data berhasil ditambahkan ke dataset dengan label: {label_status}'
            })
        else:
            return JsonResponse({'success': False, 'error': 'Gagal menambahkan ke dataset (mungkin duplikat)'})

    except Exception as e:
        logger.error(f"Error validating scan result: {e}")
        return JsonResponse({'success': False, 'error': 'Terjadi kesalahan internal'}, status=500)

# --- User Management Views ---
@login_required(login_url='scanner:login')
def user_create_view(request):
    """Create new user"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    if request.method == 'POST':
        form = CustomUserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()
            messages.success(request, f"User {user.username} berhasil dibuat.")
            log_activity_db(request.user, 'USER_CREATE', f"Created user: {user.username}")
            return redirect('scanner:users')
    else:
        form = CustomUserCreationForm()

    context = {
        'form': form,
        'title': 'Tambah User Baru',
        'submit_text': 'Buat User'
    }
    return render(request, 'scanner/user_form.html', context)

@login_required(login_url='scanner:login')
def user_edit_view(request, user_id):
    """Edit existing user"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    user_obj = get_object_or_404(User, id=user_id)

    if request.method == 'POST':
        form = CustomUserChangeForm(request.POST, instance=user_obj)
        if form.is_valid():
            form.save()
            messages.success(request, f"User {user_obj.username} berhasil diperbarui.")
            log_activity_db(request.user, 'USER_EDIT', f"Edited user: {user_obj.username}")
            return redirect('scanner:users')
    else:
        form = CustomUserChangeForm(instance=user_obj)

    context = {
        'form': form,
        'title': f'Edit User: {user_obj.username}',
        'submit_text': 'Simpan Perubahan'
    }
    return render(request, 'scanner/user_form.html', context)

@login_required(login_url='scanner:login')
def user_delete_view(request, user_id):
    """Delete user"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    user_obj = get_object_or_404(User, id=user_id)

    if request.method == 'POST':
        username = user_obj.username
        user_obj.delete()
        messages.success(request, f"User {username} berhasil dihapus.")
        log_activity_db(request.user, 'USER_DELETE', f"Deleted user: {username}")
        return redirect('scanner:users')

    context = {
        'user_obj': user_obj,
        'title': f'Hapus User: {user_obj.username}'
    }
    return render(request, 'scanner/user_confirm_delete.html', context)

@login_required(login_url='scanner:login')
def user_reset_password_view(request, user_id):
    """Reset user password"""
    if not (request.user.is_staff or request.user.is_superuser):
        messages.error(request, "Anda tidak memiliki akses ke halaman ini.")
        return redirect('scanner:dashboard')

    user_obj = get_object_or_404(User, id=user_id)

    if request.method == 'POST':
        form = UserPasswordResetForm(request.POST)
        if form.is_valid():
            new_password = form.cleaned_data['new_password1']
            user_obj.set_password(new_password)
            user_obj.save()
            messages.success(request, f"Password untuk user {user_obj.username} berhasil direset.")
            log_activity_db(request.user, 'USER_RESET_PASSWORD', f"Reset password for user: {user_obj.username}")
            return redirect('scanner:users')
    else:
        form = UserPasswordResetForm()

    context = {
        'form': form,
        'user_obj': user_obj,
        'title': f'Reset Password: {user_obj.username}'
    }
    return render(request, 'scanner/user_reset_password.html', context)
