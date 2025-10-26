# scanner/models.py
from django.db import models
from django.contrib.auth.models import AbstractUser
from django.conf import settings # <-- Import settings

# Model CustomUser tetap sama
class CustomUser(AbstractUser):
    organization_name = models.CharField(max_length=100, blank=True, null=True)
    user_api_key = models.CharField(max_length=255, blank=True, null=True, help_text="SerpApi key milik user/instansi (jika ada)")

    def __str__(self):
        return self.username

# --- Perubahan di Model ActivityLog ---
class ActivityLog(models.Model):
    # GANTI 'CustomUser' DENGAN 'settings.AUTH_USER_MODEL'
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, # <-- GANTI DI SINI
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='logs'
    )
    timestamp = models.DateTimeField(auto_now_add=True)
    organization_name = models.CharField(max_length=100, blank=True, null=True)
    action = models.CharField(max_length=50)
    details = models.TextField(blank=True, null=True)

    def __str__(self):
        user_str = self.user.username if self.user else "System"
        return f"{self.timestamp.strftime('%Y-%m-%d %H:%M:%S')} - {user_str} - {self.action}"

    class Meta:
        ordering = ['-timestamp']
        verbose_name_plural = "Activity Logs" # Ubah nama jika perlu

# Model untuk MaliciousKeyword
class MaliciousKeyword(models.Model):
    CATEGORY_CHOICES = [
        ('judi', 'Judi Online'),
        ('pornografi', 'Pornografi'),
        ('hacking', 'Hacking/Malware'),
        ('phishing', 'Phishing'),
        ('other', 'Lainnya'),
    ]

    keyword = models.CharField(
        max_length=100,
        unique=True,
        help_text='Kata kunci untuk deteksi malicious content'
    )
    category = models.CharField(
        max_length=20,
        choices=CATEGORY_CHOICES,
        default='other',
        help_text='Kategori keyword'
    )
    is_active = models.BooleanField(
        default=True,
        help_text='Apakah keyword aktif digunakan'
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='created_keywords',
        help_text='User yang membuat keyword'
    )

    def __str__(self):
        return f"{self.keyword} ({self.get_category_display()})"

    class Meta:
        verbose_name = 'Malicious Keyword'
        verbose_name_plural = 'Malicious Keywords'
        ordering = ['-created_at']
