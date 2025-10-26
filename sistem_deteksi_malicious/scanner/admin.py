from django.contrib import admin
from .models import CustomUser, ActivityLog

# Register your models here.
@admin.register(CustomUser)
class CustomUserAdmin(admin.ModelAdmin):
    list_display = ('username', 'email', 'organization_name', 'user_api_key', 'is_staff', 'is_active')
    list_filter = ('is_staff', 'is_active', 'organization_name')
    search_fields = ('username', 'email', 'organization_name')
    ordering = ('username',)

@admin.register(ActivityLog)
class ActivityLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'user', 'organization_name', 'action', 'details')
    list_filter = ('action', 'timestamp', 'organization_name')
    search_fields = ('user__username', 'organization_name', 'action', 'details')
    ordering = ('-timestamp',)
    readonly_fields = ('timestamp',)
