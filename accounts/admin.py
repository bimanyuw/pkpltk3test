from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import User


@admin.register(User)
class CustomUserAdmin(UserAdmin):
    list_display = ['username', 'get_full_name', 'role', 'nik', 'is_active']
    list_filter = ['role', 'is_active']
    search_fields = ['username', 'first_name', 'last_name', 'nik']
    fieldsets = UserAdmin.fieldsets + (
        ('Data Tambahan', {'fields': ('role', 'nik', 'no_hp', 'alamat')}),
    )
