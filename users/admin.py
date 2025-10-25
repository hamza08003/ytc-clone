from django.contrib import admin
from django.utils.translation import gettext_lazy as _
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from .models import UserAccount


@admin.register(UserAccount)
class UserAccountAdmin(admin.ModelAdmin):
    list_display = ['email', 'username', 'display_name', 'is_verified', 'is_active', 'is_staff', 'registration_date']
    list_filter = ['gender', 'is_active', 'is_verified', 'is_staff', 'is_superuser', 'account_locked']
    search_fields = ['email', 'username', 'display_name', 'phone_number']

    readonly_fields = [
        'registration_date', 'registration_ip', 'registration_device', 'registration_country',
        'last_login', 'email_verification_code_created_at', 'email_verification_code_expires_at',
        'password_reset_token_created_at', 'password_reset_token_expires_at', 'two_factor_temp_secret',
        'two_factor_secret', 'two_factor_backup_codes', 'failed_login_attempts', 'account_locked_at'
    ]

    fieldsets = (
        (_('Account Credentials'), {
            'fields': ('email', 'username', 'password')
        }),

        (_('Personal Information'), {
            'fields': ('display_name', 'avatar', 'gender', 'birth_date')
        }),

        (_('Contact Information'), {
            'fields': ('phone_number', 'website', 'social_links')
        }),

        (_('Registration Details'), {
            'fields': (
                'registration_date', 'registration_ip', 'registration_device', 'registration_country')
        }),

        (_('Permissions & Access'), {
            'fields': (
                'is_active', 'is_verified', 'is_staff', 'is_superuser', 'groups', 'user_permissions')
        }),

        (_('Security & Authentication'), {
            'fields': (
                'last_login', 'two_factor_enabled', 'failed_login_attempts', 'account_locked', 'account_locked_at'
            )
        }),

        (_('Email Verification'), {
            'fields': (
                'email_verification_code', 'email_verification_code_created_at', 'email_verification_code_expires_at'),
            'classes': ('collapse',),
        }),

        (_('Password Reset'), {
            'fields': (
                'password_reset_token', 'password_reset_token_created_at', 'password_reset_token_expires_at'),
            'classes': ('collapse',),
        }),

        (_('Two-Factor Authentication Secrets'), {
            'fields': (
                'two_factor_temp_secret', 'two_factor_secret', 'two_factor_backup_codes'),
            'classes': ('collapse',),
        }),
    )

    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': (
                'email', 'username', 'password1', 'password2', 'is_staff', 'is_superuser'
            ),
        }),
    )
    
    filter_horizontal = ('groups', 'user_permissions',)

