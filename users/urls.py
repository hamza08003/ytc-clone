from django.urls import path, include
from rest_framework_simplejwt.views import TokenRefreshView
from .views import *

app_name = 'users'

urlpatterns = [
    path('auth/', include([
        path('login/', CustomTokenObtainPairView.as_view(), name='token-obtain'),
        path('token/refresh/', TokenRefreshView.as_view(), name='token-refresh'),
        path('logout/', LogoutView.as_view(), name='logout'),

        path('onboarding/', include([
            path('0/', RequestVerificationCodeView.as_view(), name='request-email-verification-code'),
            path('1/', UserRegistrationView.as_view(), name='register'),
            path('2/', SetBirthDateAndGenderView.as_view(), name='set-birthdate-and-gender'),
            path('3/', SetUsernameView.as_view(), name='set-username'),
        ])),
    ])),

    path('password/', include([
        path('change/', PasswordChangeView.as_view(), name='password-change'),
        path('reset/request/', PasswordResetRequestView.as_view(), name='password-reset-request'),
        path('reset/confirm/', PasswordResetConfirmView.as_view(), name='password-reset-confirm'),
    ])),

    path('2fa/', include([
        path('setup/', TwoFactorSetupView.as_view(), name='2fa-setup'),
        path('activate/', TwoFactorActivateView.as_view(), name='2fa-activate'),
        path('verify/', TwoFactorVerifyView.as_view(), name='2fa-verify'),
        path('disable/', TwoFactorDisableView.as_view(), name='2fa-disable'),
        path('backup-codes/', BackupCodesView.as_view(), name='2fa-backup-codes'),
        path('backup-codes/regenerate/', RegenerateBackupCodesView.as_view(), name='2fa-regenerate-codes'),
    ])),

    path('me/', include([
        path('', UserProfileView.as_view(), name='my-profile'),
        path('update/', UserProfileUpdateView.as_view(), name='update-profile'),
        path('delete/', UserAccountDeleteView.as_view(), name='delete-account'),
    ])),

    path('profile/<str:username>/', UserPublicProfileView.as_view(), name='public-profile'),
]
