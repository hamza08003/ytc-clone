import random
import string
from django.db import models
from django.contrib.auth.models import BaseUserManager, AbstractBaseUser, PermissionsMixin
from django.core.validators import MinLengthValidator, RegexValidator
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.utils import timezone
from django.dispatch import receiver
from django.db.models.signals import post_save
from .utils import social_links_validator
import io
import base64
import pyotp
import qrcode


# ============================================================
#                 CUSTOM USER ACCOUNT MANAGER  
# ============================================================
class UserAccountManager(BaseUserManager):
    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError('The Email field must be set')
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        extra_fields.setdefault('is_verified', True)
        extra_fields.setdefault('is_active', True)
        extra_fields.setdefault('onboarding_step', 3)
        extra_fields.setdefault('username', email.split('@')[0])
        extra_fields.setdefault('display_name', None)
        extra_fields.setdefault('birth_date', None) 
        extra_fields.setdefault('gender', '')

        if extra_fields.get('is_staff') is not True:
            raise ValueError('Superuser must have is_staff=True.')
        if extra_fields.get('is_superuser') is not True:
            raise ValueError('Superuser must have is_superuser=True.')

        return self.create_user(email, password, **extra_fields)


# ============================================================
#                    USER ACCOUNT MODEL
# ============================================================
class UserAccount(AbstractBaseUser, PermissionsMixin):
    email = models.EmailField(unique=True)

    username = models.CharField(
        max_length=25,
        unique=True,
        blank=True,
        null=True,
        validators=[
            MinLengthValidator(3),
            RegexValidator(r'^[A-Za-z0-9._-]+$', 'Enter a valid username.')
            ]
        )
    
    display_name = models.CharField(max_length=255, blank=True, null=True)

    avatar = models.ImageField(upload_to='user_avatars/', default='default_avatar.png')
    gender = models.CharField(max_length=2, choices=[('M', 'Male'), ('F', 'Female'), ('O', 'Other')], blank=True)
    birth_date = models.DateField(blank=True, null=True)

    phone_number = models.CharField(
        max_length=15,
        unique=True,
        blank=True,
        null=True,
        validators=[RegexValidator(r'^\+?1?\d{9,15}$', 'Enter a valid phone number.')]
        )
    
    website = models.URLField(max_length=255, blank=True)
    social_links = models.JSONField(default=dict, blank=True, validators=[social_links_validator])

    is_staff = models.BooleanField(default=False)
    is_superuser = models.BooleanField(default=False)

    onboarding_step = models.PositiveSmallIntegerField(default=0)

    is_active = models.BooleanField(default=False)
    is_verified = models.BooleanField(default=False)

    registration_date = models.DateTimeField(default=timezone.now)
    registration_ip = models.GenericIPAddressField(blank=True, null=True)
    registration_device = models.CharField(max_length=255, blank=True, null=True)
    registration_country = models.CharField(max_length=3, blank=True, null=True)

    two_factor_enabled = models.BooleanField(default=False)
    two_factor_temp_secret = models.CharField(max_length=255, null=True, blank=True)
    two_factor_secret = models.CharField(max_length=255, null=True, blank=True)
    two_factor_backup_codes = models.JSONField(default=list, blank=True)

    email_verification_code = models.CharField(max_length=6, null=True, blank=True)
    email_verification_code_created_at = models.DateTimeField(null=True, blank=True)
    email_verification_code_expires_at = models.DateTimeField(null=True, blank=True)

    password_reset_token = models.CharField(max_length=255, null=True, blank=True)
    password_reset_token_created_at = models.DateTimeField(null=True, blank=True)
    password_reset_token_expires_at = models.DateTimeField(null=True, blank=True)

    failed_login_attempts = models.PositiveSmallIntegerField(default=0)
    account_locked = models.BooleanField(default=False)
    account_locked_at = models.DateTimeField(null=True, blank=True)

    token_version = models.PositiveIntegerField(default=0)

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = []

    objects = UserAccountManager()

    class Meta:
        ordering = ['-registration_date']
        verbose_name = 'Account'
        verbose_name_plural = 'Accounts'


    #  ----------------------- Model Methods for UserAccount ----------------------- #

    def generate_email_verification_code(self):
        code = ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))
        self.email_verification_code = code
        self.email_verification_code_created_at = timezone.now()
        self.email_verification_code_expires_at = timezone.now() + timezone.timedelta(minutes=15)
        self.save(update_fields=[
            'email_verification_code',
            'email_verification_code_created_at',
            'email_verification_code_expires_at'
        ])
        return code
    
    def verify_email_and_activate(self, code):
        if (self.email_verification_code == code and
            timezone.now() < self.email_verification_code_expires_at):
            self.is_verified = True
            self.is_active = True
            self.onboarding_step = 1
            self.email_verification_code = None
            self.email_verification_code_created_at = None
            self.email_verification_code_expires_at = None
            self.save(update_fields=[
                'is_verified',
                'is_active',
                'onboarding_step',
                'email_verification_code',
                'email_verification_code_created_at', 
                'email_verification_code_expires_at'
            ])
            return True
        return False

    def set_birth_date_and_gender(self, birth_date, gender):
        self.birth_date = birth_date
        self.gender = gender
        self.onboarding_step = 2
        self.save(update_fields=['birth_date', 'gender', 'onboarding_step'])
        return True

    def set_username_and_display_name(self, username, display_name):
        self.username = username
        self.display_name = display_name
        self.onboarding_step = 3
        self.save(update_fields=['username', 'display_name', 'onboarding_step'])
        return True
    
    def invalidate_all_jwts(self):
        self.token_version += 1
        self.save(update_fields=['token_version'])

    def generate_password_reset_token(self):
        token_generator = PasswordResetTokenGenerator()
        token = token_generator.make_token(self)
        self.password_reset_token = token
        self.password_reset_token_created_at = timezone.now()
        self.password_reset_token_expires_at = timezone.now() + timezone.timedelta(hours=1)
        self.save(update_fields=[
            'password_reset_token',
            'password_reset_token_created_at',
            'password_reset_token_expires_at'
        ])
        return token
    
    def validate_password_reset_token(self, token):
        if (self.password_reset_token == token and self.password_reset_token_expires_at > timezone.now()):
            return True
        return False
    
    def generate_2fa_secret(self):
        secret = pyotp.random_base32()
        self.two_factor_temp_secret = secret
        self.save(update_fields=['two_factor_temp_secret'])
        return secret
    
    def activate_2fa(self, code):
        if not self.two_factor_temp_secret:
            return False

        totp = pyotp.TOTP(self.two_factor_temp_secret)
        if totp.verify(code):
            self.two_factor_secret = self.two_factor_temp_secret
            self.two_factor_temp_secret = None
            self.two_factor_enabled = True
            self.generate_backup_codes()
            self.save(update_fields=[
                'two_factor_secret',
                'two_factor_temp_secret',
                'two_factor_enabled',
                'two_factor_backup_codes'
            ])
            return True
        return False

    def verify_2fa(self, code):
        if not self.two_factor_secret or not self.two_factor_enabled:
            return False

        totp = pyotp.TOTP(self.two_factor_secret)
        if totp.verify(code):
            return True
        
        if self.two_factor_backup_codes and code in self.two_factor_backup_codes:
            self.two_factor_backup_codes.remove(code)
            self.save(update_fields=['two_factor_backup_codes'])
            return True
        return False
    
    def generate_backup_codes(self, count=8):
        backup_codes = []
        for _ in range(count):
            code = ''.join([random.choice(string.ascii_uppercase + string.digits) for _ in range(12)])
            backup_codes.append(code)
        self.two_factor_backup_codes = backup_codes
        self.save(update_fields=['two_factor_backup_codes'])
        return backup_codes

    def get_totp_uri(self):
        if not self.two_factor_temp_secret and not self.two_factor_secret:
            return None

        secret = self.two_factor_temp_secret or self.two_factor_secret
        return pyotp.totp.TOTP(secret).provisioning_uri(
            name=self.email,
            issuer_name='YT Clone'
        )
    
    def generate_qr_code_base64(self):
        uri = self.get_totp_uri()
        if not uri:
            return None
        
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(uri)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        
        buffer = io.BytesIO()
        img.save(buffer, format='PNG')
        buffer.seek(0)
        img_base64 = base64.b64encode(buffer.getvalue()).decode('utf-8')
        
        return f"data:image/png;base64,{img_base64}"
    
    def disable_2fa(self):
        self.two_factor_enabled = False
        self.two_factor_secret = None
        self.two_factor_backup_codes = []
        self.two_factor_temp_secret = None
        self.save(update_fields=[
            'two_factor_enabled',
            'two_factor_secret',
            'two_factor_backup_codes',
            'two_factor_temp_secret'
        ])

    def __str__(self):
        return self.email
