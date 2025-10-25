from rest_framework import serializers
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework_simplejwt.tokens import RefreshToken
from django.utils import timezone
from datetime import date



User = get_user_model()


# ====================================================================
#                       JWT TOKEN SERIALIZERS
# ====================================================================
class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    def validate(self, attrs):
        data = super().validate(attrs)
        data['user'] = {
            'id': self.user.id,
            'email': self.user.email,
            'username': self.user.username,
            'display_name': self.user.display_name,
            'is_verified': self.user.is_verified,
            'onboarding_step': self.user.onboarding_step,
            'two_factor_enabled': self.user.two_factor_enabled,
        }
        return data
    
    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token['email'] = user.email
        token['username'] = user.username
        token['is_staff'] = user.is_staff
        token['is_verified'] = user.is_verified
        token['onboarding_step'] = user.onboarding_step
        token['token_version'] = user.token_version
        return token


# ====================================================================
#                  ACCOUNT INFORMATION SERIALIZERS
# ====================================================================
class UserAccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            'id', 'email', 'onboarding_step', 'username', 'display_name', 'gender', 'avatar',
            'is_verified', 'is_active', 'is_staff', 'registration_date'
        ]
        read_only_fields = ['id', 'registration_date', 'is_verified', 'onboarding_step']

    def to_representation(self, instance):
        data = super().to_representation(instance)
        
        return {
            'id': data['id'],
            'email': data['email'],
            'profile': {
                'username': data['username'],
                'display_name': data['display_name'],
                'gender': data['gender'],
                'avatar': data['avatar']
            },
            'account': {
                'is_verified': data['is_verified'],
                'is_active': data['is_active'],
                'is_staff': data['is_staff'],
                'registration_date': data['registration_date']
            }
        }


class UserDetailsSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = [
            'id', 'email', 'username', 'display_name', 'avatar', 
            'gender', 'birth_date', 'phone_number', 'website', 'social_links',
            'registration_date', 'registration_ip', 'registration_device', 
            'registration_country', 'is_verified', 'is_active', 'two_factor_enabled',
            'onboarding_step', 'last_login'
        ]
        read_only_fields = [
            'id', 'email', 'registration_date', 'registration_ip', 'registration_device',
            'registration_country', 'is_verified', 'two_factor_enabled', 'onboarding_step', 'last_login'
        ]


# ====================================================================
#                 USER REGISTRATION & ONBOARDING SERIALIZERS
# ====================================================================
class RequestEmailVerificationCodeSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)
    
    def validate_email(self, value):
        try:
            user = User.objects.get(email=value)
            if user.is_verified:
                raise serializers.ValidationError("This email already Exists")
        except User.DoesNotExist:
            pass
        return value


class UserRegistrationSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)
    password = serializers.CharField(write_only=True, required=True, validators=[validate_password])
    password_confirm = serializers.CharField(write_only=True, required=True, label="Confirm Password")
    verification_code = serializers.CharField(required=True, max_length=6, min_length=6)
    
    def validate_email(self, value):
        if User.objects.filter(email=value, is_verified=True).exists():
            raise serializers.ValidationError("An account with this email already exists.")
        return value
    
    def validate_verification_code(self, value):
        if not value.isalnum() or len(value) != 6:
            raise serializers.ValidationError("Invalid verification code.")
        return value
    
    def validate(self, attrs):
        if attrs['password'] != attrs['password_confirm']:
            raise serializers.ValidationError({"password": "Password fields didn't match."})
        
        email = attrs['email']
        code = attrs['verification_code']

        user = User.objects.filter(email=email, is_verified=False).first()
        if not user:
            raise serializers.ValidationError({"verification_code": "Invalid verification code or email."})
        
        if user.email_verification_code != code:
            raise serializers.ValidationError({"verification_code": "Invalid verification code."})
        
        if not user.email_verification_code_expires_at or user.email_verification_code_expires_at < timezone.now():
            raise serializers.ValidationError({"verification_code": "Verification code has expired. Please request a new one."})
        
        attrs['_user'] = user
        
        return attrs
    
    def create(self, validated_data):
        existing_user = validated_data['_user']
        password = validated_data['password']
        code = validated_data['verification_code']
        
        existing_user.set_password(password)
        existing_user.save()
        
        if existing_user.verify_email_and_activate(code):
            return existing_user
        else:
            raise serializers.ValidationError({"verification_code": "Failed to verify email. Please try again."})


class SetBirthDateAndGenderSerializer(serializers.Serializer):
    birth_date = serializers.DateField(required=True)
    gender = serializers.ChoiceField(
        choices=[('M', 'Male'), ('F', 'Female'), ('O', 'Other')],
        required=True
    )
    
    def validate_birth_date(self, value):
        today = date.today()
        age = today.year - value.year - ((today.month, today.day) < (value.month, value.day))
        
        if age < 13:
            raise serializers.ValidationError("You must be at least 13 years old to use this service.")
        
        if value > today:
            raise serializers.ValidationError("Birth date cannot be in the future.")
        
        return value
    
    def update(self, instance, validated_data):
        birth_date = validated_data['birth_date']
        gender = validated_data['gender']
        instance.set_birth_date_and_gender(birth_date, gender)
        return instance


class SetUsernameSerializer(serializers.Serializer):
    username = serializers.CharField(required=True, max_length=25, min_length=8)
    display_name = serializers.CharField(required=True, max_length=255, min_length=3)
    
    def validate_username(self, value):
        if User.objects.filter(username=value).exclude(id=self.instance.id if self.instance else None).exists():
            raise serializers.ValidationError("This username is already taken.")
        return value
    
    def update(self, instance, validated_data):
        instance.set_username_and_display_name(
            validated_data['username'],
            validated_data['display_name']
        )
        return instance


# ====================================================================
#                    PASSWORD MANAGEMENT SERIALIZERS
# ====================================================================
class PasswordResetRequestSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)
    
    def validate_email(self, value):
        try:
            User.objects.get(email=value)
        except User.DoesNotExist:
            raise serializers.ValidationError("No active account found with this email.")
        return value
    

class PasswordChangeSerializer(serializers.Serializer):
    old_password = serializers.CharField(required=True, write_only=True)
    new_password = serializers.CharField(required=True, write_only=True, validators=[validate_password])
    new_password_confirm = serializers.CharField(required=True, write_only=True, label="Confirm New Password")
    
    def validate_old_password(self, value):
        user = self.context['request'].user
        if not user.check_password(value):
            raise serializers.ValidationError("Old password is incorrect.")
        return value
    
    def validate(self, attrs):
        if attrs['new_password'] != attrs['new_password_confirm']:
            raise serializers.ValidationError({"new_password": "New password fields didn't match."})
        return attrs
    
    def save(self, **kwargs):
        user = self.context['request'].user
        user.set_password(self.validated_data['new_password'])
        user.save()
        return user


class PasswordResetConfirmSerializer(serializers.Serializer):
    token = serializers.CharField(required=True)
    new_password = serializers.CharField(required=True, write_only=True, validators=[validate_password])
    new_password_confirm = serializers.CharField(required=True, write_only=True, label="Confirm Password")
    
    def validate(self, attrs):
        if attrs['new_password'] != attrs['new_password_confirm']:
            raise serializers.ValidationError({"new_password": "Password fields didn't match."})
        return attrs


# ====================================================================
#                           2FA SERIALIZERS
# ====================================================================
class TwoFactorSetupSerializer(serializers.Serializer):
    secret = serializers.CharField(read_only=True)
    qr_code_uri = serializers.CharField(read_only=True)
    qr_code_base64 = serializers.CharField(read_only=True)
    
    def to_representation(self, instance):
        user = self.context['request'].user
        secret = user.generate_2fa_secret()
        qr_uri = user.get_totp_uri()
        qr_base64 = user.generate_qr_code_base64()
        
        return {
            'secret': secret,
            'qr_code_uri': qr_uri,
            'qr_code_base64': qr_base64
        }


class TwoFactorActivationSerializer(serializers.Serializer):
    code = serializers.CharField(required=True, max_length=6, min_length=6)
    
    def validate_code(self, value):
        if not value.isdigit():
            raise serializers.ValidationError("Code must be 6 digits.")
        return value
    
    def validate(self, attrs):
        user = self.context['request'].user
        
        if user.two_factor_enabled:
            raise serializers.ValidationError("Two-factor authentication is already enabled.")
        
        if not user.two_factor_temp_secret:
            raise serializers.ValidationError("2FA setup not initiated. Please start setup first.")
        
        return attrs
    
    def save(self):
        user = self.context['request'].user
        code = self.validated_data['code']
        
        if not user.activate_2fa(code):
            raise serializers.ValidationError({"code": "Invalid verification code."})
        
        return user


class TwoFactorVerificationSerializer(serializers.Serializer):
    code = serializers.CharField(required=True)
    
    def validate_code(self, value):
        if not (value.isdigit() and len(value) == 6) and len(value) != 12:
            raise serializers.ValidationError("Invalid code format.")
        return value


class TwoFactorDisableSerializer(serializers.Serializer):
    password = serializers.CharField(required=True, write_only=True)
    
    def validate_password(self, value):
        user = self.context['request'].user
        if not user.check_password(value):
            raise serializers.ValidationError("Password is incorrect.")
        return value
    
    def validate(self, attrs):
        user = self.context['request'].user
        if not user.two_factor_enabled:
            raise serializers.ValidationError("Two-factor authentication is not enabled.")
        return attrs
    
    def save(self):
        user = self.context['request'].user
        user.disable_2fa()
        return user


class BackupCodesSerializer(serializers.Serializer):
    codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True
    )
    
    def to_representation(self, instance):
        return {
            'codes': instance.two_factor_backup_codes
        }


class RegenerateBackupCodesSerializer(serializers.Serializer):
    password = serializers.CharField(required=True, write_only=True)
    codes = serializers.ListField(
        child=serializers.CharField(),
        read_only=True
    )
    
    def validate_password(self, value):
        user = self.context['request'].user
        if not user.check_password(value):
            raise serializers.ValidationError("Password is incorrect.")
        return value
    
    def validate(self, attrs):
        user = self.context['request'].user
        if not user.two_factor_enabled:
            raise serializers.ValidationError("Two-factor authentication is not enabled.")
        return attrs
    
    def save(self):
        user = self.context['request'].user
        new_codes = user.generate_backup_codes()
        return {
            'codes': new_codes
        }