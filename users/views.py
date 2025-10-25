from rest_framework import status, generics
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.tokens import RefreshToken
from django.contrib.auth import get_user_model
from django.utils import timezone
from drf_yasg.utils import swagger_auto_schema
from drf_yasg import openapi
from .serializers import *
from .tasks import (
    send_verification_email,
    send_password_reset_email,
    send_2fa_backup_codes_email
)

User = get_user_model()


# =============================================================================
#                               JWT TOKEN VIEWS
# =============================================================================
class CustomTokenObtainPairView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer
    
    @swagger_auto_schema(
        operation_summary="Login (Obtain JWT Token)",
        operation_description="Authenticate user with email and password to get JWT tokens. Returns 2FA prompt if enabled.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            required=['email', 'password'],
            properties={
                'email': openapi.Schema(type=openapi.TYPE_STRING, format='email', example='user@example.com'),
                'password': openapi.Schema(type=openapi.TYPE_STRING, format='password', example='SecurePass123!'),
            }
        ),
        responses={
            200: openapi.Response(
                description="Login successful or 2FA required",
                examples={
                    'application/json': {
                        'access': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                        'refresh': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                        'user': {
                            'id': 1,
                            'email': 'user@example.com',
                            'profile': {
                                'username': 'john_doe',
                                'display_name': 'John Doe',
                                'gender': 'M',
                                'avatar': '/media/user_avatars/default_avatar.png'
                            },
                            'account': {
                                'is_verified': True,
                                'is_active': True,
                                'is_staff': False,
                                'registration_date': '2025-01-15T10:30:00Z'
                            }
                        }
                    }
                }
            ),
            400: 'Email and password required',
            401: 'Invalid credentials',
            403: 'Account locked or onboarding incomplete'
        },
        tags=['Authentication']
    )
    def post(self, request, *args, **kwargs):
        email = request.data.get('email')
        password = request.data.get('password')
        
        if not email or not password:
            return Response({
                'error': 'Email and password are required.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        try:
            user = User.objects.get(email=email)

            if user.account_locked:
                return Response({
                    'error': 'Account is locked. Please try again later.'
                }, status=status.HTTP_403_FORBIDDEN)

            if not user.is_verified:
                return Response({
                    'error': 'Please complete registration before logging in.',
                    'email': user.email
                }, status=status.HTTP_403_FORBIDDEN)

            if not user.check_password(password):
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= 5:
                    user.account_locked = True
                    user.account_locked_at = timezone.now()
                user.save(update_fields=['failed_login_attempts', 'account_locked', 'account_locked_at'])
                
                return Response({
                    'error': 'Invalid credentials.'
                }, status=status.HTTP_401_UNAUTHORIZED)

            if user.onboarding_step < 3:
                return Response({
                    'message': 'You must complete the onboarding process before logging in.',
                    'error': f'Please complete onboarding Step {user.onboarding_step + 1}.',
                    'onboarding_status': {
                        'current_step': user.onboarding_step,
                        'required_step': user.onboarding_step + 1
                    }
                }, status=status.HTTP_403_FORBIDDEN)
            
            user.failed_login_attempts = 0
            user.save(update_fields=['failed_login_attempts'])
            
            if user.two_factor_enabled:
                return Response({
                    'message': '2FA required.',
                    'requires_2fa': True,
                    'email': user.email,
                }, status=status.HTTP_200_OK)
            
            response = super().post(request, *args, **kwargs)
            return response
                
        except User.DoesNotExist:
            return Response({
                'error': 'Invalid credentials.'
            }, status=status.HTTP_401_UNAUTHORIZED)


# =============================================================================
#                           USER REGISTRATION & ONBOARDING
# =============================================================================
class RequestVerificationCodeView(APIView):
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_summary="Step 0 - Request Verification Code",
        operation_description="Send verification code to email for registration. Creates a temporary unverified user.",
        request_body=RequestEmailVerificationCodeSerializer,
        responses={
            200: openapi.Response(
                description="Verification code sent",
                examples={
                    'application/json': {
                        'message': 'Verification code has been sent to the email.',
                        'email': 'newuser@example.com'
                    }
                }
            ),
            400: 'Email already verified or validation error'
        },
        tags=['Registration & Onboarding']
    )
    def post(self, request):
        serializer = RequestEmailVerificationCodeSerializer(data=request.data)
        if serializer.is_valid():
            email = serializer.validated_data['email']
            user = User.objects.filter(email=email, is_verified=False).first()
            
            if not user:
                user = User.objects.create_user(
                    email=email,
                    password=None,
                    is_active=False,
                    is_verified=False
                )
            
            code = user.generate_email_verification_code()
            send_verification_email.delay(user.email, code)

            return Response({
                'message': 'Verification code has been sent to the email.',
                'email': email,
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class UserRegistrationView(APIView):
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_summary="Step 1 - Register New User",
        operation_description="Register user with email, password, and verification code. Returns JWT tokens for onboarding.",
        request_body=UserRegistrationSerializer,
        responses={
            201: openapi.Response(
                description="Registration successful",
                examples={
                    'application/json': {
                        'message': 'Registration successful.',
                        'onboarding_status': {
                            'current_step': 1,
                            'completed': False
                        },
                        'tokens': {
                            'access': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                            'refresh': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...'
                        },
                        'user': {
                            'id': 1,
                            'email': 'newuser@example.com',
                            'profile': {
                                'username': None,
                                'display_name': None,
                                'gender': '',
                                'avatar': '/media/user_avatars/default_avatar.png'
                            },
                            'account': {
                                'is_verified': True,
                                'is_active': True,
                                'is_staff': False,
                                'registration_date': '2025-01-15T10:30:00Z'
                            }
                        }
                    }
                }
            ),
            400: 'Validation error'
        },
        tags=['Registration & Onboarding']
    )
    def post(self, request):
        serializer = UserRegistrationSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            refresh = RefreshToken.for_user(user)
            return Response({
               'message': 'Registration successful.',
                'onboarding_status': {
                    'current_step': user.onboarding_step,
                    'completed': False
                },
                'tokens': {
                    'access': str(refresh.access_token),
                    'refresh': str(refresh)
                },
                'user': UserAccountSerializer(user).data,
            }, status=status.HTTP_201_CREATED)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class SetBirthDateAndGenderView(APIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_summary="Step 2 - Set Birth Date & Gender",
        operation_description="Set user's birth date and gender during onboarding (requires onboarding_step=1).",
        request_body=SetBirthDateAndGenderSerializer,
        responses={
            200: openapi.Response(
                description="Birth date and gender set successfully",
                examples={
                    'application/json': {
                        'message': 'Birth date and gender set successfully!',
                        'onboarding': {
                            'current_step': 2,
                            'next_step': 3,
                            'completed': False
                        },
                        'user': {
                            'id': 1,
                            'email': 'user@example.com',
                            'profile': {
                                'username': None,
                                'display_name': None,
                                'gender': 'M',
                                'avatar': '/media/user_avatars/default_avatar.png'
                            }
                        }
                    }
                }
            ),
            400: 'Invalid onboarding step or validation error',
            403: 'Token invalid or onboarding step mismatch'
        },
        tags=['Registration & Onboarding'],
        security=[{'Bearer': []}]
    )
    def put(self, request):
        user = request.user
        
        if user.onboarding_step != 1:
            if user.onboarding_step > 1:
                return Response({
                    'error': 'Birth date and gender have already been set.',
                    'onboarding_status': {
                        'current_step': user.onboarding_step,
                        'completed': user.onboarding_step >= 3
                    }
                }, status=status.HTTP_400_BAD_REQUEST)
            else:
                return Response({
                    'error': 'Invalid onboarding step. Please complete previous steps first.',
                    'onboarding_status': {
                        'current_step': user.onboarding_step,
                        'required_step': 1
                    }
                }, status=status.HTTP_400_BAD_REQUEST)
        
        serializer = SetBirthDateAndGenderSerializer(user, data=request.data)
        if serializer.is_valid():
            serializer.save()
            
            return Response({
                'message': 'Birth date and gender set successfully!',
                'onboarding': {
                    'current_step': user.onboarding_step,
                    'next_step': user.onboarding_step + 1,
                    'completed': False
                },
                'user': UserAccountSerializer(user).data,
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class SetUsernameView(APIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_summary="Step 3 - Set Username & Display Name",
        operation_description="Set username and display name to complete onboarding (requires onboarding_step=2).",
        request_body=SetUsernameSerializer,
        responses={
            200: openapi.Response(
                description="Account setup completed",
                examples={
                    'application/json': {
                        'message': 'Account setup completed successfully!',
                        'onboarding_status': {
                            'current_step': 3,
                            'completed': True
                        },
                        'user': {
                            'id': 1,
                            'email': 'user@example.com',
                            'profile': {
                                'username': 'john_doe_123',
                                'display_name': 'John Doe',
                                'gender': 'M',
                                'avatar': '/media/user_avatars/default_avatar.png'
                            }
                        }
                    }
                }
            ),
            400: 'Invalid onboarding step or username taken',
            403: 'Token invalid or onboarding step mismatch'
        },
        tags=['Registration & Onboarding'],
        security=[{'Bearer': []}]
    )
    def put(self, request):
        user = request.user
        
        if user.onboarding_step != 2:
            if user.onboarding_step > 2:
                return Response({
                    'error': 'Username has already been set.',
                    'onboarding_status': {
                        'current_step': user.onboarding_step,
                        'completed': True
                    }
                }, status=status.HTTP_400_BAD_REQUEST)
            else:
                return Response({
                    'error': 'Invalid onboarding step. Please complete previous steps first.',
                    'onboarding_status': {
                        'current_step': user.onboarding_step,
                        'required_step': 2
                    }
                }, status=status.HTTP_400_BAD_REQUEST)
        
        serializer = SetUsernameSerializer(user, data=request.data)
        if serializer.is_valid():
            serializer.save()
            
            return Response({
                'message': 'Account setup completed successfully!',
                'onboarding_status': {
                    'current_step': user.onboarding_step,
                    'completed': True
                },
                'user': UserAccountSerializer(user).data,
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


# =============================================================================
#                     PASSWORD MANAGEMENT VIEWS
# =============================================================================
class PasswordResetRequestView(APIView):
    permission_classes = [AllowAny]
    
    @swagger_auto_schema(
        operation_summary="Request Password Reset",
        operation_description="Send password reset link to email. Always returns success for security.",
        request_body=PasswordResetRequestSerializer,
        responses={
            200: openapi.Response(
                description="Reset link sent if account exists",
                examples={
                    'application/json': {
                        'message': 'If an account exists with this email, a reset link will be sent.'
                    }
                }
            )
        },
        tags=['Password Management']
    )
    def post(self, request):
        serializer = PasswordResetRequestSerializer(data=request.data)
        if serializer.is_valid():
            email = serializer.validated_data['email']
            
            try:
                user = User.objects.get(email=email)
                token = user.generate_password_reset_token()
                send_password_reset_email.delay(user.email, token)
            except User.DoesNotExist:
                pass
            
            return Response({
                'message': 'If an account exists with this email, a reset link will be sent.'
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class PasswordChangeView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Change Password",
        operation_description="Change password for authenticated user (requires current password).",
        request_body=PasswordChangeSerializer,
        responses={
            200: openapi.Response(
                description="Password changed successfully",
                examples={
                    'application/json': {
                        'message': 'Password changed successfully.'
                    }
                }
            ),
            400: 'Validation error'
        },
        tags=['Password Management'],
        security=[{'Bearer': []}]
    )
    def put(self, request):
        serializer = PasswordChangeSerializer(data=request.data, context={'request': request})
        
        if serializer.is_valid():
            serializer.save()
            return Response({
                'message': 'Password changed successfully.'
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class PasswordResetConfirmView(APIView):
    permission_classes = [AllowAny]
    
    @swagger_auto_schema(
        operation_summary="Confirm Password Reset",
        operation_description="Reset password using token from email.",
        request_body=PasswordResetConfirmSerializer,
        responses={
            200: openapi.Response(
                description="Password reset successful",
                examples={
                    'application/json': {
                        'message': 'Password reset successfully. Please login with your new password.'
                    }
                }
            ),
            400: 'Invalid or expired token'
        },
        tags=['Password Management']
    )
    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        if serializer.is_valid():
            token = serializer.validated_data['token']
            new_password = serializer.validated_data['new_password']
            
            try:
                user = User.objects.get(password_reset_token=token)
                if user.validate_password_reset_token(token):
                    user.set_password(new_password)
                    user.password_reset_token = None
                    user.password_reset_token_created_at = None
                    user.password_reset_token_expires_at = None
                    user.invalidate_all_jwts()
                    user.save()
                    
                    return Response({
                        'message': 'Password reset successfully. Please login with your new password.'
                    }, status=status.HTTP_200_OK)
                else:
                    return Response({
                        'error': 'Invalid or expired token.'
                    }, status=status.HTTP_400_BAD_REQUEST)
            except User.DoesNotExist:
                return Response({
                    'error': 'Invalid token.'
                }, status=status.HTTP_400_BAD_REQUEST)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


# =============================================================================
#                          2FA MANAGEMENT VIEWS
# =============================================================================
class TwoFactorSetupView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Setup 2FA",
        operation_description="Get QR code and secret for 2FA setup. Returns both QR code image (base64) and URI.",
        responses={
            200: openapi.Response(
                description="2FA setup data with QR code",
                examples={
                    'application/json': {
                        'secret': 'JBSWY3DPEHPK3PXP',
                        'qr_code_uri': 'otpauth://totp/YT%20Clone:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=YT%20Clone',
                        'qr_code_base64': 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA...'
                    }
                },
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        'secret': openapi.Schema(
                            type=openapi.TYPE_STRING,
                            description='Secret key to manually enter in authenticator app'
                        ),
                        'qr_code_uri': openapi.Schema(
                            type=openapi.TYPE_STRING,
                            description='OTP Auth URI for QR code generation'
                        ),
                        'qr_code_base64': openapi.Schema(
                            type=openapi.TYPE_STRING,
                            description='Base64 encoded QR code image (PNG format with data URI prefix)'
                        ),
                    }
                )
            ),
            400: '2FA already enabled'
        },
        tags=['Two-Factor Authentication'],
        security=[{'Bearer': []}]
    )
    def get(self, request):
        if request.user.two_factor_enabled:
            return Response({
                'error': '2FA is already enabled.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        serializer = TwoFactorSetupSerializer(request.user, context={'request': request})
        return Response(serializer.data, status=status.HTTP_200_OK)


class TwoFactorActivateView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Activate 2FA",
        operation_description="Verify code from authenticator app and activate 2FA. Backup codes will be sent to email.",
        request_body=TwoFactorActivationSerializer,
        responses={
            200: openapi.Response(
                description="2FA activated",
                examples={
                    'application/json': {
                        'message': '2FA activated successfully. Backup codes sent to your email.',
                        'backup_codes': ['ABC123DEF456', 'GHI789JKL012', 'MNO345PQR678']
                    }
                }
            ),
            400: 'Invalid code or setup error'
        },
        tags=['Two-Factor Authentication'],
        security=[{'Bearer': []}]
    )
    def post(self, request):
        serializer = TwoFactorActivationSerializer(data=request.data, context={'request': request})
        
        if serializer.is_valid():
            user = serializer.save()
            
            send_2fa_backup_codes_email.delay(user.email, user.two_factor_backup_codes)
            
            return Response({
                'message': '2FA activated successfully. Backup codes sent to your email.',
                'backup_codes': user.two_factor_backup_codes,
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class TwoFactorVerifyView(APIView):
    permission_classes = [AllowAny]
    
    @swagger_auto_schema(
        operation_summary="Verify 2FA Code",
        operation_description="Verify 2FA code during login. Use 6-digit code from authenticator or 12-character backup code.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            required=['email', 'code'],
            properties={
                'email': openapi.Schema(type=openapi.TYPE_STRING, format='email', example='user@example.com'),
                'code': openapi.Schema(type=openapi.TYPE_STRING, example='123456', description='6-digit code from authenticator or 12-character backup code'),
            }
        ),
        responses={
            200: openapi.Response(
                description="2FA verification successful",
                examples={
                    'application/json': {
                        'message': '2FA verification successful.',
                        'access': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                        'refresh': 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                        'user': {'id': 1, 'email': 'user@example.com'}
                    }
                }
            ),
            400: 'Invalid 2FA code',
            404: 'User not found'
        },
        tags=['Two-Factor Authentication']
    )
    def post(self, request):
        email = request.data.get('email')
        code = request.data.get('code')
        
        if not email or not code:
            return Response({
                'error': 'Email and code are required.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        try:
            user = User.objects.get(email=email)
            
            if user.onboarding_step < 3:
                return Response({
                    'error': 'Please complete onboarding before enabling 2FA.',
                    'onboarding_status': user.onboarding_step
                }, status=status.HTTP_403_FORBIDDEN)
            
            if user.verify_2fa(code):
                refresh = RefreshToken.for_user(user)
                
                return Response({
                    'message': '2FA verification successful.',
                    'access': str(refresh.access_token),
                    'refresh': str(refresh),
                    'user': UserAccountSerializer(user).data,
                }, status=status.HTTP_200_OK)
            else:
                return Response({
                    'error': 'Invalid 2FA code.'
                }, status=status.HTTP_400_BAD_REQUEST)
        except User.DoesNotExist:
            return Response({
                'error': 'User not found.'
            }, status=status.HTTP_404_NOT_FOUND)


class TwoFactorDisableView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Disable 2FA",
        operation_description="Disable two-factor authentication (requires password confirmation).",
        request_body=TwoFactorDisableSerializer,
        responses={
            200: openapi.Response(
                description="2FA disabled successfully",
                examples={
                    'application/json': {
                        'message': '2FA disabled successfully.'
                    }
                }
            ),
            400: 'Invalid password or 2FA not enabled'
        },
        tags=['Two-Factor Authentication'],
        security=[{'Bearer': []}]
    )
    def post(self, request):
        serializer = TwoFactorDisableSerializer(data=request.data, context={'request': request})
        
        if serializer.is_valid():
            serializer.save()
            return Response({
                'message': '2FA disabled successfully.'
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class BackupCodesView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Get Backup Codes",
        operation_description="Retrieve current unused backup codes.",
        responses={
            200: openapi.Response(
                description="Backup codes retrieved",
                examples={
                    'application/json': {
                        'codes': ['ABC123DEF456', 'GHI789JKL012', 'MNO345PQR678']
                    }
                }
            ),
            400: '2FA not enabled'
        },
        tags=['Two-Factor Authentication'],
        security=[{'Bearer': []}]
    )
    def get(self, request):
        if not request.user.two_factor_enabled:
            return Response({
                'error': '2FA is not enabled.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        serializer = BackupCodesSerializer(request.user)
        return Response(serializer.data, status=status.HTTP_200_OK)


class RegenerateBackupCodesView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Regenerate Backup Codes",
        operation_description="Generate new backup codes (old ones will be invalidated). New codes sent to email.",
        request_body=RegenerateBackupCodesSerializer,
        responses={
            200: openapi.Response(
                description="Backup codes regenerated",
                examples={
                    'application/json': {
                        'message': 'Backup codes regenerated successfully. New codes sent to your email.',
                        'codes': ['NEW123CODE456', 'NEW789CODE012', 'ABC345DEF678']
                    }
                }
            ),
            400: 'Invalid password or 2FA not enabled'
        },
        tags=['Two-Factor Authentication'],
        security=[{'Bearer': []}]
    )
    def post(self, request):
        serializer = RegenerateBackupCodesSerializer(data=request.data, context={'request': request})
        
        if serializer.is_valid():
            result = serializer.save()
            
            send_2fa_backup_codes_email.delay(request.user.email, result['codes'])
            
            return Response({
                'message': 'Backup codes regenerated successfully. New codes sent to your email.',
                'codes': result['codes'],
            }, status=status.HTTP_200_OK)
        
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Logout",
        operation_description="Blacklist refresh token and logout user.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            required=['refresh'],
            properties={
                'refresh': openapi.Schema(type=openapi.TYPE_STRING, description='Refresh token to blacklist'),
            }
        ),
        responses={
            200: openapi.Response(
                description="Logout successful",
                examples={
                    'application/json': {
                        'message': 'Logout successful.'
                    }
                }
            ),
            400: 'Invalid token'
        },
        tags=['Authentication'],
        security=[{'Bearer': []}]
    )
    def post(self, request):
        try:
            refresh_token = request.data.get("refresh")
            if refresh_token:
                token = RefreshToken(refresh_token)
                token.blacklist()
            
            return Response({
                'message': 'Logout successful.'
            }, status=status.HTTP_200_OK)
        except Exception as e:
            return Response({
                'error': 'Invalid token.'
            }, status=status.HTTP_400_BAD_REQUEST)
        

# =============================================================================
#                            USER PROFILE VIEWS
# =============================================================================
class UserProfileView(generics.RetrieveAPIView):
    permission_classes = [IsAuthenticated]
    serializer_class = UserDetailsSerializer
    
    @swagger_auto_schema(
        operation_summary="Get My Profile",
        operation_description="Get authenticated user's complete profile with all details.",
        responses={
            200: UserDetailsSerializer
        },
        tags=['User Profile'],
        security=[{'Bearer': []}]
    )
    def get(self, request, *args, **kwargs):
        return super().get(request, *args, **kwargs)
    
    def get_object(self):
        return self.request.user


class UserProfileUpdateView(generics.UpdateAPIView):
    permission_classes = [IsAuthenticated]
    serializer_class = UserDetailsSerializer
    
    @swagger_auto_schema(
        operation_summary="Update My Profile",
        operation_description="Update authenticated user's profile. Use PATCH for partial updates.",
        request_body=UserDetailsSerializer,
        responses={
            200: UserDetailsSerializer
        },
        tags=['User Profile'],
        security=[{'Bearer': []}]
    )
    def put(self, request, *args, **kwargs):
        return super().put(request, *args, **kwargs)
    
    @swagger_auto_schema(
        operation_summary="Partial Update My Profile",
        operation_description="Partially update authenticated user's profile (only provided fields).",
        request_body=UserDetailsSerializer,
        responses={
            200: UserDetailsSerializer
        },
        tags=['User Profile'],
        security=[{'Bearer': []}]
    )
    def patch(self, request, *args, **kwargs):
        return super().patch(request, *args, **kwargs)
    
    def get_object(self):
        return self.request.user


class UserPublicProfileView(generics.RetrieveAPIView):
    permission_classes = [AllowAny]
    serializer_class = UserAccountSerializer
    lookup_field = 'username'
    
    @swagger_auto_schema(
        operation_summary="Get Public Profile",
        operation_description="Get public profile by username (only shows public information).",
        responses={
            200: UserAccountSerializer,
            404: 'User not found'
        },
        tags=['User Profile']
    )
    def get(self, request, *args, **kwargs):
        return super().get(request, *args, **kwargs)
    
    def get_queryset(self):
        return User.objects.filter(is_active=True, onboarding_step=3)


class UserAccountDeleteView(APIView):
    permission_classes = [IsAuthenticated]
    
    @swagger_auto_schema(
        operation_summary="Delete My Account",
        operation_description="Permanently delete authenticated user's account (requires password confirmation).",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            required=['password'],
            properties={
                'password': openapi.Schema(type=openapi.TYPE_STRING, format='password', description='Current password for verification'),
            }
        ),
        responses={
            200: openapi.Response(
                description="Account deleted successfully",
                examples={
                    'application/json': {
                        'message': 'Account user@example.com has been deleted successfully.'
                    }
                }
            ),
            400: 'Invalid password'
        },
        tags=['User Profile'],
        security=[{'Bearer': []}]
    )
    def delete(self, request):
        password = request.data.get('password')
        
        if not password:
            return Response({
                'error': 'Password is required to delete account.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        user = request.user
        if not user.check_password(password):
            return Response({
                'error': 'Invalid password.'
            }, status=status.HTTP_400_BAD_REQUEST)
        
        email = user.email
        user.delete()
        
        return Response({
            'message': f'Account {email} has been deleted successfully.'
        }, status=status.HTTP_200_OK)
