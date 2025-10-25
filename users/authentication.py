from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework.exceptions import AuthenticationFailed
from django.contrib.auth import get_user_model

User = get_user_model()


class OnboardingJWTAuthentication(JWTAuthentication):
    def authenticate(self, request):
        result = super().authenticate(request)
        
        if result is None:
            return None
        
        user, token = result
        
        token_version = token.get('token_version', 0)
        if token_version != user.token_version:
            raise AuthenticationFailed(
                'Token has been invalidated. Please login again.',
                code='token_invalidated'
            )
        
        onboarding_paths = [
            '/api/users/auth/onboarding/2/',
            '/api/users/auth/onboarding/3/',
        ]
        
        logout_path = '/api/users/auth/logout/'
        
        is_onboarding_path = any(request.path == path for path in onboarding_paths)
        is_logout_path = request.path == logout_path
        
        if user.onboarding_step >= 3 and is_onboarding_path:
            raise AuthenticationFailed(
                'Registration already completed! You cannot access onboarding endpoints.',
                code='onboarding_completed'
            )
        
        if user.onboarding_step < 3 and not is_onboarding_path and not is_logout_path:
            raise AuthenticationFailed(
                f'Please complete onboarding step {user.onboarding_step + 1}. '
                f'Access /api/users/auth/onboarding/{user.onboarding_step + 1}/ to continue.',
                code='onboarding_incomplete'
            )
        
        return user, token
