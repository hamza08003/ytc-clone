import logging
from celery import shared_task
from django.conf import settings
from django.utils import timezone
from django.contrib.auth import get_user_model
from django.core.mail import send_mail, EmailMultiAlternatives


logger = logging.getLogger(__name__)
User = get_user_model()

@shared_task(bind=True, max_retries=3)
def send_verification_email(self, user_email, verification_code):
    try:
        subject = 'Verify Your Email - YT Clone'
        
        message = f"""
        Welcome to YT Clone!
        
        Your email verification code is: {verification_code}
        
        This code will expire in 15 minutes.
        
        If you didn't request this, please ignore this email.
        
        Best regards,
        YT Clone Team
        """
        
        html_message = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background-color: #ff0000; color: white; padding: 20px; text-align: center; }}
                .content {{ background-color: #f9f9f9; padding: 30px; }}
                .code {{ 
                    font-size: 32px; 
                    font-weight: bold; 
                    color: #ff0000; 
                    text-align: center; 
                    padding: 20px;
                    background-color: white;
                    border: 2px dashed #ff0000;
                    margin: 20px 0;
                }}
                .footer {{ text-align: center; padding: 20px; color: #666; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>Welcome to YT Clone!</h1>
                </div>
                <div class="content">
                    <h2>Verify Your Email Address</h2>
                    <p>Thank you for signing up! Please use the verification code below to complete your registration:</p>
                    <div class="code">{verification_code}</div>
                    <p>This code will expire in <strong>15 minutes</strong>.</p>
                    <p>If you didn't request this, please ignore this email.</p>
                </div>
                <div class="footer">
                    <p>&copy; 2025 YT Clone. All rights reserved.</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        email = EmailMultiAlternatives(
            subject=subject,
            body=message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user_email]
        )
        email.attach_alternative(html_message, "text/html")
        email.send(fail_silently=False)
        
        logger.info(f"Verification email sent successfully to {user_email}")
        return f"Email sent to {user_email}"
        
    except Exception as exc:
        logger.error(f"Error sending verification email to {user_email}: {str(exc)}")
        raise self.retry(exc=exc, countdown=60)


@shared_task(bind=True, max_retries=3)
def send_password_reset_email(self, user_email, reset_token):
    try:
        subject = 'Reset Your Password - YT Clone'
        reset_link = f"http://localhost:3000/reset-password?token={reset_token}"
        
        message = f"""
        Password Reset Request
        
        You requested to reset your password for YT Clone.
        
        Click the link below to reset your password:
        {reset_link}
        
        This link will expire in 1 hour.
        
        If you didn't request this, please ignore this email.
        
        Best regards,
        YT Clone Team
        """
        
        html_message = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background-color: #ff0000; color: white; padding: 20px; text-align: center; }}
                .content {{ background-color: #f9f9f9; padding: 30px; }}
                .button {{ 
                    display: inline-block;
                    padding: 15px 30px;
                    background-color: #ff0000;
                    color: white;
                    text-decoration: none;
                    border-radius: 5px;
                    margin: 20px 0;
                }}
                .footer {{ text-align: center; padding: 20px; color: #666; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>Password Reset Request</h1>
                </div>
                <div class="content">
                    <p>You requested to reset your password for YT Clone.</p>
                    <p>Click the button below to reset your password:</p>
                    <div style="text-align: center;">
                        <a href="{reset_link}" class="button">Reset Password</a>
                    </div>
                    <p>Or copy and paste this link in your browser:</p>
                    <p style="word-break: break-all; color: #666;">{reset_link}</p>
                    <p>This link will expire in <strong>1 hour</strong>.</p>
                    <p>If you didn't request this, please ignore this email.</p>
                </div>
                <div class="footer">
                    <p>&copy; 2025 YT Clone. All rights reserved.</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        email = EmailMultiAlternatives(
            subject=subject,
            body=message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user_email]
        )
        email.attach_alternative(html_message, "text/html")
        email.send(fail_silently=False)
        
        logger.info(f"Password reset email sent successfully to {user_email}")
        return f"Password reset email sent to {user_email}"
        
    except Exception as exc:
        logger.error(f"Error sending password reset email to {user_email}: {str(exc)}")
        raise self.retry(exc=exc, countdown=60)


@shared_task(bind=True, max_retries=3)
def send_2fa_backup_codes_email(self, user_email, backup_codes):
    try:
        subject = 'Your 2FA Backup Codes - YT Clone'
        
        codes_list = '\n'.join([f"• {code}" for code in backup_codes])
        
        message = f"""
        Two-Factor Authentication Backup Codes
        
        You have successfully enabled 2FA for your YT Clone account.
        
        Here are your backup codes. Keep them safe:
        
        {codes_list}
        
        Each code can only be used once. Store them in a secure place.
        
        Best regards,
        YT Clone Team
        """
        
        html_message = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background-color: #ff0000; color: white; padding: 20px; text-align: center; }}
                .content {{ background-color: #f9f9f9; padding: 30px; }}
                .codes {{ 
                    background-color: white;
                    padding: 20px;
                    border: 2px solid #ff0000;
                    margin: 20px 0;
                    font-family: monospace;
                }}
                .warning {{ 
                    background-color: #fff3cd;
                    border-left: 4px solid #ffc107;
                    padding: 15px;
                    margin: 20px 0;
                }}
                .footer {{ text-align: center; padding: 20px; color: #666; font-size: 12px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>2FA Backup Codes</h1>
                </div>
                <div class="content">
                    <h2>Two-Factor Authentication Enabled</h2>
                    <p>You have successfully enabled 2FA for your YT Clone account.</p>
                    <p>Here are your backup codes:</p>
                    <div class="codes">
                        {"<br>".join([f"<strong>{code}</strong>" for code in backup_codes])}
                    </div>
                    <div class="warning">
                        <strong>⚠️ Important:</strong>
                        <ul>
                            <li>Each code can only be used once</li>
                            <li>Store these codes in a secure place</li>
                            <li>Use them if you lose access to your authenticator app</li>
                        </ul>
                    </div>
                </div>
                <div class="footer">
                    <p>&copy; 2025 YT Clone. All rights reserved.</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        email = EmailMultiAlternatives(
            subject=subject,
            body=message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=[user_email]
        )
        email.attach_alternative(html_message, "text/html")
        email.send(fail_silently=False)
        
        logger.info(f"2FA backup codes email sent successfully to {user_email}")
        return f"2FA backup codes sent to {user_email}"
        
    except Exception as exc:
        logger.error(f"Error sending 2FA backup codes to {user_email}: {str(exc)}")
        raise self.retry(exc=exc, countdown=60)


@shared_task
def cleanup_expired_tokens():
    User = get_user_model()
    now = timezone.now()
    
    expired_verification = User.objects.filter(
        email_verification_code_expires_at__lt=now,
        is_verified=False
    ).update(
        email_verification_code=None,
        email_verification_code_created_at=None,
        email_verification_code_expires_at=None
    )
    
    expired_reset_tokens = User.objects.filter(
        password_reset_token_expires_at__lt=now
    ).update(
        password_reset_token=None,
        password_reset_token_created_at=None,
        password_reset_token_expires_at=None
    )
    
    seven_days_ago = now - timezone.timedelta(days=7)
    deleted_users = User.objects.filter(
        is_verified=False,
        is_active=False,
        registration_date__lt=seven_days_ago
    ).delete()
    
    logger.info(f"Cleaned up {expired_verification} expired verification codes")
    logger.info(f"Cleaned up {expired_reset_tokens} expired reset tokens")
    logger.info(f"Deleted {deleted_users[0]} unverified users older than 7 days")
    
    return {
        'expired_verification': expired_verification,
        'expired_reset_tokens': expired_reset_tokens,
        'deleted_users': deleted_users[0]
    }


@shared_task
def unlock_locked_accounts():
    User = get_user_model()
    unlock_time = timezone.now() - timezone.timedelta(hours=24)
    
    unlocked_count = User.objects.filter(
        account_locked=True,
        account_locked_at__lt=unlock_time
    ).update(
        account_locked=False,
        failed_login_attempts=0,
        account_locked_at=None
    )
    
    logger.info(f"Unlocked {unlocked_count} accounts")
    return f"Unlocked {unlocked_count} accounts"
