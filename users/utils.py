import re
from django.core.validators import URLValidator
from django.core.exceptions import ValidationError


def social_links_validator(value):
        allowed_platforms = ['facebook', 'instagram', 'x', 'tiktok']
        url_validator = URLValidator()
        pattern = re.compile(r'^(https?://)?(www\.)?(facebook|instagram|x|tiktok)\.com/.+$')

        if not isinstance(value, dict):
            raise ValidationError("Social links must be a JSON object (dictionary).")

        for key, link in value.items():
            if key not in allowed_platforms:
                raise ValidationError(
                    f"Invalid platform '{key}'. Allowed: {', '.join(allowed_platforms)}"
                )

            try:
                url_validator(link)
            except ValidationError:
                raise ValidationError(f"'{link}' is not a valid URL.")

            if not pattern.match(link):
                raise ValidationError(
                    f"'{link}' must be a valid Facebook, Instagram, X, or TikTok link."
                )
            