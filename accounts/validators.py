"""
Input Validation & Sanitization
CWE-20: Improper Input Validation
CWE-79: XSS via unsanitized output
"""
import re
import html
from django.core.exceptions import ValidationError


def validate_nik(value):
    """NIK harus 16 digit angka - allowlist validation."""
    if not re.fullmatch(r'\d{16}', value):
        raise ValidationError('NIK harus terdiri dari 16 digit angka.')


def validate_no_hp(value):
    """Nomor HP harus diawali 08 dan total 10-13 digit - allowlist validation."""
    if not re.fullmatch(r'08\d{8,11}', value):
        raise ValidationError('Nomor HP tidak valid. Format: 08xxxxxxxxxx')


def validate_nama(value):
    """
    Nama hanya boleh huruf, spasi, titik, tanda petik, dan strip.
    Allowlist validation untuk mencegah script injection melalui nama.
    """
    if not re.fullmatch(r"[A-Za-z\s\.\'\-]{2,100}", value):
        raise ValidationError(
            'Nama hanya boleh berisi huruf, spasi, titik, tanda petik, atau strip '
            '(panjang 2-100 karakter).'
        )


def validate_nama_optional(value):
    """
    Versi optional dari validate_nama — menerima string kosong.
    Berguna untuk field nama yang tidak wajib diisi (mis. last_name).
    """
    if value:
        validate_nama(value)


def sanitize_text(value):
    """
    Escape karakter HTML berbahaya untuk mencegah XSS.
    CWE-79: Improper Neutralization of Input During Web Page Generation.
    """
    if value:
        return html.escape(str(value).strip())
    return value


def validate_no_script(value):
    """
    Tolak input yang mengandung tag script atau pola berbahaya.
    Blocklist sebagai lapisan defense-in-depth selain auto-escaping Django.
    """
    if not value:
        return
    dangerous_patterns = [
        r'<\s*script', r'javascript:', r'on\w+\s*=',
        r'<\s*iframe', r'<\s*object', r'<\s*embed',
        r'eval\s*\(', r'document\.cookie',
    ]
    lower_val = value.lower()
    for pattern in dangerous_patterns:
        if re.search(pattern, lower_val):
            raise ValidationError('Input mengandung karakter yang tidak diizinkan.')
