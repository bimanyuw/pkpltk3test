"""
Secure Forms untuk Autentikasi.

Mitigasi vulnerability:
- CWE-20: Improper Input Validation (via allowlist regex per field)
- CWE-204: User Enumeration (pesan error generik di clean)
- CWE-521: Weak Password Requirements (Django AUTH_PASSWORD_VALIDATORS)
"""
import re
from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.core.exceptions import ValidationError

from .models import User
from .validators import (
    validate_nik,
    validate_no_hp,
    validate_nama,
    validate_nama_optional,
    validate_no_script,
)


class SecureLoginForm(AuthenticationForm):
    """
    Form login dengan validasi input.
    Tidak memberikan info detail tentang username/password yang salah
    untuk mencegah user enumeration (CWE-204).
    """
    username = forms.CharField(
        widget=forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'Username'}),
        max_length=150,
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={'class': 'form-control', 'placeholder': 'Password'}),
    )

    def clean_username(self):
        username = self.cleaned_data.get('username', '').strip()
        # Allowlist: huruf, angka, @, ., +, -, _ (sesuai default Django)
        if not re.fullmatch(r'[\w.@+\-]{1,150}', username):
            raise ValidationError('Username tidak valid.')
        return username


class RegisterForm(UserCreationForm):
    """
    Form registrasi mandiri untuk warga.
    Semua field divalidasi dengan allowlist sebelum disimpan.
    Password otomatis di-hash via UserCreationForm (PBKDF2 default Django).
    """
    first_name = forms.CharField(max_length=100, validators=[validate_nama])
    # last_name optional — pakai validator khusus yang accept string kosong
    last_name = forms.CharField(
        max_length=100, required=False, validators=[validate_nama_optional]
    )
    nik = forms.CharField(max_length=16, validators=[validate_nik])
    no_hp = forms.CharField(max_length=15, validators=[validate_no_hp])
    alamat = forms.CharField(
        widget=forms.Textarea(attrs={'rows': 3, 'class': 'form-control'}),
        validators=[validate_no_script],
    )

    class Meta:
        model = User
        fields = [
            'username', 'first_name', 'last_name',
            'nik', 'no_hp', 'alamat',
            'password1', 'password2',
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Tambahkan kelas Bootstrap ke semua field agar tampilan konsisten
        for field_name, field in self.fields.items():
            existing = field.widget.attrs.get('class', '')
            if 'form-control' not in existing:
                field.widget.attrs['class'] = (existing + ' form-control').strip()

    def clean_nik(self):
        nik = self.cleaned_data.get('nik', '').strip()
        if User.objects.filter(nik=nik).exists():
            raise ValidationError('NIK sudah terdaftar.')
        return nik

    def clean_username(self):
        username = self.cleaned_data.get('username', '').strip()
        if not re.fullmatch(r'[\w.@+\-]{3,150}', username):
            raise ValidationError(
                'Username minimal 3 karakter, hanya huruf, angka, @ . + - _'
            )
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError('Username sudah digunakan.')
        return username

    def save(self, commit=True):
        user = super().save(commit=False)
        user.role = 'warga'  # Default role untuk registrasi mandiri
        if commit:
            user.save()
        return user


class TambahPenggunaForm(UserCreationForm):
    """Form untuk Kepala Desa menambah akun Operator atau Kepala Desa lain."""
    first_name = forms.CharField(max_length=100, validators=[validate_nama])
    last_name = forms.CharField(
        max_length=100, required=False, validators=[validate_nama_optional]
    )
    nik = forms.CharField(max_length=16, validators=[validate_nik])
    role = forms.ChoiceField(
        choices=[
            ('operator', 'Operator/Perangkat Desa'),
            ('kepala_desa', 'Kepala Desa'),
        ]
    )

    class Meta:
        model = User
        fields = [
            'username', 'first_name', 'last_name',
            'nik', 'role',
            'password1', 'password2',
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field_name, field in self.fields.items():
            existing = field.widget.attrs.get('class', '')
            if 'form-control' not in existing and 'form-select' not in existing:
                css_class = 'form-select' if field_name == 'role' else 'form-control'
                field.widget.attrs['class'] = (existing + ' ' + css_class).strip()

    def clean_nik(self):
        nik = self.cleaned_data.get('nik', '').strip()
        if User.objects.filter(nik=nik).exists():
            raise ValidationError('NIK sudah terdaftar.')
        return nik

    def clean_username(self):
        username = self.cleaned_data.get('username', '').strip()
        if not re.fullmatch(r'[\w.@+\-]{3,150}', username):
            raise ValidationError(
                'Username minimal 3 karakter, hanya huruf, angka, @ . + - _'
            )
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError('Username sudah digunakan.')
        return username

    def save(self, commit=True):
        user = super().save(commit=False)
        user.role = self.cleaned_data['role']
        if commit:
            user.save()
        return user
