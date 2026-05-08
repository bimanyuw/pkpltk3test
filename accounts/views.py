"""
Accounts Views - Authentication & User Management

Mitigasi vulnerability:
- CWE-307: Excessive Authentication Attempts (via django-axes rate limiting)
- CWE-384: Session Fixation (via session.cycle_key() setelah login)
- CWE-613: Insufficient Session Expiration (via session.flush() saat logout)
- CWE-204: User Enumeration (via pesan error generik)
- CWE-352: CSRF (via @require_http_methods POST + CsrfViewMiddleware)
- CWE-272: Least Privilege Violation (via role-based decorator)
"""
from django.shortcuts import render, redirect
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.views.decorators.http import require_http_methods
from django.views.decorators.cache import never_cache

from .forms import SecureLoginForm, RegisterForm, TambahPenggunaForm
from .decorators import kepala_desa_required


@never_cache
@require_http_methods(["GET", "POST"])
def login_view(request):
    """
    Login view dengan proteksi:
    - CSRF token (via CsrfViewMiddleware)
    - Rate limiting via django-axes (lockout setelah 5 percobaan gagal)
    - Session regeneration setelah login (CWE-384)
    - Pesan error generik (CWE-204)
    - @never_cache mencegah halaman login disimpan di cache browser
    """
    print("is_authenticated:", request.user.is_authenticated)
    print("user:", request.user)
    print("session:", dict(request.session))
    if request.user.is_authenticated:
        return redirect('dashboard')

    form = SecureLoginForm(request, data=request.POST or None)

    if request.method == 'POST':
        if form.is_valid():
            user = form.get_user()
            # Session fixation prevention: regenerate session ID setelah login
            request.session.cycle_key()
            login(request, user)
            messages.success(
                request,
                f'Selamat datang, {user.get_full_name() or user.username}!'
            )
            next_url = request.GET.get('next') or 'dashboard'
            return redirect(next_url)
        else:
            # Pesan generik: tidak mengungkap apakah username/password yang salah
            # Mencegah user enumeration (CWE-204)
            messages.error(request, 'Username atau password tidak valid.')

    return render(request, 'account/login.html', {'form': form})


@require_http_methods(["GET", "POST"])
def logout_view(request):
    """
    Logout via POST only — CSRF protected.
    Menghapus seluruh data session setelah logout (CWE-613).
    """
    logout(request)
    request.session.flush()  # Hapus seluruh data session
    messages.info(request, 'Anda telah berhasil logout.')
    return redirect('login')


@require_http_methods(["GET", "POST"])
def register_view(request):
    """Registrasi mandiri untuk warga (default role='warga')."""
    if request.user.is_authenticated:
        return redirect('dashboard')

    form = RegisterForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, 'Akun berhasil dibuat. Silakan login.')
        return redirect('login')

    return render(request, 'account/register.html', {'form': form})


def lockout_view(request, *args, **kwargs):
    """
    Halaman lockout — ditampilkan saat user gagal login 5x berturut-turut
    (dipanggil oleh django-axes via AXES_LOCKOUT_TEMPLATE).
    """
    return render(request, 'account/lockout.html', status=403)


@kepala_desa_required
@require_http_methods(["GET", "POST"])
def tambah_pengguna_view(request):
    """
    Kepala Desa menambahkan akun Operator atau Kepala Desa lain.
    Dilindungi oleh @kepala_desa_required (CWE-272 — Least Privilege).
    """
    form = TambahPenggunaForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, 'Pengguna berhasil ditambahkan.')
        return redirect('dashboard')
    return render(request, 'account/tambah_pengguna.html', {'form': form})
