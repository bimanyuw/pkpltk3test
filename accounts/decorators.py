"""
Role-based access control decorators.
CWE-272: Least Privilege Violation - tiap role hanya bisa akses endpoint sesuai tugasnya.
"""
from functools import wraps
from django.core.exceptions import PermissionDenied
from django.contrib.auth.decorators import login_required


def role_required(*roles):
    """Decorator: hanya user dengan role tertentu yang bisa akses view."""
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapper(request, *args, **kwargs):
            if request.user.role not in roles:
                raise PermissionDenied  # 403 Forbidden
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


def warga_required(view_func):
    return role_required('warga')(view_func)


def operator_required(view_func):
    """Operator & Kepala Desa boleh akses (kepala desa = superset operator)."""
    return role_required('operator', 'kepala_desa')(view_func)


def kepala_desa_required(view_func):
    return role_required('kepala_desa')(view_func)
