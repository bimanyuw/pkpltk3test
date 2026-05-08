from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """
    Custom User model dengan role-based access.
    CWE-272: Least Privilege Violation - setiap role hanya punya akses sesuai tugasnya.
    """
    ROLE_CHOICES = [
        ('warga', 'Warga'),
        ('operator', 'Operator/Perangkat Desa'),
        ('kepala_desa', 'Kepala Desa'),
    ]

    role = models.CharField(max_length=20, choices=ROLE_CHOICES, default='warga')
    nik = models.CharField(max_length=16, unique=True, null=True, blank=True)
    no_hp = models.CharField(max_length=15, blank=True)
    alamat = models.TextField(blank=True)

    def is_warga(self):
        return self.role == 'warga'

    def is_operator(self):
        return self.role == 'operator'

    def is_kepala_desa(self):
        return self.role == 'kepala_desa'

    def __str__(self):
        return f"{self.get_full_name()} ({self.get_role_display()})"

    class Meta:
        verbose_name = 'Pengguna'
        verbose_name_plural = 'Pengguna'
