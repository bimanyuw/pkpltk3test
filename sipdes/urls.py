from django.contrib import admin
from django.urls import path
from django.conf import settings
from django.conf.urls.static import static
from .views import blank_page, dashboard
from accounts.views import login_view, logout_view, register_view, tambah_pengguna_view

urlpatterns = [
    path('admin/', admin.site.urls),
    path('dashboard/', dashboard, name='dashboard'),
    path('kependudukan/', blank_page, name='kependudukan'),
    path('surat/', blank_page, name='surat'),
    path('pengaduan/', blank_page, name='pengaduan'),
    path('', login_view, name='login'),
    path('logout/', logout_view, name='logout'),
    path('register/', register_view, name='register'),
    path('tambah-pengguna/', tambah_pengguna_view, name='tambah_pengguna'),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
