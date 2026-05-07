from django.contrib import admin
from django.urls import path
from django.conf import settings
from django.conf.urls.static import static
from .views import blank_page, dashboard

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', dashboard, name='dashboard'),
    path('dashboard/', dashboard, name='dashboard'),
    path('kependudukan/', blank_page, name='kependudukan'),
    path('surat/', blank_page, name='surat'),
    path('pengaduan/', blank_page, name='pengaduan'),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
