from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    path('', include('kependudukan.urls')),
    path('surat/', include('surat.urls')),
    path('pengaduan/', include('pengaduan.urls')),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
