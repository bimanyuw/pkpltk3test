"""
Seed data awal untuk development & demo.
Jalankan: python manage.py seed_data
"""
from datetime import date

from django.core.management.base import BaseCommand
from django.contrib.auth import get_user_model

from kependudukan.models import DataWarga
from surat.models import JenisSurat

User = get_user_model()


class Command(BaseCommand):
    help = 'Seed data awal aplikasi SIPDES (akun demo + data warga + jenis surat)'

    def handle(self, *args, **kwargs):
        self.stdout.write('Seeding data...')

        # ---- Akun Kepala Desa ----
        kades, _ = User.objects.get_or_create(username='kades')
        kades.set_password('Admin1234!')   # password ter-hash via set_password
        kades.first_name = 'Budi'
        kades.last_name = 'Santoso'
        kades.role = 'kepala_desa'
        kades.nik = '3201010101800001'
        kades.save()

        # ---- Akun Operator/Perangkat Desa ----
        operator, _ = User.objects.get_or_create(username='operator1')
        operator.set_password('Admin1234!')
        operator.first_name = 'Siti'
        operator.last_name = 'Rahayu'
        operator.role = 'operator'
        operator.nik = '3201010101850002'
        operator.save()

        # ---- Akun Warga ----
        warga_user, _ = User.objects.get_or_create(username='warga1')
        warga_user.set_password('Warga1234!')
        warga_user.first_name = 'Ahmad'
        warga_user.last_name = 'Fauzi'
        warga_user.role = 'warga'
        warga_user.nik = '3201010101900003'
        warga_user.save()

        # ---- Data Warga linked ke akun warga1 ----
        DataWarga.objects.get_or_create(
            nik='3201010101900003',
            defaults={
                'user': warga_user,
                'nama_lengkap': 'Ahmad Fauzi',
                'tempat_lahir': 'Bandung',
                'tanggal_lahir': date(1990, 5, 15),
                'jenis_kelamin': 'L',
                'agama': 'islam',
                'status_kawin': 'kawin',
                'pekerjaan': 'Wiraswasta',
                'alamat': 'Jl. Mawar No. 10',
                'rt': '001',
                'rw': '003',
                'updated_by': operator,
            },
        )

        # ---- Master Data Jenis Surat ----
        jenis_list = [
            'Surat Keterangan Domisili',
            'Surat Keterangan Tidak Mampu',
            'Surat Pengantar KTP',
            'Surat Keterangan Kelahiran',
            'Surat Keterangan Kematian',
            'Surat Keterangan Usaha',
        ]
        for nama in jenis_list:
            JenisSurat.objects.get_or_create(nama=nama)

        self.stdout.write(self.style.SUCCESS(
            '\nSeeding selesai!\n'
            '   Kepala Desa  -> username: kades       | password: Admin1234!\n'
            '   Operator     -> username: operator1   | password: Admin1234!\n'
            '   Warga        -> username: warga1      | password: Warga1234!\n'
        ))
