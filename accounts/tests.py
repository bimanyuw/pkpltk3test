"""
Unit tests untuk modul accounts — membuktikan implementasi secure coding.

Mencakup test case:
- TC-01: Login dengan kredensial valid
- TC-02: Login gagal 5x → akun terkunci (django-axes)
- TC-03: Warga akses URL operator-only → 403 Forbidden
- TC-06: Submit form tanpa CSRF token → ditolak 403
- TC-08: Logout lalu back → session expired

Plus test tambahan:
- Pesan error generik (CWE-204 — User Enumeration)
- Logout via GET ditolak (CSRF protection — POST only)
- Password disimpan ter-hash, bukan plaintext (CWE-256/CWE-916)
- Validator allowlist menolak input berbahaya (CWE-20/CWE-79)
"""
from django.test import TestCase, Client, override_settings
from django.urls import reverse
from django.core.exceptions import ValidationError

from .models import User
from .validators import (
    validate_nik, validate_no_hp, validate_nama,
    validate_nama_optional, validate_no_script,
)


class AuthFlowTests(TestCase):
    """Test flow autentikasi & session management."""

    def setUp(self):
        self.client = Client()
        self.warga = User.objects.create_user(
            username='testwarga',
            password='Test1234!',
            role='warga',
            first_name='Test',
            last_name='Warga',
            nik='3201010101990099',
        )
        self.kades = User.objects.create_user(
            username='testkades',
            password='Test1234!',
            role='kepala_desa',
            first_name='Test',
            last_name='Kades',
            nik='3201010101990001',
        )

    # ---- TC-01 ----
    def test_login_dengan_kredensial_valid_redirect_ke_dashboard(self):
        response = self.client.post(reverse('login'), {
            'username': 'testwarga',
            'password': 'Test1234!',
        })
        self.assertEqual(response.status_code, 302)
        self.assertTrue('_auth_user_id' in self.client.session)

    def test_password_disimpan_ter_hash_bukan_plaintext(self):
        """CWE-256/CWE-916: Password tidak boleh tersimpan plaintext."""
        user = User.objects.get(username='testwarga')
        # Password yang tersimpan harus prefix algoritma hash, bukan plaintext
        self.assertNotEqual(user.password, 'Test1234!')
        self.assertTrue(
            user.password.startswith('pbkdf2_') or user.password.startswith('bcrypt')
        )
        # Tapi check_password tetap match
        self.assertTrue(user.check_password('Test1234!'))

    # ---- CWE-204: User Enumeration ----
    def test_login_pesan_error_generik_saat_username_salah(self):
        """Pesan error tidak boleh ungkap apakah user/password yang salah."""
        response = self.client.post(reverse('login'), {
            'username': 'usernameTidakAda',
            'password': 'Test1234!',
        })
        # Tidak boleh ada pesan spesifik
        self.assertNotContains(response, 'Password salah')
        self.assertNotContains(response, 'User tidak ditemukan')
        self.assertNotContains(response, 'Username tidak ada')

    def test_login_pesan_error_generik_saat_password_salah(self):
        response = self.client.post(reverse('login'), {
            'username': 'testwarga',
            'password': 'PasswordSalah!',
        })
        self.assertNotContains(response, 'Password salah')
        self.assertNotContains(response, 'User tidak ditemukan')

    # ---- TC-08: Session ----
    def test_logout_menghapus_session(self):
        self.client.force_login(self.warga)
        self.assertIn('_auth_user_id', self.client.session)

        response = self.client.post(reverse('logout'))
        self.assertEqual(response.status_code, 302)
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_logout_via_get_ditolak(self):
        """Logout hanya via POST untuk perlindungan CSRF."""
        self.client.force_login(self.warga)
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 405)  # Method Not Allowed

    def test_session_id_berubah_setelah_login(self):
        """CWE-384: Session fixation prevention via session.cycle_key()."""
        # Akses login page untuk dapat session awal
        self.client.get(reverse('login'))
        session_sebelum = self.client.session.session_key

        self.client.post(reverse('login'), {
            'username': 'testwarga',
            'password': 'Test1234!',
        })
        session_sesudah = self.client.session.session_key
        # Session key wajib berbeda setelah login
        self.assertNotEqual(session_sebelum, session_sesudah)


class LeastPrivilegeTests(TestCase):
    """CWE-272: Least Privilege Violation - role-based access control."""

    def setUp(self):
        self.client = Client()
        self.warga = User.objects.create_user(
            username='warga_lp', password='Test1234!', role='warga',
            nik='3201010101990010',
        )
        self.operator = User.objects.create_user(
            username='operator_lp', password='Test1234!', role='operator',
            nik='3201010101990011',
        )
        self.kades = User.objects.create_user(
            username='kades_lp', password='Test1234!', role='kepala_desa',
            nik='3201010101990012',
        )

    # ---- TC-03 ----
    def test_warga_tidak_bisa_akses_tambah_pengguna(self):
        # force_login skip axes backend - cocok untuk test authorization
        self.client.force_login(self.warga)
        response = self.client.get(reverse('tambah_pengguna'))
        self.assertEqual(response.status_code, 403)

    def test_operator_tidak_bisa_akses_tambah_pengguna(self):
        """Tambah pengguna hanya untuk Kepala Desa."""
        self.client.force_login(self.operator)
        response = self.client.get(reverse('tambah_pengguna'))
        self.assertEqual(response.status_code, 403)

    def test_kepala_desa_bisa_akses_tambah_pengguna(self):
        self.client.force_login(self.kades)
        response = self.client.get(reverse('tambah_pengguna'))
        self.assertEqual(response.status_code, 200)

    def test_user_tidak_login_redirect_ke_login(self):
        response = self.client.get(reverse('tambah_pengguna'))
        # @login_required → redirect ke LOGIN_URL
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)


@override_settings(
    AXES_FAILURE_LIMIT=5,
    AXES_COOLOFF_TIME=1,
    AXES_RESET_ON_SUCCESS=True,
)
class RateLimitingTests(TestCase):
    """CWE-307: Rate limiting via django-axes - lockout setelah 5x gagal."""

    def setUp(self):
        self.client = Client()
        User.objects.create_user(
            username='target_user', password='Benar1234!', role='warga',
            nik='3201010101990020',
        )

    # ---- TC-02 ----
    def test_lockout_setelah_5_kali_gagal_login(self):
        """Login gagal 5x berturut-turut → akun terkunci."""
        for i in range(5):
            self.client.post(reverse('login'), {
                'username': 'target_user',
                'password': 'salahsalah',
            })

        # Percobaan ke-6 (atau ke-5 kali gagal sudah cukup) → lockout 403
        response = self.client.post(reverse('login'), {
            'username': 'target_user',
            'password': 'salahsalah',
        })
        # django-axes memberi response 403 (lockout) atau 429 tergantung versi
        self.assertIn(response.status_code, [403, 429])


class CsrfProtectionTests(TestCase):
    """CWE-352: CSRF Protection."""

    def setUp(self):
        # enforce_csrf_checks=True agar CSRF benar-benar diverifikasi
        self.client = Client(enforce_csrf_checks=True)
        self.user = User.objects.create_user(
            username='csrf_user', password='Test1234!', role='warga',
            nik='3201010101990030',
        )

    # ---- TC-06 ----
    def test_login_post_tanpa_csrf_token_ditolak(self):
        response = self.client.post(reverse('login'), {
            'username': 'csrf_user',
            'password': 'Test1234!',
        })
        # Tanpa CSRF token, Django wajib menolak dengan 403
        self.assertEqual(response.status_code, 403)


class ValidatorTests(TestCase):
    """CWE-20: Improper Input Validation - allowlist di setiap validator."""

    def test_validate_nik_terima_16_digit(self):
        try:
            validate_nik('3201010101900003')
        except ValidationError:
            self.fail('NIK 16 digit valid harus lolos.')

    def test_validate_nik_tolak_kurang_dari_16(self):
        with self.assertRaises(ValidationError):
            validate_nik('123')

    def test_validate_nik_tolak_huruf(self):
        with self.assertRaises(ValidationError):
            validate_nik('320101010190000A')

    def test_validate_no_hp_terima_format_benar(self):
        try:
            validate_no_hp('081234567890')
        except ValidationError:
            self.fail('HP 081xxx valid harus lolos.')

    def test_validate_no_hp_tolak_tidak_diawali_08(self):
        with self.assertRaises(ValidationError):
            validate_no_hp('6281234567890')

    def test_validate_nama_terima_nama_normal(self):
        try:
            validate_nama('Ahmad Fauzi')
            validate_nama("Joseph O'Brien")
            validate_nama('Siti Aisyah-Rahayu')
        except ValidationError:
            self.fail('Nama valid harus lolos.')

    def test_validate_nama_tolak_script_tag(self):
        with self.assertRaises(ValidationError):
            validate_nama('<script>alert(1)</script>')

    def test_validate_nama_tolak_angka(self):
        with self.assertRaises(ValidationError):
            validate_nama('Ahmad123')

    def test_validate_nama_optional_terima_string_kosong(self):
        try:
            validate_nama_optional('')
            validate_nama_optional(None)
        except ValidationError:
            self.fail('validate_nama_optional harus lolos untuk nilai kosong.')

    # ---- TC-04 ----
    def test_validate_no_script_tolak_tag_script(self):
        with self.assertRaises(ValidationError):
            validate_no_script('<script>alert(1)</script>')

    def test_validate_no_script_tolak_javascript_uri(self):
        with self.assertRaises(ValidationError):
            validate_no_script('javascript:alert(1)')

    def test_validate_no_script_tolak_event_handler(self):
        with self.assertRaises(ValidationError):
            validate_no_script('<img src=x onerror=alert(1)>')

    def test_validate_no_script_terima_text_normal(self):
        try:
            validate_no_script('Saya tinggal di Jl. Mawar No. 10')
            validate_no_script('')  # boleh kosong
        except ValidationError:
            self.fail('Text normal harus lolos.')


class RegisterFlowTests(TestCase):
    """Test flow registrasi mandiri warga."""

    def test_register_warga_dengan_data_valid(self):
        response = self.client.post(reverse('register'), {
            'username': 'wargabaru',
            'first_name': 'Warga',
            'last_name': 'Baru',
            'nik': '3201010101990050',
            'no_hp': '081234567890',
            'alamat': 'Jl. Mawar No. 5',
            'password1': 'PasswordKuat123!',
            'password2': 'PasswordKuat123!',
        })
        # Jika berhasil → redirect ke login
        self.assertEqual(response.status_code, 302)
        # User tersimpan dengan role default 'warga'
        user = User.objects.get(username='wargabaru')
        self.assertEqual(user.role, 'warga')
        # Password ter-hash, bukan plaintext
        self.assertNotEqual(user.password, 'PasswordKuat123!')

    def test_register_dengan_last_name_kosong_diperbolehkan(self):
        """Bug fix: last_name kosong tidak boleh trigger validate_nama error."""
        response = self.client.post(reverse('register'), {
            'username': 'wargabaru2',
            'first_name': 'Warga',
            'last_name': '',  # kosong — ini yang sebelumnya bermasalah
            'nik': '3201010101990051',
            'no_hp': '081234567890',
            'alamat': 'Jl. Mawar No. 6',
            'password1': 'PasswordKuat123!',
            'password2': 'PasswordKuat123!',
        })
        # Harus berhasil register meski last_name kosong
        self.assertEqual(response.status_code, 302)
        self.assertTrue(User.objects.filter(username='wargabaru2').exists())

    def test_register_dengan_nik_duplikat_ditolak(self):
        User.objects.create_user(
            username='existing', password='Test1234!',
            role='warga', nik='3201010101990060',
        )
        response = self.client.post(reverse('register'), {
            'username': 'wargabaru3',
            'first_name': 'Warga',
            'last_name': 'Baru',
            'nik': '3201010101990060',  # NIK sudah ada
            'no_hp': '081234567890',
            'alamat': 'Jl. Mawar No. 7',
            'password1': 'PasswordKuat123!',
            'password2': 'PasswordKuat123!',
        })
        self.assertEqual(response.status_code, 200)  # form ditampilkan ulang
        self.assertContains(response, 'NIK sudah terdaftar')

    def test_register_nik_dengan_format_salah_ditolak(self):
        response = self.client.post(reverse('register'), {
            'username': 'wargabaru4',
            'first_name': 'Warga',
            'last_name': 'Baru',
            'nik': 'AAA123',  # bukan 16 digit angka
            'no_hp': '081234567890',
            'alamat': 'Jl. Mawar No. 8',
            'password1': 'PasswordKuat123!',
            'password2': 'PasswordKuat123!',
        })
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='wargabaru4').exists())
