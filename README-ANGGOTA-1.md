# Anggota 1 - Project Lead

Branch disarankan:

```bash
feature/a1-project-lead-core
```

Isi folder ini adalah scope Anggota 1:

- `manage.py`
- `requirements.txt`
- `sipdes/`
- `templates/base.html`
- `templates/dashboard.html`
- `static/`

Tanggung jawab:

- Setup project Django.
- Konfigurasi `settings.py`: CSRF, session, password hashing, `django-axes`.
- Routing utama di `sipdes/urls.py`.
- Layout global `base.html`.
- Dashboard utama `dashboard.html`.

Catatan:

- Jangan commit `venv/`, `db.sqlite3`, `__pycache__/`, file `.pyc`, file `.log`, atau `.zip`.
- Jika branch ini akan di-merge ke project lengkap, pastikan anggota lain menambahkan app `accounts`, `kependudukan`, `surat`, dan `pengaduan`.
