import json, os, time

from scope import is_in_scope, normalize_domain, scoped_query

# Isi hanya dengan domain yang kamu miliki atau mendapat izin tertulis.
AUTHORIZED_DOMAIN = ''
try:
    AUTHORIZED_DOMAIN = normalize_domain(AUTHORIZED_DOMAIN)
except ValueError as e:
    raise SystemExit(str(e))

import shodan
from packaging.version import Version

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

# ---------------- PENGATURAN ----------------
MAX_SEARCH = 999999
JEDA       = 1

FILE_VERSI  = 'php_versions.json'
FILE_HOST   = f'hostnames_{AUTHORIZED_DOMAIN}.json'
FILE_RECORD = f'records_{AUTHORIZED_DOMAIN}.json'
FILE_DONE   = f'versi_selesai_{AUTHORIZED_DOMAIN}.json'
FILE_COUNT  = f'jumlah_versi_{AUTHORIZED_DOMAIN}.json'
FILE_CLEAN  = f'clean_{AUTHORIZED_DOMAIN}.json'

# Tabel acuan: CVE-2026-109618 / CVE-2026-109619 (per Okt 2026, cek ulang kalau ada update)
TABEL_BRANCH = {
    (8, 5): {'status': 'Supported (Active)',        'fixed': '8.5.12', 'catatan': 'Emergency security release published'},
    (8, 4): {'status': 'Supported (Active)',        'fixed': '8.4.27', 'catatan': 'Emergency security release published'},
    (8, 3): {'status': 'Supported (Active)',        'fixed': '8.3.36', 'catatan': 'Emergency security release published'},
    (8, 2): {'status': 'Supported (Security Only)', 'fixed': '8.2.35', 'catatan': 'Emergency security release published'},
    (8, 1): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'Set session.upload_progress.enabled = Off atau pakai ELS/distro backport'},
    (8, 0): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'Dukungan resmi berakhir; mitigasi konfigurasi wajib'},
    (7, 4): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'ext/session rentan; mitigasi mendesak atau upgrade'},
    (7, 3): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'ext/session rentan; mitigasi mendesak atau upgrade'},
    (7, 2): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'ext/session rentan; mitigasi mendesak atau upgrade'},
    (7, 1): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'ext/session rentan; mitigasi mendesak atau upgrade'},
    (7, 0): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'ext/session rentan; mitigasi mendesak atau upgrade'},
    (5, 4): {'status': 'End of Life (EOL)',          'fixed': None,     'catatan': 'Isolasi host atau nonaktifkan upload progress'},
}
# --------------------------------------------


def muat(nama, default):
    if os.path.exists(nama):
        with open(nama) as f:
            return json.load(f)
    return default


def simpan(nama, data):
    with open(nama, 'w') as f:
        json.dump(data, f, indent=2)


def panggil_aman(fungsi, *args, **kwargs):
    for percobaan in range(5):
        try:
            return fungsi(*args, **kwargs)
        except shodan.APIError as e:
            if 'rate limit' in str(e).lower():
                tunggu = 2 ** percobaan
                print(f'  Kena rate limit, tunggu {tunggu} detik...')
                time.sleep(tunggu)
                continue
            raise
    raise RuntimeError('Gagal setelah beberapa percobaan karena rate limit terus-menerus')


def query_php(v):
    return scoped_query(f'"X-Powered-By: PHP/{v}"', AUTHORIZED_DOMAIN)


def klasifikasi(versi_str):
    try:
        v = Version(versi_str)
    except Exception:
        return {'status': 'versi_tidak_terbaca', 'fixed': None, 'catatan': '', 'kategori': 'tidak_jelas'}

    cabang = (v.release[0], v.release[1]) if len(v.release) >= 2 else None
    info = TABEL_BRANCH.get(cabang)

    if info is None:
        return {'status': 'cabang_tidak_dikenali', 'fixed': None, 'catatan': '', 'kategori': 'tidak_jelas'}

    if info['fixed'] is None:
        kategori = 'EOL_status_patch_tidak_pasti'
    else:
        kategori = 'kemungkinan_rentan' if v < Version(info['fixed']) else 'sudah_di_atas_patch'

    return {
        'status': info['status'],
        'fixed': info['fixed'],
        'catatan': info['catatan'],
        'kategori': kategori,
    }


with open(FILE_VERSI) as f:
    daftar_versi = json.load(f)["php_versions"]

semua_host = {h for h in muat(FILE_HOST, []) if is_in_scope(h, AUTHORIZED_DOMAIN)}
records    = muat(FILE_RECORD, [])
selesai    = set(muat(FILE_DONE, []))
jumlah     = muat(FILE_COUNT, {})

# ---------- TAHAP 1: hitung host per versi (tidak memakai credits) ----------
belum_dihitung = [v for v in daftar_versi if v not in jumlah]
print(f'Tahap 1: menghitung {len(belum_dihitung)} versi...')

for v in belum_dihitung:
    try:
        jumlah[v] = panggil_aman(api.count, query_php(v))['total']
    except shodan.APIError as e:
        print(f'  count gagal {v}: {e}')
        time.sleep(JEDA)
        continue
    print(f'  {v}: {jumlah[v]}')
    simpan(FILE_COUNT, jumlah)
    time.sleep(JEDA)

# ---------- TAHAP 2: search versi yang punya hasil ----------
target = [(v, n) for v, n in jumlah.items() if n > 0 and v not in selesai]
target.sort(key=lambda x: -x[1])
print(f'\nTahap 2: {len(target)} versi punya hasil dan belum dicari')

dipakai = 0
for v, n in target:
    if dipakai >= MAX_SEARCH:
        print(f'Batas MAX_SEARCH ({MAX_SEARCH}) tercapai, berhenti.')
        break

    try:
        hasil = panggil_aman(api.search, query_php(v))
    except shodan.APIError as e:
        print(f'Gagal {v}: {e}')
        continue
    dipakai += 1

    baru = 0
    for r in hasil['matches']:
        for h in r.get('hostnames', []):
            h = h.lower().rstrip('.')
            if not is_in_scope(h, AUTHORIZED_DOMAIN):
                continue
            if h not in semua_host:
                semua_host.add(h)
                baru += 1
                info = klasifikasi(v)
                records.append({
                    'hostname': h,
                    'ip': r.get('ip_str'),
                    'port': r.get('port'),
                    'versi_php': v,
                    'status_branch': info['status'],
                    'fixed_version': info['fixed'],
                    'kategori': info['kategori'],
                    'catatan': info['catatan'],
                    'timestamp_shodan': r.get('timestamp'),
                })

    selesai.add(v)
    simpan(FILE_HOST, sorted(semua_host))
    simpan(FILE_RECORD, records)
    simpan(FILE_DONE, sorted(selesai))
    print(f'{v}: total {n} host, +{baru} hostname baru')
    time.sleep(JEDA)

# ---------- TAHAP 3: ringkas ke clean.json ----------
ringkasan = {}
for rec in records:
    k = rec['kategori']
    ringkasan[k] = ringkasan.get(k, 0) + 1

clean = {
    'catatan_umum': (
        'Klasifikasi dibuat dari banner HTTP (X-Powered-By), BUKAN konfirmasi patch aktual. '
        'Distro Linux atau LTS vendor sering membackport patch tanpa mengubah nomor versi, '
        'dan host bisa saja sudah berganti teknologi/CMS/versi sejak terakhir dipindai Shodan '
        '(lihat timestamp_shodan). Gunakan sebagai indikasi awal, bukan vonis final.'
    ),
    'tabel_acuan': {f'{k[0]}.{k[1]}': v for k, v in TABEL_BRANCH.items()},
    'total_host': len(records),
    'ringkasan_per_kategori': ringkasan,
    'detail': records,
}
simpan(FILE_CLEAN, clean)

print(f'\nSelesai. {len(records)} host -> clean.json')
print('Ringkasan:', ringkasan)
