# PHP Version Inventory

Skrip untuk mencari banner PHP lewat Shodan dan menyimpan hasil inventaris hostname.

> **Peringatan:** Jangan asal pakai. Gunakan hanya untuk domain milik sendiri atau yang sudah mendapat izin tertulis. Skrip hanya menerima satu domain yang diisi di `AUTHORIZED_DOMAIN`; jangan masukkan domain milik pihak lain.

## Cara pakai lokal

1. Clone repo:

   ```bash
   git clone https://github.com/azizul987/php-version-inventory.git
   cd php-version-inventory
   ```

2. Buat virtual environment dan pasang library:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install shodan packaging
   ```

3. Buka `yoo.py`, lalu isi `AUTHORIZED_DOMAIN` dengan domain yang memang boleh kamu periksa. Biarkan kosong kalau belum ada izin.

4. Pasang API key Shodan di terminal:

   ```bash
   export SHODAN_API_KEY="API_KEY_KAMU"
   ```

5. Jalankan:

   ```bash
   python3 yoo.py
   ```

Skrip berhenti kalau `AUTHORIZED_DOMAIN` kosong atau formatnya tidak valid. Pencarian dan file hasil dipisah untuk domain tersebut.

## Hasil

Skrip menyimpan hasil lokal ke `hostnames.json`, `records.json`, `jumlah_versi.json`, dan `clean.json`. File hasil ini tidak dilacak Git karena bisa berisi hostname atau alamat IP.

Jangan unggah API key ke GitHub. Kalau key terlanjur terunggah, cabut dan buat key baru.
