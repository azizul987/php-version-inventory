import json

# (major, minor, jumlah_patch) -- sesuaikan angka patch terakhir per cabang
cabang = {
    (8, 5): 12,
    (8, 4): 27,
    (8, 3): 36,
    (8, 2): 35,
    (8, 1): 33,
    (8, 0): 30,
    (7, 4): 33,
    (7, 3): 33,
    (7, 2): 34,
    (7, 1): 33,
    (7, 0): 33,
    (5, 4): 45,
}

versi = []
for (major, minor), patch_terakhir in cabang.items():
    for patch in range(0, patch_terakhir + 1):
        versi.append(f'{major}.{minor}.{patch}')

with open('php_versions.json', 'w') as f:
    json.dump({'php_versions': versi}, f, indent=2)

print(len(versi), 'versi ditulis')
