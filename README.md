# BugScope — Project CLI

CLI **bug hunting** untuk memeriksa keamanan web **milikmu sendiri** — semua kategori
web, dibangun
bertahap per modul. Bukan sekadar passive scanner: modul aktif (injection, authz,
API, auth) dirancang masuk di Phase 2–3 dengan test-account, sesuai metodologinya.

> ⚠️ Hanya gunakan pada sistem yang kamu miliki atau punya izin tertulis untuk
> dites. Gunakan hanya pada target milikmu sendiri.

## Status: semua modul jalan (25 modul — Phase 1, 2, dan 3 selesai)

| Phase | Isi | Status |
|---|---|---|
| **1 — Aman/pasif** | `recon` (fingerprint + surface mapping + sensitive paths), `config` (security headers, cookie flags, CORS), `tls` (cert expiry/self-signed/protocol), `waf` (fingerprint pasif) | ✅ Implemented |
| **2 — Aktif, batch 1** | `open_redirect` (canary host), `graphql` (introspection + batching, read-only), `xss` (canary refleksi inert), `sqli` (error-based + boolean differential, tanpa ekstraksi), `ssti` (canary aritmetika), `parameter_pollution` (marker ganda) — semua berbasis parameter/form hasil `recon`, non-destructive, dibatasi jumlah target, dan wajib flag `--active` | ✅ Implemented |
| **2 — Aktif, batch 2** | `ssrf` (hanya callback listener milik operator, tanpa probe internal/metadata), `xxe` (canary internal/external entity, tanpa baca file), `csrf` (audit token form POST + replay token-removal bila ada sesi test), `jwt` (decode audit pasif: alg=none, header kunci, exp, klaim sensitif — token tidak dikirim/disimpen), `oauth` (discovery OIDC + probe `redirect_uri` canary bila `--oauth-client-id` diberikan) | ✅ Implemented |
| **2 — Aktif, batch 3 (test-account)** | `idor`/BOLA (replay URL objek A sebagai B), `api_security` (akses tanpa auth, excessive data, verb tampering di endpoint pilihan, mass-assignment di endpoint profil test sendiri), `file_upload` (canary benign/double-extension/traversal-filename — tidak pernah fetch/execute hasil upload) | ✅ Implemented — **semua kategori Phase 2 selesai** |
| **3 — Advanced** | `rce` (timing canary sleep, terkonfirmasi ulang), `deserialization` (fingerprint format serialisasi pasif, tanpa payload), `race_condition` (parallel ke endpoint single-use pilihan operator, maks 10), `request_smuggling` (indikator arsitektur pasif — probe desync disengaja tidak dikirim ke production), `business_logic` (inventaris surface logika untuk pengujian workflow manual), `api_abuse` (probe pagination terbatas di URL pilihan operator), `crypto` (indikator algoritma/digest lemah pasif) | ✅ Implemented — **semua modul selesai** |

Daftar lengkap + referensi internal tiap modul:

```bash
PYTHONPATH=src python3 -m bugscope --list-modules
```

## Install per Platform

Prasyarat di semua platform: **Python ≥ 3.10** (cek dengan `python3 --version`).
BugScope tidak punya dependensi eksternal (murni stdlib), jadi tidak ada
paket yang perlu diunduh pip selain dirinya sendiri. Ada dua cara jalan:

- **Tanpa install** — langsung dari folder repo: `PYTHONPATH=src python3 -m bugscope ...`
- **Install sebagai perintah `bugscope`** — `pip install .` lalu ketik `bugscope ...`

### Termux (Android)

```bash
pkg update && pkg install -y python git

git clone https://github.com/rzzroza/bugscope.git
cd bugscope

# Cara 1: tanpa install, langsung jalan
PYTHONPATH=src python3 -m bugscope --list-modules

# Cara 2: install sebagai perintah `bugscope` (boleh langsung di Termux)
pip install .
bugscope https://web-kamu.example --active --modules recon,config,xss
```

Catatan Termux:

- Clone ke folder home Termux (`cd bugscope` dari `$HOME`), **jangan** ke
  `/sdcard` atau `~/storage/shared` — shared storage lambat dan script di
  sana sering kena masalah izin eksekusi.
- Scan panjang: opsional `pkg install termux-api` (butuh aplikasi
  Termux:API), lalu `termux-wake-lock` agar CPU tidak tidur di tengah scan,
  dan `termux-wake-unlock` setelah selesai.
- Update: `git pull` (lalu `pip install .` lagi bila pakai Cara 2).

### Ubuntu (22.04 / 24.04)

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git

git clone https://github.com/rzzroza/bugscope.git
cd bugscope

# Cara 1: tanpa install
PYTHONPATH=src python3 -m bugscope --list-modules

# Cara 2: install di virtualenv (disarankan — Ubuntu 23.04+ menolak
# pip install langsung ke Python sistem / externally-managed)
python3 -m venv .venv
source .venv/bin/activate
pip install .
bugscope https://web-kamu.example --active --modules recon,config,xss
```

Catatan Ubuntu:

- `deactivate` untuk keluar dari venv, `source .venv/bin/activate` untuk masuk lagi.
- Alternatif tanpa venv: `sudo apt install -y pipx && pipx install .`
  (perintah `bugscope` masuk ke `~/.local/bin`).
- Ubuntu 20.04 membawa Python 3.8 — terlalu tua untuk BugScope; pakai
  22.04+ atau install Python ≥3.10 dari PPA deadsnakes.
- Update: `git pull && pip install .` (di dalam venv yang aktif).

### Linux Umum (Debian, Fedora, Arch, dll.)

Langkahnya sama di semua distro; yang beda hanya cara install Python/git:

```bash
# Debian / Ubuntu:  sudo apt install -y python3 python3-venv git
# Fedora:           sudo dnf install -y python3 git
# Arch / Manjaro:   sudo pacman -S python git

python3 --version   # harus >= 3.10

git clone https://github.com/rzzroza/bugscope.git
cd bugscope

python3 -m venv .venv
source .venv/bin/activate
pip install .
bugscope https://web-kamu.example
```

Tanpa venv/install juga bisa di distro apa pun yang Python ≥3.10-nya jalan:

```bash
PYTHONPATH=src python3 -m bugscope https://web-kamu.example --active --modules recon,xss,sqli
```

Kalau setelah install perintah `bugscope` tidak ditemukan, kemungkinan
`~/.local/bin` belum masuk `PATH` — tambahkan `export PATH="$HOME/.local/bin:$PATH"`
ke `~/.bashrc`, atau panggil lewat `python3 -m bugscope`.

### Troubleshooting

| Gejala | Sebab & perbaikan |
|---|---|
| `python3: command not found` | Python belum terinstall — lihat perintah install di atas sesuai platform |
| `No module named bugscope` | Belum `cd` ke folder repo, atau belum pakai `PYTHONPATH=src` / belum `pip install .` |
| `externally-managed-environment` (pip Ubuntu) | Jangan `sudo pip install` — pakai venv (Cara 2 di atas) atau `pipx` |
| Versi Python < 3.10 | Upgrade Python dulu (Ubuntu 20.04: pakai 22.04+ / deadsnakes) |
| `Permission denied` saat menjalankan script (Termux) | Pindahkan folder dari `/sdcard` ke home Termux |

## Pakai

Tidak butuh install apa pun (Python ≥3.10, stdlib only). Contoh di bawah
mengasumsikan kamu sudah berada di folder hasil clone (`cd bugscope`):

```bash
cd bugscope

# lihat semua modul
PYTHONPATH=src python3 -m bugscope --list-modules

# scan web milikmu sendiri — default hanya modul Phase 1 (pasif)
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \

# pilih modul + simpan laporan JSON & Markdown
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --modules recon,config,tls,waf \
    --output-json report.json --output-md report.md

# aktifkan modul Phase 2 (canary probes ke parameter hasil recon)
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --active \
    --modules recon,config,xss,sqli,ssti,open_redirect,parameter_pollution,graphql \
    --output-json report.json --output-md report.md

# batch 3: IDOR/API/upload dengan dua test-account disposable (A/B)
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --active \
    --modules idor,api_security,file_upload \
    --test-header-a "Cookie: session=<test-A>" \
    --test-header-b "Cookie: session=<test-B>" \
    --idor-url "https://web-kamu.example/api/objects/123" \
    --api-url "https://web-kamu.example/api/data" \
    --api-me-url "https://web-kamu.example/api/me" \
    --upload-url "https://web-kamu.example/upload" \
    --output-json report.json --output-md report.md

# Phase 3: race hanya ke endpoint single-use pilihanmu sendiri
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --active \
    --modules rce,deserialization,race_condition,request_smuggling,business_logic,api_abuse,crypto \
    --race-url "https://web-kamu.example/api/claim" --race-json '{"coupon":"TEST1"}' --race-count 5 \
    --api-url "https://web-kamu.example/api/list" \
    --output-json report.json --output-md report.md

# batch 2: SSRF/XXE/CSRF/JWT/OAuth (flag khusus di bawah)
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --active \
    --modules ssrf,xxe,csrf,jwt,oauth \
    --ssrf-callback-url "https://callback-milikmu.example" \
    --jwt-token "<token-test-account>" \
    --oauth-client-id "<client-id-aplikasimu>" \
    --output-json report.json --output-md report.md

# pakai sesi test-account (cookie/header) bila perlu
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --header "Cookie: session=<test-account>"

# crawl terautentikasi (sesi A dipakai recon; tanpa --header terpisah, A jadi sesi default)
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --test-header-a "Cookie: session=<test-A>" --max-pages 25

# fuzz body JSON API + jeda antar-request (rate limiting)
PYTHONPATH=src python3 -m bugscope https://web-kamu.example \
    --active --modules xss,sqli,ssti,rce \
    --json-body 'https://web-kamu.example/api/search|{"q":"test","page":1}' \
    --delay 0.5
```

Kalau sudah mau install sebagai perintah `bugscope`:

```bash
pip install .
bugscope https://web-kamu.example
```

## Output

- **Terminal**: ringkasan per severity + daftar finding.
- **JSON** (`--output-json`): untuk tooling/tracking eksternal, evidence
  ter-redaksi (cookie/token tidak pernah ditulis utuh).
- **Markdown** (`--output-md`): laporan per finding mengikuti
  template laporan terstruktur — severity, URL terdampak, CWE/OWASP, evidence,
  remediation, catatan retest.

## Struktur

```
bugscope/
├── pyproject.toml
├── README.md
├── src/bugscope/
│   ├── cli.py            # argparse CLI, guard + --active
│   ├── http_client.py    # HTTP client stdlib (urllib, bisa tanpa follow redirect)
│   ├── models.py         # Finding, HttpResponse, ScanContext
│   ├── report.py         # JSON + Markdown reporter (redaksi evidence)
│   └── modules/          # satu modul per kategori pemeriksaan
│       ├── __init__.py   # registry MODULES (+ passive/active/implements sets)
│       ├── base.py
│       ├── _fuzz.py      # surface -> ParamTarget -> baseline/probe (Phase 2 bersama)
│       ├── _canary.py    # loopback callback listener (SSRF/XXE)
│       ├── _auth.py      # request sebagai A/B/unauth/default (isolasi sesi)
│       ├── recon.py  config.py  tls.py  waf.py     ← Phase 1 (jalan)
│       ├── open_redirect.py graphql.py xss.py      ← Phase 2 batch 1 (jalan)
│       ├── sqli.py ssti.py parameter_pollution.py  ← Phase 2 batch 1 (jalan)
│       ├── ssrf.py xxe.py csrf.py jwt.py oauth.py  ← Phase 2 batch 2 (jalan)
│       ├── idor.py api_security.py file_upload.py  ← Phase 2 batch 3 (jalan)
│       └── rce.py deserialization.py race_condition.py ...  ← Phase 3 (jalan)
└── tests/test_bugscope.py  # unit helper + integration vs server sandbox 127.0.0.1
```

## Test

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Roadmap bertahap (sesuai pilihan: semua kategori, bertahap)

1. **Phase 2 batch 1 — injection & surface aktif**: ✅ `open_redirect`, `graphql`,
   `xss` (canary reflection), `sqli` (error/boolean differential), `ssti`,
   `parameter_pollution` — berbasis infrastruktur `_fuzz.py`.
2. **Phase 2 batch 2 — SSRF/XXE/CSRF/JWT/OAuth**: ✅ selesai (lihat tabel status).
3. **Phase 2 batch 3 — authz/API/upload**: ✅ `idor`/BOLA, `api_security`,
   `file_upload` dengan dua test-account disposable (`--test-header-a/b`).
   **Semua kategori Phase 2 selesai.**
4. **Phase 3 — advanced**: ✅ selesai — `rce` timing canary, `deserialization`
   fingerprint pasif, `race_condition` (endpoint pilihan operator),
   `request_smuggling` (indikator arsitektur pasif; uji desync aktif hanya manual
   di staging), `business_logic` (inventaris), `api_abuse` (pagination terbatas),
   `crypto` (indikator pasif). **Semua 25 modul implemented.**

Setiap modul baru mengikuti pola yang sama: subclass `BaseModule`, temuan sebagai
`Finding` (severity + evidence ter-redaksi + remediation + retest), lalu daftarkan
di `modules/__init__.py`.

Catatan: flag lama `--confirm-authorized` masih diterima sebagai no-op agar command line lama tetap jalan.
