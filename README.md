# RuangKita

Aplikasi daftar akun, login, profil, dan logout menggunakan Flask dan SQLite.

Jalankan:
docker compose up -d --build --wait

Buka http://localhost:8082

Tes:
docker run --rm --entrypoint python ruangkita-belajar:1.0.0 -m unittest discover -s tests -v

Hentikan:
docker compose down
