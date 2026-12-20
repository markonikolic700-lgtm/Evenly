# Evenly: dijeljenje troškova s drugarima

Samostalna aplikacija, ne zavisi od Claudea. Ima svoj server i svoju bazu (Postgres).
Drugari dobiju link (npr. preko WhatsAppa), naprave nalog s imenom i lozinkom i dodaju aplikaciju na početni ekran telefona.

## Šta radi
- Grupe i prijatelji, troškovi, podjela (ravnomjerno, tačno, procenti, udjeli).
- Valuta se bira kod svakog troška i uplate (zadana valuta grupe, npr. BAM). Stanja se vode odvojeno po valuti.
- Svi članovi grupe mogu dodavati i uređivati troškove i uplate. Promjene se vide uživo (osvježava se svakih 5 sekundi).
- Poziv u grupu: dugme „Pozovi drugare“ u grupi daje link, s dugmetom za WhatsApp.
- Instalira se na telefon kao aplikacija (PWA).

## Postavljanje na internet (besplatno, oko 20 minuta)

Treba ti: GitHub nalog, Neon nalog (baza) i Render nalog (server). Sva tri imaju besplatan paket.

### 1. Baza (Neon)
1. Otvori neon.tech i napravi nalog.
2. Napravi novi projekat (npr. „evenly“).
3. Kopiraj **connection string** (počinje sa `postgresql://`). To je tvoj `DATABASE_URL`.

### 2. Kod na GitHub
1. Na github.com napravi novi **privatni** repozitorij „evenly“.
2. Klikni „uploading an existing file“ i prevuci sve iz ovog foldera (server.js, package.json, package-lock.json, render.yaml, README.md, folder public). Ne treba folder node_modules.
3. Potvrdi (Commit).

### 3. Server (Render)
1. Otvori render.com i prijavi se preko GitHuba.
2. New, pa **Web Service**, izaberi repozitorij „evenly“.
3. Podešavanja: Build Command `npm install`, Start Command `npm start`, Instance Type **Free**.
4. U Environment dodaj varijablu `DATABASE_URL` s vrijednošću iz Neona.
5. Deploy. Kad završi, dobiješ adresu tipa `https://evenly-xxxx.onrender.com`.

### 4. Korištenje
1. Otvori adresu, „Novi nalog“, upiši ime i lozinku.
2. Napravi grupu, dodaj troškove.
3. U grupi dodirni „Pozovi drugare“, pošalji link na WhatsApp.
4. Drugar otvori link, napravi nalog i odmah je u grupi.

### 5. Instalacija na telefon
- Android (Chrome): meni ⋮, pa „Instaliraj aplikaciju“.
- iPhone (Safari): dugme za dijeljenje, pa „Dodaj na početni zaslon“.

## Dobro je znati
- Besplatan Render „zaspi“ kad se nekoliko minuta ne koristi. Prvo otvaranje tada traje oko minutu. Podaci se ne gube, jer su u Neonu.
- Nema vraćanja zaboravljene lozinke. Ko zaboravi lozinku, mora napraviti nalog s drugim imenom, pa ga dodati u grupu preko linka.
- Svako ko ima link za poziv može ući u grupu. Link šalji samo ljudima kojima vjeruješ.
- Ime za prijavu mora biti jedinstveno. Ako je zauzeto, dodaj prezime.
- Brojevi se čuvaju u najmanjoj jedinici valute (feninzi, centi), pa nema grešaka zaokruživanja.

## Pokretanje na računaru (za testiranje)
```
npm install
DATABASE_URL=postgres://korisnik@localhost:5432/evenly npm start
```
Otvori http://localhost:3000
