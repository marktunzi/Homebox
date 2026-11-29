# HomeBox Server

HomeBox bestaat uit twee Mac-apps (in de map `dist/`):

| App | Waar | Wat hij doet |
|---|---|---|
| **HomeBox Server.app** | op de Mac mini thuis | Bewaart alle bestanden en laat de Server ID, statistieken, accounts en activiteit zien |
| **HomeBox.app** | op elke Mac die synchroniseert | Houdt een map gelijk met de server |

## Zo begin je

1. Zet **HomeBox Server.app** op de Mac mini en open hem. De eerste keer klik je met
   de rechtermuisknop en kies je *Open*, want de app is niet door Apple ondertekend.
2. Kies **Choose a folder and start**: de map waarin HomeBox alles bewaart.
3. Zet *Open HomeBox Server when this Mac starts* aan en houd de Mac mini wakker.
4. Open **HomeBox.app** op je andere Mac. Thuis vindt hij de server vanzelf. Kies
   **Create an account**, kies een gebruikersnaam en wachtwoord, en typ de **setup code**
   uit de server-app. Alleen met die code kun je het eerste account (de eigenaar)
   maken. Anderen keur je goed in de server-app (of in HomeBox → Preferences).
5. Onderweg werkt alles op dezelfde manier. Op een nieuw apparaat buiten de deur
   typ je de **Server ID** (Copy Server ID in de server-app) en log je in.

## Waarom er geen poort open hoeft

- De server en de apps maken allebei alleen **uitgaande** verbindingen.
- Met hulp van een tussenstation vinden ze elkaars adres (vergelijkbaar met STUN).
  Daarna maken ze een **directe QUIC-verbinding door beide routers heen** (hole
  punching). Thuis gaat het verkeer rechtstreeks over je eigen netwerk.
- Lukt dat niet, bijvoorbeeld op sommige mobiele netwerken, dan loopt het verkeer via
  een **relay**. Die stuurt alleen versleutelde gegevens door en kan niets lezen.
  Nu worden de openbare relays van n0 (de makers van iroh) gebruikt; een eigen relay
  kan later.
- De **Server ID is de publieke sleutel van de server**. De app maakt alleen verbinding
  met de server die de bijbehorende geheime sleutel heeft. Niemand kan zich dus voor
  je server uitgeven. Alles is end-to-end versleuteld met TLS 1.3 binnen QUIC.
- Inloggen gaat met gebruikersnaam en wachtwoord (Argon2id; na 5 foute pogingen 15
  minuten op slot). Elk apparaat krijgt een eigen sleutel die in de sleutelhanger staat.

## Opnieuw bouwen

`./build-mac-apps.sh` maakt beide apps in `dist/`.

## Deellinks overal laten werken (zonder open poort)

Zet in HomeBox Server bij **Share links** de optie **Turn on public links** aan. De Mac
mini start dan zelf een uitgaande tunnel. Bezoekers komen alleen bij de
deellinkpagina's, nooit bij het inloggen of bij je bestanden.

- **Tailscale Funnel (aanrader).** Installeer de gratis Tailscale-app op de Mac mini
  en log in. Je krijgt een vast adres, bijvoorbeeld `https://mac-mini.tail1234.ts.net`.
  De versleuteling loopt helemaal door tot de Mac mini. Tailscale vraagt de eerste
  keer om Funnel één keer toe te staan; de server-app laat de link daarvoor zien.
- **Cloudflare-tunnel.** Die wordt gebruikt als `cloudflared` geïnstalleerd is en
  Tailscale niet. Je hebt geen account nodig, maar het adres verandert bij elke
  herstart, en Cloudflare kan het verkeer onderweg ontsleutelen.
