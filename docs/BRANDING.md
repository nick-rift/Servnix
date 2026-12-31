# Servnix – Branding

Eigene Identität für Servnix. Nichts davon ist von anderen Produkten übernommen.

## Idee

**Bildmarke „Sentinel Trace“:** ein **S** als Leiterbahn mit zwei Anschlusspunkten –
oben ein offener Eingang (Signale kommen herein), unten ein gefüllter Endpunkt
(geprüftes Ergebnis). Das steht für den Weg von Rohdaten über Regeln zu einer
nachvollziehbaren, manuell freigegebenen Entscheidung.

**Wortmarke:** „servnix“ in Kleinbuchstaben, Inter Display SemiBold, als Pfade
gespeichert (keine Schrift nötig, sieht überall gleich aus).

## Dateien (`public/brand/`)

| Datei | Zweck |
|---|---|
| `servnix-logo.svg` | Kombiniertes Logo für **dunkle** Flächen (Standard) |
| `servnix-logo-light.svg` | Kombiniertes Logo für **helle** Flächen |
| `servnix-logo-mono.svg` / `servnix-logo-mono-white.svg` | Einfarbig schwarz / weiß (Druck, Stempel, Overlays) |
| `servnix-mark.svg` / `-light` / `-mono` / `-mono-white` | Nur Bildmarke |
| `servnix-wordmark.svg` / `-light` / `-mono` | Nur Wortmarke |
| `favicon.svg`, `favicon-32.png` | Favicon (kräftigere Linie, lesbar ab 16 px) |
| `servnix-app-icon.svg`, `servnix-app-icon-512.png`, `servnix-app-icon-192.png`, `apple-touch-icon.png` | App-Icon (Kachel mit Navy-Verlauf) |
| `og-image.svg`, `og-image.png` | Social Preview / Open Graph, 1200 × 630 |

`assets/logo.svg` und `assets/logo-dark.svg` enthalten das App-Icon (für ältere Links).

## Farben

| Token | Wert | Verwendung |
|---|---|---|
| Navy | `#0B1220` | Hintergrund, App-Icon, Lochfüllung der Marke |
| Navy 2 | `#111C31` | Verlauf, Flächen |
| Cyan | `#22D3EE` | Bildmarke auf dunklem Grund, Akzente |
| Cyan tief | `#0E7490` | Bildmarke auf hellem Grund (Kontrast ≥ 4.5:1 auf Weiß) |
| Ink | `#E6EDF7` | Wortmarke auf dunklem Grund |
| Emerald | `#22E3A1` | **nur** für echte OK-Zustände im Dashboard, nie im Logo |
| Orange | `#FFB347` | Warnungen |
| Rot | `#FF4D6D` | nur echte kritische Zustände |

## Regeln

- **Schutzraum:** rund um das Logo mindestens die Höhe des Anschlusspunkts (≈ 1/8 der
  Logohöhe) frei lassen.
- **Mindestgröße:** kombiniertes Logo 96 px breit, Bildmarke 20 px, darunter das Favicon.
- Nicht verzerren, nicht drehen, keine Schatten/Glows, keine anderen Farben als oben, die
  Wortmarke nicht mit einer anderen Schrift nachsetzen.
- Auf Fotos oder unruhigen Flächen die Mono-Varianten verwenden.

## Verwendung

| Ort | Datei |
|---|---|
| Dashboard (Kopfzeile), Login-Seite, Fehlerseiten 404/500 | `servnix-logo.svg` |
| Favicon/App-Icon in Dashboard, Login, Fehlerseiten, Website | `favicon.svg`, `favicon-32.png`, `apple-touch-icon.png` |
| README DE/EN | `servnix-logo.svg` (dunkles Theme) / `servnix-logo-light.svg` (helles Theme) |
| Landingpage und Installationsseite (`website/`) | `servnix-logo.svg`, `og-image.png` |
| Social Preview (GitHub → Settings → Social preview) | `og-image.png` |

Copilot und KI-Provider sind Bereiche im Dashboard und nutzen dessen Kopfzeile.
Die Dateien unter `public/brand/` sind ohne Anmeldung abrufbar (nur `GET`, nur
`/brand/<name>.svg|png`), damit Login- und Fehlerseiten das Logo zeigen können.

## Neu erzeugen

```bash
# benötigt Python 3, fontTools und Inter Display (z. B. Paket fonts-inter)
python3 scripts/brand/generate.py            # schreibt nach public/brand/
cd public/brand
rsvg-convert -w 32 -h 32 favicon.svg -o favicon-32.png
rsvg-convert -w 180 -h 180 servnix-app-icon.svg -o apple-touch-icon.png
rsvg-convert -w 192 -h 192 servnix-app-icon.svg -o servnix-app-icon-192.png
rsvg-convert -w 512 -h 512 servnix-app-icon.svg -o servnix-app-icon-512.png
rsvg-convert -w 1200 -h 630 og-image.svg -o og-image.png
```

**Schrift-Lizenz:** Inter / Inter Display stehen unter der SIL Open Font License 1.1; die
Umwandlung der Buchstaben in Pfade für ein Logo ist erlaubt.
