# Servnix website

Statische, englische Landingpage (`index.html`) und Installationsseite (`install.html`).
Keine Build-Schritte, keine externen Skripte, Schriften oder Tracker.

**Veröffentlichen:** den Ordner `website/` auf einen beliebigen statischen Host legen
(z. B. GitHub Pages mit Quelle `/website`, nginx `root …/website;`).

**Regeln:** Screenshots sind echte Aufnahmen einer Testinstanz; Beispieldaten sind als
„Example data“ markiert. Keine Kundenlogos, Preise, Zertifikate oder erfundenen Zahlen.
Die Seite verlinkt **nie** auf eine private Dashboard-Adresse – jede Instanz ist
selbst gehostet und nur dort erreichbar, wo ihr Betreiber es erlaubt.
Bilder neu erzeugen: `docs/screenshots/` (siehe `docs/BRANDING.md`) nach `website/assets/` kopieren.
`test/website.test.js` prüft diese Regeln.
