# KI-Kontoverbindungen

Servnix kann KI auf zwei getrennten Wegen verwenden:

1. **ChatGPT-Abo-Verbindung:** Für berechtigte ChatGPT-Konten kann die offizielle
   „Sign in with ChatGPT“-Verbindung verwendet werden. Dafür wird kein OpenAI-API-Key
   in Servnix eingegeben.
2. **API-Key oder lokaler Anbieter:** OpenAI, Anthropic, Google Gemini,
   OpenAI-kompatible Server (LM Studio/vLLM) und Ollama bleiben über die vorhandene
   API-Key- bzw. lokale Konfiguration verfügbar.

Ein normales ChatGPT-, Claude- oder Google-Konto ist nicht automatisch ein API-Zugang.
Die Abrechnung und die Nutzungsgrenzen der ChatGPT-App und der OpenAI-API sind getrennt.
Bei Claude und Gemini gilt das ebenfalls: Ein Verbraucher-Abo wird nicht erfunden oder
als API-Key ausgegeben. Servnix zeigt deshalb nur die offiziell unterstützten Wege an.

## ChatGPT-Abo verbinden

Voraussetzungen:

- Servnix läuft mit AUTH_MODE=session.
- Du bist als Administrator angemeldet und bestätigst die Änderung mit Passwort und
  gegebenenfalls MFA.
- Bei einem entfernten Server öffnest du das Dashboard über einen lokalen SSH-Tunnel.
  Der offizielle Rückweg verwendet absichtlich 127.0.0.1.

Beispiel für einen Server mit Dashboard-Port 3000:

~~~bash
ssh -N -L 3000:127.0.0.1:3000 nick@SERVER-IP
~~~

Danach im Browser auf dem eigenen Rechner http://127.0.0.1:3000 öffnen.

Im Dashboard:

1. **KI-Provider** öffnen.
2. Im Bereich **Kontoverbindungen** auf **Mit ChatGPT verbinden** klicken.
3. Auf der offiziellen OpenAI-Seite mit dem ChatGPT-Konto anmelden und die
   angezeigte Zustimmung erteilen.
4. Nach der Rückleitung im Dashboard ein Modell auswählen oder **Modelle abrufen**
   verwenden.
5. **Verbindung testen** ausführen. Erst ein erfolgreicher Test aktiviert KI-Analysen.

Servnix speichert weder dein Passwort noch Browser-Cookies. Der OAuth-Flow verwendet
PKCE, state, nonce, die Signaturprüfung des ID-Tokens und die ausdrücklich
angeforderte Berechtigung chatgpt.tokens.use.direct. Die Tokens bleiben auf dem
Server im Agent-Secret-Store. Das Dashboard erhält nur „verbunden“, Konto-E-Mail,
Gültigkeit und Berechtigungsnamen – niemals Access- oder Refresh-Tokens.

## Verbindung trennen

Im selben Bereich auf **ChatGPT trennen** klicken. Die OAuth-Tokens werden aus dem
Agent-Secret-Store entfernt. Ein eventuell vorhandener API-Key-Fallback bleibt dabei
erhalten; über **Provider entfernen** kann die komplette OpenAI-Konfiguration entfernt
werden.

## Andere Anbieter

Für jeden API-Anbieter gibt es im Dashboard eine Karte mit **API-Key konfigurieren**.
Der Button wählt den richtigen Provider im Formular aus; nach **Speichern** wird der Key
write-only an den Root-Agenten übergeben. Danach Modell-ID eintragen oder **Modelle
abrufen** wählen und schließlich **Verbindung testen**. Der Key wird nie zurück in die
Seite geschrieben.

- **OpenAI API:** Key über [platform.openai.com/api-keys](https://platform.openai.com/api-keys)
  erzeugen und im Dashboard unter „OpenAI API“ einfügen. Das ist getrennt von der ChatGPT-
  Abo-Verbindung.

- **Anthropic/Claude:** Das Claude-Abo kann nicht pauschal in einen Claude-API-Zugang
  umgewandelt werden. Über **Claude-Key öffnen** gelangst du zur offiziellen
  Anthropic-Key-Seite; danach den Key über „API-Key konfigurieren“ speichern. Dafür ist
  der offizielle Anthropic-API-Key oder ein lokaler/kompatibler Endpunkt nötig.
- **Google/Gemini:** Die Anmeldung mit einem Google-Konto erteilt nicht automatisch
  einen Gemini-API-Key. Klicke im Dashboard auf **Google AI Studio öffnen**, erstelle dort
  einen Key und gehe zurück auf **API-Key konfigurieren**. Servnix unterstützt den echten
  Provider `google-gemini` inklusive Modellliste und Verbindungstest. Dafür gelten die
  Zugangsdaten und Limits der Google-Gemini-API.
- **Ollama, LM Studio, vLLM:** Diese können lokal ohne Cloud-Abo betrieben werden.
  Die lokale Freigabe erfolgt ausschließlich über die Server-Umgebung; ein Dashboard-
  Benutzer kann sie nicht für einen entfernten oder internen Zielhost freischalten.

## Sicherheitsgrenzen

Die Kontoverbindung ändert nicht die Schutzlogik von Servnix. Der Copilot bleibt
read-only, führt keine Shell-, Firewall- oder Sperraktion aus und benötigt weiterhin
einen erfolgreichen Modelltest. Bei fehlender Verbindung, abgelaufenem Token,
Provider-Fehlern oder Limits fällt Servnix auf rules-only zurück.
