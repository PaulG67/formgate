# FormGate

FormGate steht zwischen Zoraxy und Anwendungen, die kein Pocket ID können.

- **Nur Schutz:** die Anwendung hat kein Login. FormGate lässt nur Personen durch, die bei Pocket ID angemeldet sind.
- **Formular-Login:** die Anwendung hat Benutzer und Passwort. FormGate holt die Zugangsdaten aus einem verschlüsselten Tresor, füllt das Formular aus und merkt sich die Sitzung. Das Passwort liegt nicht im Browser.

Pocket ID bleibt der Login für Personen. Der Tresor ist eine eigene Sache: ein Schlüssel in `vault.key`, die Daten in `formgate.db`. Eine Sicherung braucht beide Dateien.

Image: `ghcr.io/paulg67/formgate:latest`

Version in der Oberfläche: **1.0.17**

## Unraid

### 1. Vorlage installieren

Im Unraid-Terminal:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/PaulG67/formgate/main/unraid/install-template.sh)
```

### 2. Container anlegen

1. **Docker → Container hinzufügen**
2. Vorlage **formgate**
3. Appdata auf `/mnt/user/appdata/formgate` lassen
4. **Apply**

Die Oberfläche ist zuerst `http://UNRAID-IP:8795`. Richte sie ein und benutze danach nur noch die HTTPS-Adresse über Zoraxy.

Falls Unraid das Image nicht zieht: [Package formgate](https://github.com/PaulG67/formgate/pkgs/container/formgate) → **Package settings → Change visibility → Public**.

### 3. Update erzwingen

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/PaulG67/formgate/main/unraid/install-template.sh)
```

Dann **Docker → formgate → Force Update**.

Wenn die Vorlage neue Felder hat: zusätzlich **Edit → Apply**. Der Pfad **Unraid-Vorlagen** zeigt auf `/boot/config/plugins/dockerMan/templates-user` und ist nur zum Lesen. In der Oberfläche steht die Version oben neben dem Namen. Nach diesem Stand muss dort **1.0.17** stehen.

## Pocket ID

Eine vertrauliche Anwendung anlegen. Callbacks, jeweils genau so:

- `https://formgate.example.com/_formgate/callback`
- für jede Anwendung `https://dateien.example.com/_formgate/callback`

Scopes: `openid profile email groups`.

Issuer in FormGate ist die Adresse von Pocket ID, zum Beispiel `https://id.example.com`, ohne Pfad.

Das Setup-Token steht beim ersten Start in `/mnt/user/appdata/formgate/setup-token.txt`. Es steht nicht im Protokoll. Nach dem Speichern wird die Datei gelöscht.

Leer bei den Admin-Gruppen: die erste angemeldete Person verwaltet FormGate. Sonst die Gruppennamen aus Pocket ID, exakt so wie im Token.

## Zoraxy

Für FormGate selbst und für jede Anwendung eine Proxy-Regel:

| Feld | Wert |
| --- | --- |
| Domain | die öffentliche Adresse |
| Ziel | `http://UNRAID-IP:8795` |
| Authentication Provider | None |
| Overwrite Host Header | aus |
| TLS | an |

Die Zielanwendung nicht noch einmal veröffentlichen. Sonst geht der Browser an FormGate vorbei.

Port 8795 nicht am Router freigeben. Nach aussen zeigt nur Zoraxy.

## Eine Anwendung anlegen

1. Name, öffentliche Adresse, interne Adresse. Intern ist der Containername oder die LAN-Adresse, nicht `127.0.0.1`.
2. **Nur Schutz** oder **Formular-Login**.
3. Gruppen leer lassen, wenn jede angemeldete Person öffnen darf.
4. Beim Formular-Login den Login-Pfad und die Feldnamen eintragen. Versteckte Felder der Login-Seite werden mitgeschickt. Ein CSRF-Feld nur eintragen, wenn es einen festen Namen hat und fehlen darf es dann nicht.
5. Zugangsdaten speichern. Das Passwort wird danach nicht mehr angezeigt.
6. **Verbindung prüfen**.
7. Die Callback-URL in Pocket ID eintragen.

Gemeinsames Konto: ein Benutzer für alle, die öffnen dürfen. Eigene Zugangsdaten: jede Person trägt ihre Daten selbst ein.

Woran Erfolg erkannt wird: entweder ein Cookie-Name, der danach existiert, oder eine Weiterleitung weg von der Login-Seite.

## Was nicht geht

Anwendungen mit zweitem Faktor, Captcha, Passkey oder einem reinen JavaScript-Login. WebSockets in dieser Version auch nicht. Solche Anwendungen bleiben direkt an Pocket ID, sobald sie OIDC können.

## Sicherheit

- Anmeldung nur über Pocket ID, mit PKCE, signiertem ID-Token und einmaligem State.
- Sitzung als HttpOnly-Cookie, Secure sobald Zoraxy HTTPS meldet, SameSite Lax. Standard ohne Cookie-Domain: eine Sitzung gilt nur für genau diese Adresse.
- Jede Änderung in der Oberfläche braucht ein CSRF-Token. Abmelden ebenfalls.
- Passwörter, das Client-Geheimnis und die Sitzungscookies der Anwendungen sind mit AES-GCM verschlüsselt. Der Schlüssel liegt neben der Datenbank, nicht darin.
- FormGate ist kein offener Proxy. Es leitet nur Hostnamen weiter, die angelegt sind. Lokalhost, Link-Local und die Metadata-Adresse sind gesperrt.
- Zugangsdaten und der Pocket-ID-Code erscheinen nicht im Protokoll und nicht in der Zugriffsliste des Containers.
- Rate-Limits auf Einrichtung, Anmeldung und Änderungen.
- Sicherheitsheader auf den eigenen Seiten. Die durchgeleitete Anwendung behält ihre eigenen Header.
- Der Prozess läuft als `PUID`/`PGID`, nicht als root. `no-new-privileges` ist in der Vorlage gesetzt.

Die Verschlüsselung schützt die Datenbank und Backups. Zum Ausfüllen des Formulars muss FormGate das Passwort im Speicher kurz entschlüsseln.

Cookie-Domain nur setzen, wenn eine gemeinsame Sitzung wichtiger ist als die Trennung. Eine verwundbare Subdomain kann dann an der gemeinsamen Sitzung mitziehen.

## Variablen

| Variable | Default | Bedeutung |
| --- | --- | --- |
| `PORT` | `8795` | Web und Proxy |
| `CONFIG_DIR` | `/config` | Datenbank und Schlüssel |
| `SETUP_TOKEN` | leer | sonst Datei im Appdata |
| `TRUST_PROXY` | `1` | Zoraxy setzt `X-Forwarded-Proto` und `X-Forwarded-For` |
| `ALLOW_LOOPBACK` | `0` | `1` nur für echte Lokalhost-Ziele |
| `PUID` / `PGID` | `99` / `100` | Besitzer von Appdata |
| `TZ` | `Europe/Zurich` | Zeitzone |
| `UNRAID_TEMPLATES` | `/unraid/templates` | Unraid-Vorlagen, nur Name und Image |

Issuer, Client und Anwendungen speichert die Oberfläche. Das gilt danach unabhängig von der Vorlage.

## Zurücksetzen

Den Ordner `/mnt/user/appdata/formgate` löschen und den Container neu starten. Dabei sind alle Zugangsdaten weg.
