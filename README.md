# Exchange Live Log Analyzer

WinForms-Tool (.NET 10) für Exchange Server SE/2019/2016: Logs mehrerer Server live mitlesen und den Patchstand gegen bekannte CVEs prüfen. Keine NuGet-Pakete nötig.

## Bauen

```
dotnet build ExchangeLiveLogAnalyzer.slnx -c Release
dotnet run --project src/ExchangeLiveLogAnalyzer
dotnet run --project tests/ExchangeLiveLogAnalyzer.Tests     # Selbsttest
```

Als einzelne EXE:

```
dotnet publish src/ExchangeLiveLogAnalyzer -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

## Voraussetzungen

- Zugriff auf die Admin-Freigaben (`\\server\c$`) der Exchange-Server, in der Regel lokale Adminrechte
- Für Ereignisprotokolle: Firewallregel „Remote-Ereignisprotokollverwaltung“
- Für „Aus AD auslesen“: Leserecht auf die Konfigurationspartition

## Bedienung

1. **Server & Quellen**: Server aus dem AD auslesen (auch anderer DC / andere Domäne) oder von Hand eintragen, mit „Zugriff testen“ prüfen, speichern. Pfade sind je Server und Quelle änderbar.
2. **Live-Logs**: Start. IIS, HTTPERR, HttpProxy, ECP, SMTP, Message Tracking und Ereignisprotokolle laufen nach Zeit sortiert zusammen. „Dateien öffnen“ analysiert Logs offline.
3. **CVE-Check**: Build kommt aus `ExSetup.exe`. Ist die nicht erreichbar, wird die AD-Version verwendet, die nur das CU und keine SUs enthält.

### Filter

`ip:203.0.113` `user:mueller` `status:5xx` `status:>=400` `src:smtp` `server:exse` `url:/ecp` `ua:python` `"mit Leerzeichen"` `/regex/` `-ausschluss` oder jede Logspalte, z. B. `s-port:443`. Begriffe werden UND-verknüpft.

### Reverse-Proxy (HAProxy)

Ohne Anpassung steht im IIS-Log nur die IP des Proxys. Dafür nötig:

1. HAProxy: `option forwardfor`
2. IIS-Manager → Protokollierung → Felder auswählen → benutzerdefiniertes Feld `X-Forwarded-For` (Quelltyp Anforderungsheader)
3. Im Tool die Proxy-Adressen eintragen

## Hinweise

- IIS schreibt Logs gepuffert, Einträge erscheinen deshalb verzögert.
- „CVE-Daten online aktualisieren“ nutzt die MSRC-CVRF-API und den CISA-KEV-Katalog. Die eingebaute Liste (Stand 22.12.2026) enthält die CVEs der Exchange-Updates ab Dezember 2025, Älteres nur in Auswahl.
- Die Prüfung auf Mitigation M2 sucht die CSP-Regel in der IIS-Konfiguration. Verbindlich ist `Get-ExchangeServer | fl Name,MitigationsApplied`.
- Konfiguration: `%APPDATA%\ExchangeLiveLogAnalyzer`, Kennwörter per DPAPI verschlüsselt.

## Geplant

- Angriffserkennung (Brute Force, Password Spraying, Exploit-Signaturen)
- Angreifer-IPs automatisch sperren: OPNsense, pfSense, Sophos XG
