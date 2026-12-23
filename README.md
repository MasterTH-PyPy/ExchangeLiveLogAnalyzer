# Exchange Live Log Analyzer

WinForms-Tool (.NET 10) für Exchange Server SE/2019/2016: Logs mehrerer Server live mitlesen, Angriffe erkennen, Angreifer-IPs auf der Firewall sperren, Traffic auswerten und den Patchstand gegen bekannte CVEs prüfen. Keine NuGet-Pakete nötig.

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
3. **Angriffe**: Treffer der Erkennung, zusammengefasst je Regel und IP, mit Empfehlung und den auslösenden Zeilen.
4. **Firewall**: Sperren auf OPNsense, pfSense und Sophos XG/XGS.
5. **Traffic**: Datenmenge je Minute, Top-IPs und Server.
6. **CVE-Check**: Build kommt aus `ExSetup.exe`. Ist die nicht erreichbar, wird die AD-Version verwendet, die nur das CU und keine SUs enthält.

### Filter

`ip:203.0.113` `user:mueller` `status:5xx` `status:>=400` `src:smtp` `server:exse` `url:/ecp` `ua:python` `"mit Leerzeichen"` `/regex/` `-ausschluss` oder jede Logspalte, z. B. `s-port:443`. Begriffe werden UND-verknüpft.

`ip:` versteht auch Subnetze (`ip:10.0.0.0/8`), `angriff:*` oder `angriff:"Brute Force"` filtert nach Treffern.

**Nur Angriffe** zeigt ausschließlich markierte Zeilen, einschränkbar nach Schwere und Art.

**Ausschlüsse** blenden dauerhaft aus: IP/Subnetz, Ziel-URL, Benutzer, Quelle, Server, User-Agent oder Text, beliebig viele, einzeln schaltbar, auch per Rechtsklick auf eine Zeile. Sie werden gespeichert und wirken nur auf die Anzeige, die Erkennung prüft weiterhin alles.

### Angriffserkennung

- Signaturen: ProxyShell/ProxyNotShell, OWASSRF, ProxyLogon, Webshells, Path Traversal, Injection, Scanner, kritische Exchange-Cmdlets
- Verhalten: Brute Force, Password Spraying, verteilte Angriffe auf ein Konto, Anmeldung nach Fehlversuchen, 404-Scans, Relay-Versuche, Massenversand

Eigene Regeln über „Angriffe → Eigene Regeln“ (`%APPDATA%\ExchangeLiveLogAnalyzer\rules.json`), Schwellwerte in `config.json` unter `Thresholds`.

### Firewall-Sperren

| Firewall | Voraussetzung |
|---|---|
| OPNsense | API-Schlüssel mit Rechten auf Alias und Automatisierungsregeln. Im Cluster beide Knoten einzeln eintragen. |
| pfSense | Paket pfSense-pkg-RESTAPI ab v2.1, API-Key |
| Sophos XG/XGS | XML-API aktiviert, IP des Rechners erlaubt, eigener Administrator. Nur IPv4. |

1. Firewall hinzufügen, „Verbindung testen“, dann „Alias und Regel einrichten“
2. Whitelist pflegen: Außenstellen, VPN, Dienstleister
3. Automatik im Probelauf beobachten, erst danach Probelauf ausschalten

Nie gesperrt werden private Netze, eingetragene Proxys, Exchange-Server, Firewalls und die Whitelist. Automatisch gesperrt wird nur, wenn die IP nicht vom Client gefälscht sein kann (direkte Verbindung oder `X-Forwarded-For` vom eingetragenen Proxy). Kommen von einer IP auch gültige Anmeldungen, wird wegen Fehlversuchen nicht automatisch gesperrt, sondern nur gemeldet.

Das Tool gleicht die Sperren alle 5 Minuten ab. Läuft es nicht, werden weder neue IPs gesperrt noch abgelaufene freigegeben. Bereits offene Verbindungen einer IP beendet die Sperre nicht.

### Traffic

HttpProxy- und Message-Tracking-Logs enthalten Größen. Für IIS im IIS-Manager unter „Protokollierung → Felder auswählen“ `sc-bytes` und `cs-bytes` aktivieren.

### Reverse-Proxy (HAProxy) und echte Client-IP

Ohne Anpassung steht im IIS-Log nur die IP des Proxys. Nötig sind drei Schritte:

1. **HAProxy**: Frontend im Modus HTTP mit SSL-Offloading, dazu `option forwardfor` (pfSense: Frontend → Advanced settings → *Use "forwardfor" option*). Im TCP-Modus (SSL-Durchleitung) kann kein Header eingefügt werden.
2. **IIS** auf jedem Exchange-Server: Default Web Site → Protokollierung → Felder auswählen → Feld hinzufügen: Name und Quelle `X-Forwarded-For`, Quelltyp *Anforderungsheader*. Die Site startet dabei neu, Server daher nacheinander umstellen. Neue Logs heißen dann `u_ex…_x.log`.
3. **Im Tool** die Adresse eintragen, mit der der Proxy beim Exchange ankommt: „Angriffe → Ist mein Proxy…“ oder „Server & Quellen → Reverse-Proxys“. Adressen eingetragener Firewalls gelten automatisch als Proxy.

Zeilen mit „(Proxy-Check)“ sind Verfügbarkeitsprüfungen des Proxys selbst und haben keinen Client. Zum Ausblenden die Proxy-IP als Ausschluss anlegen, echte Clients erscheinen dann weiterhin mit ihrer eigenen IP.

Fehlt der Header, meldet das Tool Angriffe auf Konten mit „unbekannt“ statt der Proxy-IP und weist in der Statuszeile darauf hin.

## Hinweise

- Speicherbedarf: grob 0,8 KB je Eintrag, der aktuelle Wert steht in der Statuszeile. Weniger geht über „Server & Quellen → Max. Einträge“ oder durch Abschalten nicht benötigter Quellen.
- IIS schreibt Logs gepuffert, Einträge erscheinen deshalb verzögert.
- „CVE-Daten online aktualisieren“ nutzt die MSRC-CVRF-API und den CISA-KEV-Katalog. Die eingebaute Liste (Stand 22.12.2026) enthält die CVEs der Exchange-Updates ab Dezember 2025, Älteres nur in Auswahl.
- Die Prüfung auf Mitigation M2 sucht die CSP-Regel in der IIS-Konfiguration. Verbindlich ist `Get-ExchangeServer | fl Name,MitigationsApplied`.
- Konfiguration: `%APPDATA%\ExchangeLiveLogAnalyzer`, Kennwörter per DPAPI verschlüsselt.
