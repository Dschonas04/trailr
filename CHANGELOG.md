# Änderungen

## Unveröffentlicht

- Baukasten 0.14.0: gemeinsames Designsystem. Labels sind normaler Text mit einem kleinen farbigen Zeichen davor, Meldungen neutral mit Strich links. Keine bunte Schrift mehr.
- Ereignisse: Filter mit beschrifteten Feldern in einer Karte, dazu „Zurücksetzen“.
- Agent einrichten in Abschnitten, Leeransichten mit Hinweis, Zahlen in Tabellen rechts.

## 0.1.0

- Aussehen wie Nexora: warmes Hellgrau, helle Seitenleiste, runde Ecken. Schwarz bleibt der Akzent, die Linien-Symbole bleiben. Grauweiß, Reinweiß und Dunkel sind wieder wählbar.
- Anmeldung, eigene Konten und die Sperre der Verwaltung kommen aus dem gemeinsamen Baustein github.com/Dschonas04/baukasten (sso), nicht mehr als eigene Kopie.
- Aussehen und Bedienung wie Nexora: Seitenleiste links (einklappen mit Strg+\, Breite ziehen), Grundton grau, weiß oder dunkel und Akzentfarbe im Kontomenü.
- Sicherheit: Viele Anmeldungen eines Kontos verdecken keine eines anderen, root hat einen eigenen Anteil. Je Host und Stunde gibt es feste Grenzen.
- Sicherheit: Gescheiterte Alarme verhungern nicht hinter einer Flut, ein hängender Versand blockiert nicht.
- Sicherheit: Eine abgelehnte Meldung hält keine andere auf, Wichtiges behält seinen Vorrang, CSV ohne Steuerzeichen.
- Sicherheit: CSV immer in Anführung und ohne Formeln, eine Flut verdeckt keine Alarme und keinen anderen Host, jeder Meldeweg für sich.
- Sicherheit: Die Prüfung erkennt gelöschte älteste und vollständig gelöschte Einträge, Feldgrenzen im Hash lassen sich nicht schieben, ein Nullbyte hält die Lieferung nicht mehr auf.
- Alarme (Oberfläche, auf Wunsch Telegram und Mail), Zeitleiste je Sitzung, Export als JSON und vollständiger als CSV.
- mTLS für Lieferungen, aus bis es eingerichtet ist.
- Sicherheit: Die SSO-Einstellung hat einen Leser für Prüfung und Speichern und lehnt Unlesbares ab.
- Doppelte id im Seitengerüst behoben.
- Sicherheit: Die Sperre der Verwaltung wartet weder auf den Browser noch auf den Anbieter und hat eine Zeitgrenze.
- Sicherheit: Änderungen an Konten, Rollen und Anmeldung laufen nacheinander, Prüfung und Schreiben unter einer Sperre.
- Sicherheit: Mit einem Konto enden seine Rechte; geprüft wird erst, wenn die Anfrage vollständig da ist.
- Sicherheit: Admin wird man nur mit dem Einrichtungscode oder über `TRAILR_ADMIN`, nicht durch die erste Anmeldung. Kennungen von eigenen Konten und SSO sind getrennt.
- Oberfläche überarbeitet: Kopfzeile, Tabellen und Felder am Handy, Anmeldeseite in den Farben der App.
- Logo auf der Anmeldeseite wird wieder ausgeliefert, der Hinweis zur Ersteinrichtung stimmt.
- Sicherheit: Anmeldung, Konten und Verwaltung nur noch für Admins.
- Sicherheit: Agent-Schlüssel sehen nur noch Admins.
- Agent: liest das Journal (sshd, sudo, su, systemd-logind) und das auditd-Protokoll (Befehle mit Login-UID, Änderungen unter /etc, /root/.ssh, /usr/local/bin), puffert auf der Platte, Lesemarken rücken erst nach dem Puffern vor.
- Server: nimmt Pakete mit Agent-Schlüssel an, verkettet je Host per SHA-256 (Zeile des Hosts gesperrt), verwirft Doppeltes.
- Oberfläche: Übersicht je Host, Ereignisse mit Filtern (Host, Benutzer, Art, Text, Zeitraum, Fehlschläge, Sitzung), CSV-Export, Kettenprüfung, Einrichtungsanleitung; der Server liefert den Agenten unter /agent/trailr-agent aus.
- Ansible-Rolle unter agent/ansible/trailr_agent.
- Grundgerüst: Server mit Startseite, /healthz und /api/version, Schemaentwurf, Docker, Prüfung in GitHub Actions.
