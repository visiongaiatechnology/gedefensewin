# Security Policy

## Unterstützte Versionen

| Version | Sicherheitsupdates |
|---|---|
| 7.0.0 (Titan CE · Public Beta) | Ja |
| 6.3.0 (Public Beta) | Nur kritische Sicherheitskorrekturen bis 7.0.0 stabilisiert ist |
| kleiner als 6.3.0 | Nein |

Die Beta-Versionen sind **nicht extern auditiert** und können Fehler einschließlich Sicherheitsdefekten enthalten; wir bearbeiten reproduzierbare Meldungen priorisiert. Der aktuelle Sicherheits-, Signatur- und Trust-Stand (einschließlich lokal selbstsignierter Beta-Installer ohne öffentliche CA-Vertrauensstellung) ist in [README.md](README.md#supply-chain-and-release-integrity) beschrieben. Eine öffentliche Vertrauensstellung (CA/RFC 3161/CRL/OCSP), Feed-Signaturschlüssel und ein extern verankerter Anti-Rollback-Kanal sind ausdrücklich externe Blocker und werden nicht als bestanden gezählt.

## Vertrauliche Meldung

Sicherheitslücken dürfen nicht zusammen mit Exploit-Code, Zugangsdaten oder personenbezogenen Diagnosedaten als öffentliches GitHub-Issue veröffentlicht werden.

Verwende GitHub Private Vulnerability Reporting im Bereich **Security → Report a vulnerability** des Repositorys. Falls diese Funktion nicht verfügbar ist, veröffentliche zunächst ausschließlich eine kontaktfreie Ankündigung ohne technische Details im Issue-Tracker und bitte die Maintainer um einen privaten Kanal.

Eine Meldung sollte enthalten:

- betroffene Version und Windows-Build
- betroffene Schutzschicht
- reproduzierbare Schritte mit harmloser Demonstration
- erwartetes und tatsächliches Verhalten
- Sicherheitsauswirkung und benötigte Berechtigungen
- bekannte Gegenmaßnahmen
- Hashes relevanter Testartefakte, aber keine Malware-Binaries

## Reaktionsziel

- Eingangsbestätigung: innerhalb von 3 Werktagen
- erste technische Einstufung: innerhalb von 7 Werktagen
- koordinierter Zeitplan nach Auswirkung und Patch-Komplexität

## Geltungsbereich

Im Scope liegen Dienst, Loopback-API, Bootstrap, Security Center, Tray, Installer, MHX, AMSI-Provider, Windows L7 WAF, Kinetic Defense, StyX, Guardian PQC-Sender, 12-Stunden-Agent-Leases, Integrity, Hardening, SafetySys, Evidenzkette und Update-/Feed-Validierung.

Nicht im Scope liegen Schwachstellen in unveränderten Microsoft-Komponenten oder Drittanbieter-Abhängigkeiten; entsprechende Meldungen werden an den jeweiligen Upstream weitergeleitet.

## Safe Harbor

Autorisierte Forschung muss auf eigenen Systemen oder mit ausdrücklicher Zustimmung erfolgen, Datenminimierung einhalten und darf keine fremden Systeme, Konten oder Netzwerke beeinträchtigen. VGT verfolgt keine gutgläubige Forschung, die diese Bedingungen und das koordinierte Verfahren einhält.

