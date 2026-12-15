# Learning Studio 5.19 – Datenbank einrichten

1. Erstelle ein kostenloses PostgreSQL-Projekt bei Neon (https://console.neon.tech/), bevorzugt in Europa.
2. Kopiere in Neon unter Connect die PostgreSQL-Verbindungs-URL.
3. In Render beim bestehenden Web Service unter Environment eine Variable DATABASE_URL hinzufügen. Die URL nur dort eintragen; niemals öffentlich in GitHub oder im Chat teilen. ADMIN_PASSWORD und andere vorhandene Variablen behalten.
4. Erst mit gesetzter DATABASE_URL den neuesten Commit bereitstellen. Auf Render verweigert der Server absichtlich den Start, wenn DATABASE_URL fehlt oder die Datenbank nicht erreichbar ist. Kein stiller Wechsel zum flüchtigen Dateispeicher.
5. Ein neues Testkonto erstellen, Remember me aktivieren, Lernfortschritt speichern. Neustart durchführen und Anmeldung, Lernfortschritt sowie Rangliste prüfen.

Die Datenbank-Tabelle wird beim Start automatisch erzeugt. Wenn eine lokale studio.json und ein IP-Schlüssel beim ersten Start noch vorhanden sind, werden sie beim ersten Anlegen des Datenbankeintrags übernommen; eine bereits vorhandene Datenbank wird nicht überschrieben. Durch frühere Render-Deploys verlorene Dateien können ohne Backup nicht wiederhergestellt werden. Datenbankzugang und Backup privat halten. Lokaler Test ohne DATABASE_URL speichert weiterhin lokal. Kostenloser Tarif hat Nutzungsgrenzen.
