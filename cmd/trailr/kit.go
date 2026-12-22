// Datenbank und Seiten. Vorlagen, Formularschutz, Kopfzeilen und Anmeldung
// kommen aus dem Baukasten (github.com/Dschonas04/baukasten).
package main

import (
	"context"
	"embed"
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/Dschonas04/baukasten/sso"
	"github.com/Dschonas04/baukasten/web"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed web
var webDateien embed.FS

//go:embed schema.sql
var schemaSQL string

// version wird beim Bau gesetzt: -ldflags "-X main.version=v0.1.0".
var version = "entwicklung"

// datenbank verbindet sich und spielt das Schema ein. Das Schema ist
// idempotent (IF NOT EXISTS), ein Neustart ändert nichts.
func datenbank(ctx context.Context, adresse string) *pgxpool.Pool {
	var pool *pgxpool.Pool
	var err error
	// Beim gemeinsamen Start mit Compose ist Postgres manchmal noch nicht da.
	for versuch := 0; versuch < 30; versuch++ {
		pool, err = pgxpool.New(ctx, adresse)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				break
			}
			pool.Close()
		}
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		log.Fatalf("Datenbank: %v", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		log.Fatalf("Schema: %v", err)
	}
	return pool
}

// eigeneFunktionen ergänzt die Funktionen des Baukastens.
var eigeneFunktionen = template.FuncMap{
	"uhr": func(t time.Time) string { return t.Local().Format("02.01. 15:04:05") },
}

// Vorlagen sind die Seiten der App, siehe zeigen.
type Vorlagen struct{ web.Vorlagen }

func ladeVorlagen() Vorlagen {
	return Vorlagen{web.LadeVorlagen(webDateien, eigeneFunktionen)}
}

// Daten ist, was jede Seite bekommt.
type Daten struct {
	App     string
	Titel   string
	Nav     string
	Nutzer  sso.SSONutzer
	Admin   bool
	Token   string
	Hinweis string
	Fehler  string
	D       any
}

// zeigen gibt eine Seite aus, ergänzt um Formulartoken und Hinweis aus der Adresse.
func (v Vorlagen) zeigen(w http.ResponseWriter, r *http.Request, seite string, d Daten) {
	if d.Hinweis == "" {
		d.Hinweis = r.URL.Query().Get("hinweis")
	}
	d.Token = web.FormToken(w, r)
	v.Ausgeben(w, seite, d)
}
