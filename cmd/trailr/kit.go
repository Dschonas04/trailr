// Baukasten, in allen eigenen Apps derselbe: Datenbank, Seitenvorlagen,
// Formularschutz, Kopfzeilen. Die Anmeldung steckt in sso.go.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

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

// ---------- Seiten ----------

// Vorlagen hält je Seite ein Template aus layout.html und der Seite selbst.
type Vorlagen map[string]*template.Template

var vorlagenFunktionen = template.FuncMap{
	"datum": func(t any) string {
		switch v := t.(type) {
		case time.Time:
			if v.IsZero() {
				return ""
			}
			return v.Local().Format("02.01.2006 15:04")
		case *time.Time:
			if v == nil {
				return ""
			}
			return v.Local().Format("02.01.2006 15:04")
		}
		return ""
	},
	"tag": func(t time.Time) string { return t.Local().Format("02.01.2006") },
	// feld: Wert für ein datetime-local-Feld.
	"feld": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.Local().Format("2006-01-02T15:04")
	},
	"uhr": func(t time.Time) string { return t.Local().Format("02.01. 15:04:05") },
	"seit": func(t time.Time) string {
		d := time.Since(t)
		switch {
		case d < time.Minute:
			return "gerade eben"
		case d < time.Hour:
			return "vor " + itoa(int(d.Minutes())) + " min"
		case d < 24*time.Hour:
			return "vor " + itoa(int(d.Hours())) + " h"
		}
		if tage := int(d.Hours() / 24); tage > 1 {
			return "vor " + itoa(tage) + " Tagen"
		}
		return "vor 1 Tag"
	},
	"gleich": func(a, b any) bool { return a == b },
	"mehrzahl": func(n int, eins, viele string) string {
		if n == 1 {
			return "1 " + eins
		}
		return itoa(n) + " " + viele
	},
	"kuerzel": kuerzel,
	"json": func(v any) template.JS {
		b, _ := json.Marshal(v)
		return template.JS(b)
	},
	"mehrzeilig": func(s string) template.HTML {
		return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(s), "\n", "<br>"))
	},
}

// kuerzel: bis zu zwei Anfangsbuchstaben für das runde Namenszeichen.
func kuerzel(name string) string {
	var k []rune
	for _, wort := range strings.Fields(name) {
		if len(k) < 2 {
			k = append(k, []rune(wort)[0])
		}
	}
	return strings.ToUpper(string(k))
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func ladeVorlagen() Vorlagen {
	v := Vorlagen{}
	seiten, err := fs.Glob(webDateien, "web/seiten/*.html")
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range seiten {
		name := strings.TrimSuffix(strings.TrimPrefix(s, "web/seiten/"), ".html")
		v[name] = template.Must(template.New("layout.html").Funcs(vorlagenFunktionen).
			ParseFS(webDateien, "web/layout.html", "web/nav.html", s))
	}
	return v
}

// Daten ist, was jede Seite bekommt.
type Daten struct {
	App     string
	Titel   string
	Nav     string
	Nutzer  SSONutzer
	Admin   bool
	Token   string
	Hinweis string
	Fehler  string
	D       any
}

func (v Vorlagen) zeigen(w http.ResponseWriter, r *http.Request, seite string, d Daten) {
	t, ok := v[seite]
	if !ok {
		http.Error(w, "Seite fehlt: "+seite, http.StatusInternalServerError)
		return
	}
	if d.Hinweis == "" {
		d.Hinweis = r.URL.Query().Get("hinweis")
	}
	d.Token = formToken(w, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(w, d); err != nil {
		log.Printf("Vorlage %s: %v", seite, err)
	}
}

func urlEscape(s string) string { return url.QueryEscape(s) }

// statisch liefert web/statisch aus (CSS, JS, Bilder).
func statisch() http.Handler {
	sub, err := fs.Sub(webDateien, "web/statisch")
	if err != nil {
		log.Fatal(err)
	}
	fsrv := http.StripPrefix("/statisch/", http.FileServerFS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		fsrv.ServeHTTP(w, r)
	})
}

// logo liefert das Zeichen der App unter den Adressen, die Anmeldeseite und Browser erwarten.
func logo(w http.ResponseWriter, _ *http.Request) {
	b, err := webDateien.ReadFile("web/statisch/zeichen.svg")
	if err != nil {
		http.Error(w, "Zeichen fehlt", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(b)
}

// Formularschutz, Kopfzeilen, Zugangsschutz und Healthcheck kommen aus dem Baukasten.
var (
	umgebung        = web.Umgebung
	formToken       = web.FormToken
	pruefeFormular  = web.PruefeFormular
	zurueck         = web.Zurueck
	alsJSON         = web.AlsJSON
	inhaltZuerst    = web.InhaltZuerst
	sicherheitskopf = web.Sicherheitskopf
	nurAngemeldet   = web.NurAngemeldet
	gesund          = web.Gesund
)
