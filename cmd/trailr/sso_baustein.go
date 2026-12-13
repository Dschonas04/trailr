package main

// Anmeldung, lokale Konten und Sperre kommen aus dem gemeinsamen Baustein.

import "github.com/Dschonas04/baukasten/sso"

type (
	SSO        = sso.SSO
	SSONutzer  = sso.SSONutzer
	SSOKonfig  = sso.SSOKonfig
	Sperre     = sso.Sperre
	ssoKonto   = sso.Konto
	ssoSitzung = sso.Sitzung
)

const ssoKeks = sso.Keks

var (
	NeuesSSO           = sso.NeuesSSO
	ssoJSON            = sso.JSON
	ssoSicher          = sso.Sicher
	ssoGleicheHerkunft = sso.GleicheHerkunft
	ssoPasswortHash    = sso.PasswortHash
	ssoAdresse         = sso.Adresse
	ssoPasswortPruefen = sso.PasswortPruefen
)
