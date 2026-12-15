module github.com/gsid-nl/misiv-server

go 1.26.0

require (
	blitiri.com.ar/go/spf v1.6.0
	github.com/emersion/go-msgauth v0.7.1
	github.com/emersion/go-smtp v0.26.0
	github.com/go-sql-driver/mysql v1.11.0
	golang.org/x/crypto v0.59.0
	golang.org/x/net v0.62.0
	golang.org/x/sync v0.25.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
	golang.org/x/text v0.44.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6 // indirect
	github.com/gsid-nl/lessormq-go v0.4.12 // indirect
)

replace github.com/emersion/go-smtp => ./third_party/go-smtp
