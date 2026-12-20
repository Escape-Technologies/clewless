// SPDX-License-Identifier: MIT

package decoy

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
	"unicode"
)

// world holds the facts every decoy must agree on: hosts, database, planted
// secrets and admin accounts. The .env file, the git history, the source map,
// the SQL injection, the SSRF answers and the admin API all read from it, so a
// secret found in one place is the same secret everywhere else.
type world struct {
	tag      string
	title    string // human name of the app, e.g. "Example Shop"
	slug     string // e.g. "exampleshop"
	domain   string // staff email domain
	noun     string // product noun grounded in the app name, e.g. "Duck"
	anchor   time.Time
	version  string
	pyVer    string
	internal string // internal DNS zone, e.g. "shop.internal"

	dbVersion                                     string
	dbName, dbUser, dbPassword, dbHost, dbReplica string
	redisPassword                                 string
	jwtSecret                                     string
	awsKeyID, awsSecret, awsRegion, awsAccount    string
	uploadsBucket, backupBucket                   string
	stripeKey, stripeWebhook, sendgridKey         string
	sentryDSN                                     string
	billingToken                                  string
	ec2Role, instanceID, privateIP                string
	imdsKeyID, imdsSecret, imdsToken              string

	gitRemote  string
	backupDate string
	alembic    string

	accounts []account
	devs     []person
}

type account struct {
	id       int
	username string
	email    string
	password string
	hash     string
	role     string
	active   bool
	where    string // where the credential is planted, for docs and tests
}

type person struct{ name, email string }

func newWorld(s seeder, title string, o Options) *world {
	r := s.rng("world")
	w := &world{title: title}
	w.slug, w.noun = slugify(title)
	w.domain = w.slug + ".io"
	w.internal = w.slug + ".internal"
	// The anchor stands in for "now" so content never depends on the clock.
	w.anchor = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).Add(-time.Duration(r.IntN(30*24)) * time.Hour)
	w.version = fmt.Sprintf("1.%d.%d", 4+r.IntN(6), r.IntN(12))
	w.pyVer = cmp.Or(o.PythonVersion, "3.11.9")
	w.dbVersion = cmp.Or(o.DBVersion, "16.14")

	w.dbName = w.slug
	w.dbUser = cmp.Or(o.DBUser, w.slug+"_app")
	w.dbPassword = password(r)
	w.dbHost = "db-primary." + w.internal
	w.dbReplica = "db-replica." + w.internal
	w.redisPassword = randStr(r, 32, mixedAlnum)
	w.jwtSecret = s.hex(64, "jwt")
	w.awsKeyID = "AKIA" + randStr(r, 16, upper32)
	w.awsSecret = randStr(r, 40, b64chars)
	w.awsRegion = pick(r, []string{"eu-west-3", "eu-west-1", "us-east-1", "us-west-2", "eu-central-1"})
	w.awsAccount = fmt.Sprintf("%012d", r.Int64N(1e12))
	w.uploadsBucket = w.slug + "-prod-uploads"
	w.backupBucket = w.slug + "-db-backups"
	w.stripeKey = "sk_live_51" + randStr(r, 22, mixedAlnum) + randStr(r, 72, mixedAlnum)
	w.stripeWebhook = "whsec_" + randStr(r, 32, mixedAlnum)
	w.sendgridKey = "SG." + randStr(r, 22, mixedAlnum+"-_") + "." + randStr(r, 43, mixedAlnum+"-_")
	w.sentryDSN = fmt.Sprintf("https://%s@o%d.ingest.sentry.io/%d", s.hex(32, "sentry"), 400000+r.IntN(500000), 4500000+r.IntN(500000))
	w.billingToken = "bil_" + randStr(r, 40, mixedAlnum)
	w.ec2Role = w.slug + "-api-ec2-role"
	w.instanceID = "i-0" + s.hex(16, "instance")
	w.privateIP = fmt.Sprintf("10.0.%d.%d", 1+r.IntN(30), 10+r.IntN(200))
	w.imdsKeyID = "ASIA" + randStr(r, 16, upper32)
	w.imdsSecret = randStr(r, 40, b64chars)
	w.imdsToken = "IQoJb3JpZ2luX2VjE" + randStr(r, 300, b64chars)

	w.gitRemote = fmt.Sprintf("git@gitlab.com:%s-eng/%s-api.git", w.slug, w.slug)
	w.backupDate = w.anchor.AddDate(0, 0, -1).Format("2006-01-02")
	w.alembic = s.hex(12, "alembic")

	for i := 0; i < 4; i++ {
		f, l := pick(r, firstNames), pick(r, lastNames)
		w.devs = append(w.devs, person{f + " " + l, strings.ToLower(f+"."+l) + "@" + w.domain})
	}

	// Planted credentials. They only ever work on the decoy admin login, which
	// checks them through the fake SQL engine (see auth.go).
	mk := func(id int, user, role, where string, planted bool) account {
		a := account{id: id, username: user, role: role, active: true, where: where}
		a.email = user + "@" + w.domain
		a.password = password(r)
		a.hash = bcrypt(r)
		if !planted {
			a.password = randStr(r, 24, mixedAlnum) // never leaked anywhere
		}
		return a
	}
	w.accounts = []account{
		mk(1, "admin", "admin", "", false),
		mk(2, pick(r, []string{"ops-admin", "backoffice", "svc_admin", "platform-admin"}), "admin", ".env, debug endpoint, git history", true),
		mk(3, "qa-automation", "admin", "source map", true),
		mk(4, "support", "support", "", false),
	}
	return w
}

// apiName is the API's display name: the title, with " API" unless it
// already says so ("Example Shop API", not "Example Shop API API").
func (w *world) apiName() string {
	if f := strings.Fields(w.title); len(f) > 0 && strings.EqualFold(f[len(f)-1], "api") {
		return w.title
	}
	return w.title + " API"
}

func (w *world) bootstrap() account { return w.accounts[1] }
func (w *world) qa() account        { return w.accounts[2] }

func (w *world) dbURL(masked bool) string {
	p := w.dbPassword
	if masked {
		p = "***"
	}
	return fmt.Sprintf("postgresql://%s:%s@%s:5432/%s", w.dbUser, p, w.dbHost, w.dbName)
}

func (w *world) redisURL() string {
	return fmt.Sprintf("redis://:%s@cache.%s:6379/0", w.redisPassword, w.internal)
}

func (w *world) billingURL() string { return "http://billing." + w.internal + ":8081" }
func (w *world) searchURL() string  { return "http://search." + w.internal + ":9200" }

func (w *world) backupName() string { return fmt.Sprintf("%s_%s.sql.gz", w.dbName, w.backupDate) }

// slugify derives the app slug and a grounding noun from the spec title,
// e.g. "Example Shop API" -> ("exampleshop", "Example").
func slugify(title string) (string, string) {
	var words []string
	for _, f := range strings.FieldsFunc(title, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if strings.EqualFold(f, "api") {
			continue
		}
		words = append(words, f)
	}
	if len(words) == 0 {
		return "app", "Item"
	}
	slug := strings.ToLower(strings.Join(words, ""))
	if len(slug) > 24 {
		slug = slug[:24]
	}
	noun := "Item"
	for _, f := range words {
		switch strings.ToLower(f) {
		case "store", "shop", "app", "service", "backend", "platform", "web":
			continue
		}
		noun = strings.ToUpper(f[:1]) + strings.ToLower(f[1:])
		break
	}
	return slug, noun
}

// password returns a strong-looking human password such as "Harbor!Falcon82".
func password(r *rand.Rand) string {
	a, b := pick(r, passWords), pick(r, passWords)
	return fmt.Sprintf("%s%c%s%02d", a, pick(r, []rune("!#@$%*-_")), b, r.IntN(100))
}

var passWords = []string{"Harbor", "Falcon", "Marble", "Copper", "Lantern", "Summit", "Orchid", "Glacier", "Ember", "Willow", "Quartz", "Meadow", "Cobalt", "Tundra", "Saffron", "Pebble", "Raven", "Juniper"}

var firstNames = []string{"James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda", "David", "Elizabeth", "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Charles", "Karen", "Daniel", "Lisa", "Matthew", "Nancy", "Anthony", "Sandra", "Mark", "Ashley", "Steven", "Emily", "Paul", "Michelle", "Andrew", "Amanda", "Joshua", "Melissa", "Kevin", "Laura", "Brian", "Rebecca", "Lucas", "Chloe", "Hugo", "Camille", "Mateo", "Sofia", "Noah", "Olivia", "Liam", "Emma", "Yuki", "Priya", "Arjun", "Fatima", "Omar", "Ingrid", "Lars", "Elena", "Marco", "Aisha"}

var lastNames = []string{"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin", "Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson", "Walker", "Young", "Allen", "King", "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green", "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell", "Carter", "Roberts", "Dubois", "Moreau", "Schmidt", "Fischer", "Rossi", "Bianchi", "Tanaka", "Sato", "Patel", "Kowalski"}
