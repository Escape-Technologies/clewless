// SPDX-License-Identifier: MIT

package decoy

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"unicode"
)

// Vocabulary for field values. Values are capitalised the way a shop's admin
// types them ("Yellow", "Rubber", "Medium"), texts are short sentences a
// person would write, and every address is one coherent place.

var colors = []string{"Yellow", "Yellow", "Yellow", "Red", "Blue", "Green", "Pink", "Purple", "Orange", "Black", "White", "Gold", "Silver", "Brown"}

var materials = []string{"Rubber", "Rubber", "Rubber", "Rubber", "Vinyl", "Silicone", "Plastic"}

var sizes = []string{"Small", "Medium", "Medium", "Medium", "Medium", "Large", "Large", "Extra Large"}

var adjectives = []string{"Classic", "Deluxe", "Vintage", "Premium", "Glow-in-the-Dark", "Squeaky", "Floating", "Mini", "Jumbo", "Handmade", "Retro", "Golden", "Singing", "Sparkly"}

var themes = []string{"Pirate", "Astronaut", "Ninja", "Viking", "Disco", "Wizard", "Royal", "Zombie", "Surfer", "Chef", "Doctor", "Firefighter", "Unicorn", "Robot", "Halloween", "Holiday", "Rainbow", "Neon", "Detective", "Rockstar", "Samurai", "Mermaid"}

// labels name things that are neither people nor products: tags, warehouses,
// categories, plans.
var labels = []string{"Main", "Spring Sale", "Gift Ideas", "Best Sellers", "New Arrivals", "Clearance", "Bath Time", "Collectors", "Holiday", "Staff Picks", "Back Office", "Returns", "Wholesale", "Bundles"}

// noun returns the lower-case word for what the app sells.
func (g *gen) noun() string {
	if g.w.noun == "" || g.w.noun == "Item" {
		return "product"
	}
	return strings.ToLower(g.w.noun)
}

func (g *gen) productName(r *rand.Rand) string {
	if !strings.Contains(g.w.slug, "duck") {
		return pick(r, []string{"Classic", "Standard", "Premium", "Essential", "Signature", "Original", "Deluxe", "Compact"}) + " " + g.w.noun + " " + pick(r, []string{"S", "M", "L", "XL", "Pro", "Plus", "Mini", "Max", "One", "Two", "Lite", "Kit"})
	}
	return pick(r, adjectives) + " " + pick(r, themes) + " " + g.w.noun
}

// productDescription is one or two catalogue sentences about a product name.
func (g *gen) productDescription(r *rand.Rand, name string) string {
	noun := g.noun()
	words := strings.Fields(strings.ToLower(name))
	theme := noun
	if len(words) >= 2 {
		theme = words[len(words)-2]
	}
	return fill(pick(r, []string{
		"The {theme} {noun} every collection needs!",
		"A {theme} {noun} ready for bath time adventures.",
		"Bring some {theme} spirit to your bathtub with this little {noun}.",
		"Hand-painted {theme} {noun} with a squeaky surprise inside!",
		"Our take on the classic {noun}, now in {theme} style. Floats upright!",
		"Perfect gift for {theme} fans of all ages.",
		"Limited run {theme} {noun}. Once they're gone, they're gone!",
		"Soft, squeezable and very {theme}. A crowd favourite.",
	}), "theme", theme, "noun", noun)
}

// reviewText returns a review title and body matching a 1-5 rating.
func (g *gen) reviewText(r *rand.Rand, rating int) (string, string) {
	noun := g.noun()
	var titles, bodies []string
	switch {
	case rating >= 4:
		titles = []string{"Perfect {noun}!", "A must-have for any collection", "Great gift", "Exactly as pictured", "My kids love it", "Even better in person", "Five stars", "Adorable"}
		bodies = []string{"This is exactly what a {noun} should be. Great quality!", "Bought this as a gift and it was a huge hit.", "Beautifully made, the paint is perfect.",
			"Arrived quickly and looks even better in person.", "My kids won't take a bath without it now.", "Second one I've ordered, the quality is consistent.",
			"Super cute and well packaged. Will order again!", "Love the details on this one."}
	case rating == 3:
		titles = []string{"Cute but small", "Decent", "OK for the price", "Nice, not perfect"}
		bodies = []string{"Nice {noun}, but smaller than I expected.", "Decent quality for the price.", "Cute design, the paint has a few small flaws.", "Took a while to arrive, but it's fine."}
	default:
		titles = []string{"Disappointed", "Not as described", "Broke quickly", "Not worth it"}
		bodies = []string{"The paint started peeling after a week.", "Arrived with a dent and support took days to answer.", "Not worth the price, it feels cheap.", "Colour is nothing like the photo."}
	}
	return fill(pick(r, titles), "noun", noun), fill(pick(r, bodies), "noun", noun)
}

func (g *gen) testimonial(r *rand.Rand) string {
	return fill(pick(r, []string{
		"Best {noun} shop on the internet! Fast shipping and lovely packaging.",
		"I've ordered five times now and every {noun} arrived in perfect condition.",
		"Customer support sorted out my order in minutes. Highly recommend!",
		"My whole office has one of these on their desk now.",
		"The quality is amazing and the gift wrapping was a lovely touch.",
		"Great selection and the prices are fair. Will be back for the holiday collection.",
		"Bought a {noun} for my nephew and ended up keeping one for myself.",
	}), "noun", g.noun())
}

func (g *gen) bio(r *rand.Rand) string {
	return fill(pick(r, []string{
		"{Noun} collector since 2015.", "Bath time enthusiast.", "Proud owner of 40+ {noun}s.", "Gift hunter and {noun} fan.",
		"Just here for the {noun}s.", "Collecting one {noun} per city I visit.", "Mum of two, {noun} addict.", "Designer by day, collector by night.",
	}), "noun", g.noun(), "Noun", titleWords(g.noun()))
}

// note is a short internal remark from a support or operations person.
func note(r *rand.Rand) string {
	return pick(r, []string{
		"Customer asked to update the shipping address.", "Called the carrier, the package is on its way.", "Refund approved after photo of the damage.",
		"Follow up next week.", "Duplicate of an earlier ticket, closing.", "Gift message requested, added to the packing slip.",
		"Address verified with the customer by email.", "Escalated to the warehouse team.", "Customer prefers to be contacted by email.",
		"Waiting for the supplier restock date.", "Checked with finance, invoice resent.", "Replacement shipped with express delivery.",
	})
}

func fill(s string, kv ...string) string {
	for i := 0; i+1 < len(kv); i += 2 {
		s = strings.ReplaceAll(s, "{"+kv[i]+"}", kv[i+1])
	}
	return s
}

// slug turns a name into a file-name slug: "Santa Claus Duck" -> "santa-claus-duck".
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(s) {
		switch {
		case c < unicode.MaxASCII && (unicode.IsLetter(c) || unicode.IsDigit(c)):
			b.WriteRune(c)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// place is one city with everything an address needs. In zip and phone
// patterns, '#' is a digit and '?' an upper-case letter.
type place struct {
	city, state, country, code, zip, phone string
	street                                 func(r *rand.Rand) string
}

func usStreet(r *rand.Rand) string {
	return fmt.Sprintf("%d %s %s", 1+r.IntN(9900), pick(r, []string{"Maple", "Oak", "Cedar", "Pine", "Elm", "Washington", "Lake", "Hill", "Park", "Sunset", "Lincoln", "Madison"}), pick(r, []string{"Street", "Avenue", "Road", "Lane", "Boulevard", "Drive", "Court"}))
}

func ukStreet(r *rand.Rand) string {
	return fmt.Sprintf("%d %s %s", 1+r.IntN(180), pick(r, []string{"High", "Station", "Church", "Victoria", "Mill", "Park", "Queen's", "King's"}), pick(r, []string{"Street", "Road", "Lane", "Close", "Avenue"}))
}

func frStreet(r *rand.Rand) string {
	return fmt.Sprintf("%d %s", 1+r.IntN(120), pick(r, []string{"rue de la Paix", "rue Victor Hugo", "rue de Rivoli", "avenue Jean Jaurès", "rue Lafayette", "boulevard Voltaire", "rue des Écoles"}))
}

func deStreet(r *rand.Rand) string {
	return fmt.Sprintf("%s %d", pick(r, []string{"Hauptstraße", "Schillerstraße", "Gartenweg", "Bahnhofstraße", "Lindenallee", "Goethestraße"}), 1+r.IntN(120))
}

func nlStreet(r *rand.Rand) string {
	return fmt.Sprintf("%s %d", pick(r, []string{"Keizersgracht", "Prinsengracht", "Kalverstraat", "Damrak", "Coolsingel", "Witte de Withstraat"}), 1+r.IntN(400))
}

func auStreet(r *rand.Rand) string {
	return fmt.Sprintf("%d %s %s", 1+r.IntN(400), pick(r, []string{"George", "King", "Collins", "Queen", "Elizabeth", "Bourke", "Ann"}), pick(r, []string{"Street", "Road", "Parade"}))
}

// places is weighted towards the United States, then the store's other markets.
var places = []place{
	{"Austin", "TX", "United States", "US", "787##", "+1-512-555-####", usStreet},
	{"Seattle", "WA", "United States", "US", "981##", "+1-206-555-####", usStreet},
	{"Portland", "OR", "United States", "US", "972##", "+1-503-555-####", usStreet},
	{"Denver", "CO", "United States", "US", "802##", "+1-303-555-####", usStreet},
	{"Boston", "MA", "United States", "US", "021##", "+1-617-555-####", usStreet},
	{"Chicago", "IL", "United States", "US", "606##", "+1-312-555-####", usStreet},
	{"San Diego", "CA", "United States", "US", "921##", "+1-619-555-####", usStreet},
	{"Brooklyn", "NY", "United States", "US", "112##", "+1-718-555-####", usStreet},
	{"Atlanta", "GA", "United States", "US", "303##", "+1-404-555-####", usStreet},
	{"Phoenix", "AZ", "United States", "US", "850##", "+1-602-555-####", usStreet},
	{"Minneapolis", "MN", "United States", "US", "554##", "+1-612-555-####", usStreet},
	{"Nashville", "TN", "United States", "US", "372##", "+1-615-555-####", usStreet},
	{"Toronto", "ON", "Canada", "CA", "M5V #?#", "+1-416-555-####", usStreet},
	{"Vancouver", "BC", "Canada", "CA", "V6B #?#", "+1-604-555-####", usStreet},
	{"London", "England", "United Kingdom", "GB", "SW1? #??", "+44 20 7946 0###", ukStreet},
	{"Manchester", "England", "United Kingdom", "GB", "M# #??", "+44 161 496 0###", ukStreet},
	{"Bristol", "England", "United Kingdom", "GB", "BS# #??", "+44 117 496 0###", ukStreet},
	{"Paris", "Île-de-France", "France", "FR", "7501#", "+33 1 ## ## ## ##", frStreet},
	{"Lyon", "Auvergne-Rhône-Alpes", "France", "FR", "6900#", "+33 4 ## ## ## ##", frStreet},
	{"Berlin", "Berlin", "Germany", "DE", "101##", "+49 30 #######", deStreet},
	{"Munich", "Bavaria", "Germany", "DE", "803##", "+49 89 #######", deStreet},
	{"Amsterdam", "North Holland", "Netherlands", "NL", "101# ??", "+31 20 ### ####", nlStreet},
	{"Sydney", "NSW", "Australia", "AU", "2000", "+61 2 #### ####", auStreet},
	{"Melbourne", "VIC", "Australia", "AU", "3000", "+61 3 #### ####", auStreet},
}

// pattern expands '#' to digits and '?' to upper-case letters.
func pattern(r *rand.Rand, p string) string {
	b := []byte(p)
	for i, c := range b {
		switch c {
		case '#':
			b[i] = byte('0' + r.IntN(10))
		case '?':
			b[i] = byte('A' + r.IntN(26))
		}
	}
	return string(b)
}

// locale is the address of the person behind one object, drawn once so that
// city, state, zip, country and phone agree.
type locale struct {
	place
	street, zip, phone string
}

func (c *genCtx) locale() *locale {
	if c.loc == nil {
		p := places[c.r.IntN(len(places))]
		c.loc = &locale{place: p, street: p.street(c.r), zip: pattern(c.r, p.zip), phone: pattern(c.r, p.phone)}
	}
	return c.loc
}

// privileged roles are rare: a store has a handful of staff for thousands of customers.
var privileged = map[string]bool{"admin": true, "administrator": true, "superuser": true, "staff": true, "owner": true, "root": true, "moderator": true, "manager": true, "support": true}

func pickRole(r *rand.Rand, roles []any) any {
	var plain, priv []any
	for _, x := range roles {
		if s, ok := x.(string); ok && privileged[strings.ToLower(s)] {
			priv = append(priv, x)
		} else {
			plain = append(plain, x)
		}
	}
	switch {
	case len(plain) == 0:
		return pick(r, priv)
	case len(priv) > 0 && r.IntN(80) == 0:
		return pick(r, priv)
	case r.IntN(5) == 0:
		return pick(r, plain)
	}
	return plain[0]
}
