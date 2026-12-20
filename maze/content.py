"""Partner Hub content, generated deterministically so every URL is stable across visits."""

import json
from datetime import datetime, timedelta, timezone

from .rng import DeterministicRng

BIN = "duckctl"
DAY = timedelta(days=1)
REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"]

SECTIONS = [
    {
        "slug": "getting-started",
        "title": "Getting Started",
        "blurb": "Install the partner CLI, connect a storefront and learn the account layout.",
        "topics": ["quickstart", "cli-authentication-flow", "partner-manifest-reference"],
    },
    {
        "slug": "authentication",
        "title": "Authentication & SSO",
        "blurb": "Single sign-on, partner API keys and automated staff provisioning.",
        "topics": ["saml-sso-configuration", "partner-api-keys", "scim-staff-provisioning"],
    },
    {
        "slug": "catalog",
        "title": "Catalog & Inventory",
        "blurb": "Bulk product import, stock synchronisation and wholesale pricing.",
        "topics": ["bulk-product-import", "inventory-sync", "wholesale-pricing-rules"],
    },
    {
        "slug": "orders",
        "title": "Orders",
        "blurb": "Order ingestion, refunds and the manual fraud review queue.",
        "topics": ["order-ingestion", "refunds-and-returns", "fraud-review-queue"],
    },
    {
        "slug": "fulfillment",
        "title": "Fulfillment",
        "blurb": "Warehouse routing, carrier accounts and dropshipping.",
        "topics": ["warehouse-routing", "carrier-accounts", "dropship-partners"],
    },
    {
        "slug": "payouts",
        "title": "Payouts & Billing",
        "blurb": "Payout schedules, commissions and invoicing.",
        "topics": ["payout-schedule", "commission-reports", "tax-and-invoicing"],
    },
    {
        "slug": "security",
        "title": "Security",
        "blurb": "Staff roles, secrets rotation and data location controls.",
        "topics": ["rbac-partner-roles", "secrets-rotation-schedule", "data-residency"],
    },
    {
        "slug": "webhooks",
        "title": "Webhooks",
        "blurb": "Event delivery, signatures and retry behaviour.",
        "topics": ["webhook-signature-verification", "event-types-reference", "delivery-retries"],
    },
]

# settings: (key, default, max, scope)
TOPICS: dict[str, dict] = {
    "quickstart": dict(
        title="Quickstart", feature="your first storefront connection",
        goal="connect a storefront and start receiving Example Store wholesale orders in a few minutes",
        cli="connect", settings=[("min_stock_buffer", 5, 500, "Store"), ("sandbox", True, "—", "Store")],
    ),
    "cli-authentication-flow": dict(
        title="CLI Authentication", feature="CLI authentication",
        goal="sign in from a terminal or a CI runner without storing long-lived credentials",
        cli="auth", settings=[("session_ttl_hours", 12, 168, "User"), ("device_flow", True, "—", "Partner")],
    ),
    "partner-manifest-reference": dict(
        title="Partner Manifest Reference", feature="the partner manifest",
        goal="describe storefronts, warehouses and sync rules in a single file committed with your code",
        cli="config", settings=[("sync_workers", 4, 64, "Store"), ("sync_interval", "5m", "60m", "Store")],
    ),
    "saml-sso-configuration": dict(
        title="SAML 2.0 Single Sign-On", feature="SAML single sign-on",
        goal="let staff sign in to the Partner Hub through Okta, Entra ID or Google Workspace",
        cli="sso", settings=[("enforce_sso", False, "—", "Partner"), ("clock_skew_seconds", 120, 300, "Partner")],
    ),
    "partner-api-keys": dict(
        title="Partner API Keys", feature="partner API keys",
        goal="give integrations and internal tools scoped, short-lived access to the Partner API",
        cli="keys", settings=[("ttl_seconds", 3600, 86400, "Key"), ("max_active_keys", 20, 200, "Partner")],
    ),
    "scim-staff-provisioning": dict(
        title="SCIM Staff Provisioning", feature="SCIM provisioning",
        goal="create, update and deactivate staff accounts automatically from your identity provider",
        cli="scim", settings=[("deprovision_action", "suspend", "—", "Partner"), ("sync_interval_minutes", 40, 1440, "Partner")],
    ),
    "bulk-product-import": dict(
        title="Bulk Product Import", feature="bulk product import",
        goal="upload thousands of SKUs from a CSV or JSON feed in a single job",
        cli="import", settings=[("max_rows_per_job", 10000, 250000, "Store"), ("dry_run", True, "—", "Job")],
    ),
    "inventory-sync": dict(
        title="Inventory Sync", feature="inventory sync",
        goal="keep stock levels in your warehouse system and on Example Store identical",
        cli="inventory", settings=[("sync_interval_seconds", 300, 3600, "Store"), ("oversell_guard", True, "—", "Store")],
    ),
    "wholesale-pricing-rules": dict(
        title="Wholesale Pricing Rules", feature="wholesale pricing rules",
        goal="apply tiered discounts per customer group without editing every product",
        cli="pricing", settings=[("max_discount_percent", 30, 80, "Rule"), ("rounding", "0.99", "—", "Store")],
    ),
    "order-ingestion": dict(
        title="Order Ingestion", feature="order ingestion",
        goal="pull new Example Store orders into your OMS as soon as they are paid",
        cli="orders", settings=[("batch_size", 100, 1000, "Store"), ("ack_timeout_seconds", 60, 600, "Store")],
    ),
    "refunds-and-returns": dict(
        title="Refunds & Returns", feature="refunds and returns",
        goal="approve returns, issue refunds and restock items from one workflow",
        cli="returns", settings=[("return_window_days", 30, 90, "Store"), ("auto_restock", False, "—", "Store")],
    ),
    "fraud-review-queue": dict(
        title="Fraud Review Queue", feature="the fraud review queue",
        goal="hold risky orders for manual review before they are fulfilled",
        cli="review", settings=[("risk_threshold", 0.7, 1, "Store"), ("hold_hours", 24, 72, "Store")],
    ),
    "warehouse-routing": dict(
        title="Warehouse Routing", feature="warehouse routing",
        goal="ship each order from the closest warehouse that has every item in stock",
        cli="routing", settings=[("split_shipments", False, "—", "Store"), ("max_warehouses", 3, 10, "Order")],
    ),
    "carrier-accounts": dict(
        title="Carrier Accounts", feature="carrier accounts",
        goal="buy labels with your own UPS, DHL or Colissimo contract rates",
        cli="carriers", settings=[("default_service", "ground", "—", "Store"), ("insure_above_usd", 100, 5000, "Store")],
    ),
    "dropship-partners": dict(
        title="Dropship Partners", feature="dropshipping",
        goal="forward orders for selected SKUs directly to a supplier",
        cli="dropship", settings=[("forward_delay_minutes", 15, 240, "Supplier"), ("notify_customer", True, "—", "Supplier")],
    ),
    "payout-schedule": dict(
        title="Payout Schedule", feature="payouts",
        goal="choose when and where Example Store sends your wholesale revenue",
        cli="payouts", settings=[("payout_interval", "weekly", "—", "Partner"), ("minimum_payout_usd", 50, "—", "Partner")],
    ),
    "commission-reports": dict(
        title="Commission Reports", feature="commission reports",
        goal="reconcile platform fees and commissions against every payout",
        cli="reports", settings=[("report_granularity", "daily", "—", "Partner"), ("currency", "USD", "—", "Partner")],
    ),
    "tax-and-invoicing": dict(
        title="Tax & Invoicing", feature="invoicing",
        goal="generate compliant invoices and VAT reports for each market you sell in",
        cli="invoices", settings=[("invoice_prefix", "DS-", "—", "Partner"), ("vat_mode", "inclusive", "—", "Store")],
    ),
    "rbac-partner-roles": dict(
        title="Roles & Permissions", feature="role-based access control",
        goal="decide who can edit products, issue refunds or change payout details",
        cli="roles", settings=[("default_role", "viewer", "—", "Partner"), ("max_custom_roles", 20, 100, "Partner")],
    ),
    "secrets-rotation-schedule": dict(
        title="Secrets Rotation", feature="secrets rotation",
        goal="rotate API keys and webhook secrets on a schedule without downtime",
        cli="secrets", settings=[("rotation_days", 30, 365, "Secret"), ("grace_period_hours", 24, 168, "Secret")],
    ),
    "data-residency": dict(
        title="Data Residency", feature="data residency",
        goal="keep customer and order data inside a specific geography",
        cli="residency", settings=[("primary_region", "eu-west-1", "—", "Partner"), ("allow_cross_region_backups", False, "—", "Partner")],
    ),
    "webhook-signature-verification": dict(
        title="Verifying Webhook Signatures", feature="webhook signatures",
        goal="confirm that an incoming event was sent by Example Store and was not replayed or forged",
        cli="webhooks", settings=[("tolerance_seconds", 300, 900, "Endpoint"), ("signing_algorithm", "hmac-sha256", "—", "Endpoint")],
    ),
    "event-types-reference": dict(
        title="Event Types", feature="event subscriptions",
        goal="choose which order, stock and payout events are delivered to each endpoint",
        cli="events", settings=[("max_subscriptions", 25, 250, "Endpoint"), ("include_payload", True, "—", "Endpoint")],
    ),
    "delivery-retries": dict(
        title="Delivery Retries", feature="webhook retries",
        goal="make sure no event is lost when your endpoint is briefly unavailable",
        cli="deliveries", settings=[("max_retries", 5, 12, "Endpoint"), ("dead_letter_days", 7, 30, "Endpoint")],
    ),
}

TOPIC_SLUGS = list(TOPICS)


def cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def k(x) -> str:
    return f"`{x}`"


def fmt(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return json.dumps(v) if isinstance(v, str) else str(v)


def title_from_slug(slug: str) -> str:
    if slug in TOPICS:
        return TOPICS[slug]["title"]
    return " ".join(cap(w) for w in slug.replace("_", "-").split("-") if w) or "Overview"


def section_of(topic: str) -> dict:
    return next(s for s in SECTIONS if topic in s["topics"])


def find_section(slug: str) -> dict | None:
    return next((s for s in SECTIONS if s["slug"] == slug), None)


class Ctx(dict):
    __getattr__ = dict.__getitem__


def topic_ctx(slug: str, rng: DeterministicRng, site: dict) -> Ctx:
    t = TOPICS[slug]
    sec = section_of(slug)
    a = t["settings"][0]
    b = t["settings"][1] if len(t["settings"]) > 1 else a
    return Ctx(
        **t,
        slug=slug,
        sec=sec,
        F=t["feature"],
        Fc=cap(t["feature"]),
        s1=a[0], d1=a[1], s2=b[0], d2=b[1],
        region=rng.choice(REGIONS),
        bin=BIN,
        site=site["name"],
        api=site["api"],
        res=slug.replace("-", "_"),
        scope=f"{sec['slug'].replace('-', '_')}:write",
        n=rng.int,
    )


INTRO = [
    lambda c: f"{c.Fc} lets you {c.goal}. It is available to every approved partner and can be configured from the Partner Hub, the CLI or the Terraform provider.",
    lambda c: f"Use {c.F} to {c.goal}. This page covers how it works, how to set it up and the limits that apply to production storefronts.",
    lambda c: f"{c.Fc} helps partners {c.goal}. You can enable it per storefront, and most settings can be changed without contacting your account manager.",
]

DETAILS = [
    lambda c: f"When you apply a change, the Partner API validates it and propagates it to every storefront in the region. Propagation usually completes in under {c.n(8, 30)} seconds.",
    lambda c: f"Changes to {k(c.s1)} take effect on the next sync cycle. Jobs that are already running keep the previous value until they finish.",
    lambda c: f"{k(c.s1)} defaults to {k(fmt(c.d1))}. Only change it if your volume consistently hits the default, and test the impact on a sandbox storefront first.",
    lambda c: f"{c.Fc} is scoped to a single storefront. If you operate several storefronts, repeat the configuration for each one or manage it centrally with the Terraform provider.",
    lambda c: f"Every change is written to the partner audit log with the actor, the previous value and the new value, so you can see who changed {k(c.s2)} and when.",
    lambda c: f"You can inspect the active configuration at any time with {k(f'{c.bin} {c.cli} describe')}. The output includes the revision number and the time it was applied.",
    lambda c: f"The API exposes the same settings under {k(f'/api/v2/stores/{{id}}/{c.cli}')}. Requests need a key with the {k(c.scope)} scope.",
    lambda c: f"For partners selling in several regions, the setting is applied region by region, starting with the primary region. A failed region is retried automatically {c.n(3, 5)} times.",
]

CAVEATS = [
    lambda c: f"{c.Fc} is not available on storefronts still connected through the legacy v1 integration. Migrate first; the Partner Hub shows a banner when a migration is pending.",
    lambda c: f"If you set {k(c.s2)} both in the Partner Hub and in Terraform, the most recent write wins. Pick one source of truth to avoid drift.",
    lambda c: "Changes made during an active incident on the status page may take longer than usual to propagate.",
    lambda c: f"Partners on the Starter tier can read the configuration but cannot change {k(c.s1)}. Upgrade to the Flock tier to edit it.",
]

FAQ = [
    lambda c: (f"The CLI returns {k('403 insufficient_scope')}", f"The key you are using does not include the {k(c.scope)} scope. Create a new key with that scope, or ask a partner owner to update your role."),
    lambda c: ("My change does not seem to apply", f"Run {k(f'{c.bin} {c.cli} describe --region {c.region}')} and check the {k('revision')} field. If it has not changed, the request was rejected and the reason is recorded in the audit log."),
    lambda c: (f"Requests fail with {k('429 Too Many Requests')}", f"You have exceeded the rate limit for your key. Retry with exponential backoff and honour the {k('Retry-After')} header."),
    lambda c: ("Terraform shows a diff on every plan", f"This usually means {k(c.s2)} is also edited in the Partner Hub. Remove the manual override, or add the attribute to {k('ignore_changes')}."),
    lambda c: (f"Can I roll back a change to {c.F}?", f"Yes. Run {k(f'{c.bin} {c.cli} history')} to list previous revisions, then {k(f'{c.bin} {c.cli} rollback <revision>')}."),
]

PREREQS = [
    lambda c: "An approved Example Store partner account.",
    lambda c: "The Owner or Admin role on that account.",
    lambda c: f"The {c.bin} CLI, version 2.{c.n(2, 9)} or later.",
    lambda c: f"A partner API key with the {k(c.scope)} scope.",
    lambda c: "Terraform 1.5 or later if you manage configuration as code.",
]


def code_blocks(c: Ctx, rng: DeterministicRng) -> list[dict]:
    cli = "\n".join([
        f"$ {c.bin} login",
        f"$ {c.bin} store use st_main",
        f"$ {c.bin} {c.cli} enable --region {c.region}",
        f"$ {c.bin} {c.cli} set {c.s1}={fmt(c.d1)}",
        f"$ {c.bin} {c.cli} describe",
    ])
    tf_lines = [
        f'resource "example_store_{c.res}" "main" {{',
        "  store_id = var.store_id",
        f'  region   = "{c.region}"',
        f"  {c.s1} = {fmt(c.d1)}",
    ]
    if c.s2 != c.s1:
        tf_lines.append(f"  {c.s2} = {fmt(c.d2)}")
    tf_lines.append("}")
    body = {c.s1: c.d1}
    if c.s2 != c.s1:
        body[c.s2] = c.d2
    api = "\n".join([
        f"curl -X PATCH {c.api}/stores/$STORE_ID/{c.cli} \\",
        '  -H "Authorization: Bearer $PARTNER_KEY" \\',
        '  -H "Content-Type: application/json" \\',
        f"  -d '{json.dumps(body)}'",
    ])
    second = {"label": "Terraform", "code": "\n".join(tf_lines)} if rng.chance(50) else {"label": "API", "code": api}
    return [{"label": "CLI", "code": cli}, second]


def build_doc_page(slug: str, rng: DeterministicRng, site: dict) -> dict:
    c = topic_ctx(slug, rng, site)
    return {
        "ctx": c,
        "intro": rng.choice(INTRO)(c),
        "prereqs": [f(c) for f in rng.sample(PREREQS, 3)],
        "steps": [
            f"Sign in with {k(f'{c.bin} login')} and select the storefront with {k(f'{c.bin} store use <name>')}.",
            f"Enable {c.F} with {k(f'{c.bin} {c.cli} enable')}. Add {k(f'--region {c.region}')} if you sell in several regions.",
            f"Set {k(c.s1)} to a value that matches your volume. The default is {k(fmt(c.d1))}.",
            f"Confirm the new revision with {k(f'{c.bin} {c.cli} describe')}.",
        ],
        "details": [f(c) for f in rng.sample(DETAILS, 4)],
        "code": code_blocks(c, rng),
        "settings": TOPICS[slug]["settings"],
        "caveat": rng.choice(CAVEATS)(c),
        "faq": [f(c) for f in rng.sample(FAQ, 3)],
    }


GUIDE_STAGES = [
    "Overview and architecture", "Prerequisites", "Preparing the storefront", "Initial configuration",
    "Validating in the sandbox", "Rolling out to production", "Monitoring and alerting", "Handling failures",
    "Performance tuning", "Hardening for compliance", "Automating with Terraform", "Migration checklist",
]

GUIDE_PARAS = [
    lambda c, st: f"This part of the guide focuses on {st.lower()}. By the end, you will have {c.F} configured in a way that you can reproduce across storefronts.",
    lambda c, st: f"We use a sandbox storefront called {k('st_sandbox')} in {k(c.region)} for the examples. Replace it with your own storefront when you run the commands.",
    lambda c, st: f"Before going further, check that {k(f'{c.bin} {c.cli} describe')} returns a revision number. If the command fails, go back to the previous part and confirm that the CLI is authenticated.",
    lambda c, st: f"A common mistake at this stage is to change {k(c.s1)} and {k(c.s2)} in the same revision. Change one at a time so you can tell which one caused a regression.",
    lambda c, st: f"Partners with strict change management usually open a pull request for each step and let CI run {k(f'{c.bin} {c.cli} plan')} before merging.",
    lambda c, st: f"Watch order error rates and sync latency for at least {c.n(10, 30)} minutes after each change. The default Partner Hub dashboards already include both charts.",
    lambda c, st: f"If something goes wrong, {k(f'{c.bin} {c.cli} rollback')} restores the previous revision in under a minute. Rolling back does not affect unrelated settings.",
    lambda c, st: f"For larger teams, we recommend managing {c.F} with the Terraform provider and keeping the Partner Hub read-only for most staff.",
]


def guide_part_count(rng: DeterministicRng) -> int:
    return rng.int(4, 12)


def guide_stage(part: int) -> str:
    return GUIDE_STAGES[(part - 1) % len(GUIDE_STAGES)]


def build_guide_part(slug: str, part: int, rng: DeterministicRng, site: dict) -> dict:
    c = topic_ctx(slug, rng, site)
    stage = guide_stage(part)
    return {
        "ctx": c,
        "stage": stage,
        "paragraphs": [f(c, stage) for f in rng.sample(GUIDE_PARAS, rng.int(4, 6))],
        "checklist": [
            f"{c.Fc} is enabled on {k('st_sandbox')}.",
            f"{k(c.s1)} is set and committed to version control.",
            "An alert is configured for failed syncs.",
        ],
        "code": code_blocks(c, rng)[0],
    }


NOTE_TEMPLATES = {
    "Added": [
        lambda c: f"Added the {k(c.s2)} setting to {c.F}.",
        lambda c: f"{c.Fc} is now available in {k(c.region)}.",
        lambda c: f"New {k(f'{c.bin} {c.cli} history')} command lists previous revisions.",
    ],
    "Improved": [
        lambda c: f"Changes to {c.F} now propagate up to {c.n(20, 60)}% faster.",
        lambda c: f"{k(f'{c.bin} {c.cli} describe')} now shows who applied the last revision.",
        lambda c: f"The Partner Hub page for {c.F} loads faster for partners with many storefronts.",
    ],
    "Fixed": [
        lambda c: f"Fixed an issue where {k(c.s1)} was ignored when set from Terraform.",
        lambda c: f"Fixed a race condition that could make {c.F} show a stale status in the Partner Hub.",
        lambda c: f"Fixed incorrect validation of {k(c.s2)} values containing uppercase characters.",
    ],
    "Deprecated": [
        lambda c: f"The v1 endpoint for {c.F} is deprecated and will be removed in the next major release.",
    ],
}


def build_releases(now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    releases, date, major, minor, i = [], datetime(2023, 3, 7, tzinfo=timezone.utc), 1, 0, 0
    while date <= now:
        releases.append({"version": f"{major}.{minor}", "slug": f"v{major}-{minor}", "date": date})
        i += 1
        date += DAY * (14 + (i * 7) % 4)
        minor += 1
        if major == 1 and minor > 46:
            major, minor = 2, 0
    return releases[::-1]


def build_release_notes(rng: DeterministicRng, site: dict) -> list[dict]:
    kinds = ["Added", "Improved", "Fixed", "Fixed", "Improved", "Deprecated"]
    items = []
    for i in range(rng.int(3, 6)):
        kind = kinds[i % len(kinds)]
        slug = rng.choice(TOPIC_SLUGS)
        c = topic_ctx(slug, rng, site)
        items.append({"kind": kind, "slug": slug, "text": rng.choice(NOTE_TEMPLATES[kind])(c)})
    return items


COMPONENTS = ["Partner API", "Partner Hub", "Order ingestion", "Inventory sync", "Webhooks", "Payouts", "Label printing", "Storefront checkout"]

INCIDENT_TITLES = [
    lambda comp, r: f"Elevated error rates on {comp}",
    lambda comp, r: f"Increased latency for {comp} in {r}",
    lambda comp, r: f"Delayed {comp.lower()} processing",
    lambda comp, r: f"Partial {comp} outage in {r}",
]

CAUSES = [
    "a configuration change to an internal load balancer",
    "an expired intermediate certificate on an internal service",
    "a database failover that took longer than expected",
    "a capacity shortfall after an unusually large holiday traffic spike",
    "a faulty deploy of the order router",
    "an upstream carrier API outage",
]


def build_incidents(rng: DeterministicRng, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    out, date, inc_id = [], datetime(2023, 2, 2, 9, tzinfo=timezone.utc), 1001
    while date <= now - DAY:
        out.append({"id": inc_id, "date": date + timedelta(hours=rng.int(0, 20)), "component": rng.choice(COMPONENTS)})
        inc_id += 1
        date += DAY * rng.int(5, 15)
    return out[::-1]


def build_incident_detail(incident: dict, rng: DeterministicRng) -> dict:
    region = rng.choice(REGIONS)
    cause = rng.choice(CAUSES)
    t0 = incident["date"]
    identified = t0 + timedelta(minutes=rng.int(8, 40))
    monitoring = identified + timedelta(minutes=rng.int(10, 60))
    resolved = monitoring + timedelta(minutes=rng.int(15, 90))
    comp = incident["component"]
    return {
        "title": rng.choice(INCIDENT_TITLES)(comp, region),
        "severity": rng.choice(["Minor", "Minor", "Major"]),
        "region": region,
        "duration_min": int((resolved - t0).total_seconds() // 60),
        "timeline": [
            (resolved, "Resolved", "This incident has been resolved. Error rates and latency are back to normal levels."),
            (monitoring, "Monitoring", "A fix has been deployed and we are monitoring the results."),
            (identified, "Identified", f"The issue has been traced to {cause}. We are rolling out a fix."),
            (t0, "Investigating", f"We are investigating reports of degraded performance affecting {comp} in {region}."),
        ],
        "summary": (
            f"Between {t0:%H:%M} and {resolved:%H:%M} UTC, some partners in {region} experienced degraded "
            f"{comp.lower()} performance. The root cause was {cause}. We have added monitoring to detect this "
            f"condition earlier and updated our runbook."
        ),
    }


def search_topics(q: str) -> list[str]:
    terms = [w for w in q.lower().split() if len(w) > 1]
    if not terms:
        return []
    scored = []
    for slug, t in TOPICS.items():
        hay = f"{t['title']} {t['feature']} {t['goal']} {t['cli']} {' '.join(s[0] for s in t['settings'])}".lower()
        score = sum(1 for w in terms if w in hay)
        if score:
            scored.append((score, slug))
    return [slug for _, slug in sorted(scored, key=lambda x: -x[0])]
