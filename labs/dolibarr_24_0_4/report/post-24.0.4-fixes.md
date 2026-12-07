# Dolibarr 24.0.4 — three post-release fixes: what holds up and what does not

Three commits landed on `master` after 24.0.4 was published. They were pulled
while looking for further reproducible issues in the same image. **One is a real
vulnerability; two are functional bugs the vendor fixed and the commit messages
call "FIX", which is easy to misread as "security fix".**

Recording all three, including the two that do not hold, is the point: the
distinction was only settled by measurement.

| commit | subject | is it a vulnerability? | verified |
|---|---|---|---|
| `bfaef2fc` | do not expose the SQL query in `Commande::fetch` error | **yes** — unauthenticated info leak | reproduced, capture below |
| `54cfb372` | Webhook API: admin only | **no** — feature was broken for everyone | measured: admin also 403 |
| `def12f0e` | `/tasks/{id}/timespent` checked wrong feature | **no** — permission check fails closed | measured + code path |

---

## 1. `bfaef2fc` — unauthenticated SQL disclosure on the public payment page

**This one is real and needs no credentials.**

Upstream issue [#44000](https://github.com/Dolibarr/dolibarr/issues/44000), fix
`bfaef2fc`. The public, unauthenticated payment page
`public/payment/newpayment.php` fetches the referenced order; when that fails it
prints the object's `error` property verbatim, and `Commande::fetch()` had the
SQL statement in it (`commande.class.php:2161` in 24.0.4):

```php
$this->error = 'Order with id '.$id.' not found sql='.$sql;
```

The fix deletes `' sql='.$sql`.

### What was measured

Pre-conditions: the payment page must have at least one online payment module
active, or the script exits at line 400 before reaching the order fetch. Stripe
was enabled for this test — see §4 for why that matters to the claim.

```
GET /public/payment/newpayment.php?source=order&ref=SPECIMEN&securekey=<sha1(md5(token+"order"+"SPECIMEN"))>
HTTP 200
```

Response body contains:

```
Order with id 0 not found sql=SELECT c.rowid, c.entity, c.date_creation, c.ref,
c.fk_soc, c.fk_user_author, c.fk_user_valid, c.fk_user_modif, c.fk_statut as status,
c.amount_ht, c.total_ht, c.total_ttc, c.total_tva, c.localtax1 as total_localtax1, ...
FROM llx_commande as c LEFT JOIN llx_c_payment_term as cr ... WHERE c.entity IN (1)
AND c.ref = 'SPECIMEN'

A technical error occurred. Please, contact administrator to following email
ERRORNEWPAYMENT-20261207024500
```

So: the full `SELECT`, the table and column names, the entity filter, an
internal error code, and the administrator contact address — to an
unauthenticated caller.

### Scope — what this is and is not

- **Disclosure only.** It hands out schema and an internal error id. It does not
  execute anything, and the `ref` value is escaped into the query, so there is
  no injection here.
- **It needs a valid `securekey`.** The page verifies
  `sha1(md5(PAYMENT_SECURITY_TOKEN . source . ref))`. `PAYMENT_SECURITY_TOKEN` is
  generated at install and is not guessable. `PAYMENT_SECURITY_ACCEPT_ANY_TOKEN`
  is off by default, so this is **not** reachable by a blind attacker who has no
  link.
- **The realistic path is a stale link.** Payment links are handed to customers.
  A customer reopening a link for an order that has since been deleted sees the
  SQL dump. That is a genuine leak of internal detail to an untrusted party, and
  it is why the vendor treated it as worth fixing — but it is not
  "unauthenticated attacker reads the database".
- **No CVE.** It is filed as a bug, and the impact supports that.

Stating the `securekey` requirement is not a technicality: without it the finding
would be overstated by a category. The test above computed the key from the
instance's own token, which a real attacker does not have.

---

## 2. `54cfb372` — Webhook API "admin only": a feature that was simply broken

The commit reads like a hardening fix — every `hasRight('webhook',
'webhook_target', …)` becomes `empty(DolibarrApiAccess::$user->admin)`. The
natural reading is "before, non-admins could reach it". That reading is wrong.

`modWebhook` declares **no permissions at all**. Measured in the container:

```
rights count=0
Array ( )
```

So `hasRight('webhook','webhook_target','read')` cannot be true for anyone. The
endpoint refused everybody:

| caller | `GET /api/index.php/webhook` |
|---|---|
| admin (`DOLAPIKEY` of an admin) | **403** |
| low-privilege user | **403** |
| control: `GET /api/index.php/users`, admin | 200 |
| control: `GET /api/index.php/users`, low-priv | 403 |

The control rows show the API and the permission system work normally. The
webhook rows show the check failing for everyone, not a bypass for some.

The fix **widens** access (from "nobody" to "admins"). It is a functional fix,
not a security fix. **Not a vulnerability; nothing to reproduce.**

---

## 3. `def12f0e` — `/tasks/{id}/timespent` checked `'tasks'`: fails closed

`getTimespent()` and `getRoles()` passed `'tasks'` to `_checkAccessToResource()`
while every sibling endpoint passes `'task'`. In
`checkUserAccessToObject()` (`security.lib.php`) only these are mapped:

```php
if ($feature == 'task' || $feature == 'projet_task') {
    $feature = 'project_task';
    $dbtablename = 'projet_task';
}
```

`'tasks'` is not mapped, so it falls through to the default rule, which builds
`SELECT … FROM llx_tasks` — a table that does not exist. The code path then
does:

```php
if ($sql) {
    $resql = $db->query($sql);
    if ($resql) { ... }
    else {
        dol_syslog("Bad forged sql ...");
        return false;          // <- SQL failure -> refuse
    }
}
```

A failed query **denies**. So the bug made these two routes answer 403 to users
who should have been allowed — a false negative, not a bypass. The fix changes
`'tasks'` to `'task'`, which **widens** access to the correct users.

**Not a vulnerability; nothing to reproduce.**

---

## 4. Environmental pre-conditions found while testing

These cost real time and are worth recording, because a reader re-running this
will hit them:

| What | Effect |
|---|---|
| REST API module off by default | `/api/index.php/*` returns **HTTP 200** with body `Module Api must be enabled`. A status-code test scores this as success. |
| `login` API disabled by default | `POST /api/index.php/login` → 403. Use `DOLAPIKEY` instead. |
| DOLAPIKEY must be set on the user row | otherwise every call is anonymous and 403. |
| `/webhooks` (plural) → 501 | the route is `/webhook`; the plural only exists in the error text. |
| Enabling a module by writing `MAIN_MODULE_*` into `llx_const` does **not** register its permissions | use `activateModule()`, or `llx_rights_def` stays empty and every `hasRight()` fails. This is what made the webhook result look confusing at first. |
| Payment page needs an active payment module | `newpayment.php` exits at line 400 before the order fetch; Stripe had to be enabled to reach the vulnerable code. |

The fifth row is the one that matters methodologically: two different ways of
"enabling a module" give different behaviour, and picking the wrong one silently
changes the result of the test.

---

## 5. Bottom line

Of the three post-24.0.4 fixes examined:

- **1 is an unauthenticated information disclosure** (`bfaef2fc`), real but
  limited: schema + error id + admin email, gated behind a valid payment link.
- **2 are functional bugs** whose commit messages read like security fixes.
  Both were verified by measurement, not by reading the message.

None of them is a second critical. The image's high-severity issues remain the
two already documented: CVE-2026-142691 (DAV) and the `hashp` file read.
