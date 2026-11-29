# weison-tech/yii2-cms — `ArrayHelper::merge` silently discards a controller's `AccessControl`, leaving its `rules` to a different filter

**Target:** weison-tech/yii2-cms 1.0.2, commit `64888f281cbf52e4cf3677da8509beaccc73d5b7`,
`protected/core/modules/admin/controllers/IndexController.php:50`.
**Class:** CWE-863 Incorrect Authorization.
**Proposed severity:** CVSS 3.1 7.1 (`AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N`).
**Disclosure state:** not submitted to a CNA at the time of writing. This
document is the write-up; see [Disclosure](#disclosure).

## Summary

`IndexController::behaviors()` builds an access filter, then merges it with the
parent's:

```php
$behaviors = [
    'access' => [
        'class' => AccessControl::class,        // yii\filters\AccessControl
        'user' => 'admin',
        'rules' => [
            ['actions' => ['login', 'error'], 'allow' => true],
            ['actions' => [], 'allow' => true, 'roles' => ['@']],
        ],
    ],
    // ... 'verbs' => [...]
];

return ArrayHelper::merge($behaviors, parent::behaviors());
```

`ArrayHelper::merge` lets the **second** argument win on a scalar key. The
parent (`core\modules\admin\components\Controller`) declares its own `access`
entry whose `class` is `core\modules\admin\modules\rbac\filters\AccessControl`.
So the `yii\filters\AccessControl` declared above is discarded — but its
`rules` array survives the merge and is now handed to the **RBAC** filter.

The two filter classes do not read `rules` the same way. The RBAC filter
authorises on `admin->can('/<route>')` and only falls back to
`parent::beforeAction()` — the rule evaluation — when that fails. That fallback
is where the surviving `['actions' => [], 'allow' => true, 'roles' => ['@']]`
rule now sits: it grants any authenticated identity, with no permission lookup.

**Net effect: on `IndexController`, the RBAC permission check is replaced by a
bare "is logged in" check.**

## What was measured

Fresh container, **zero rows in `auth_item` and `auth_assignment`** — no
permission tree configured at all. Identity supplied by a forged admin cookie,
which is a separate, already-published defect (CVE-2026-138096); it is used here
only as a way to obtain an authenticated session.

```
forged identity, no RBAC grants
  /admin.html                            200
  /admin/index/index.html                200
  /admin/index/setting.html              200   <- state-changing page
  /admin/index/ajax-layout-setting.html  200   <- writes arbitrary settings
  /admin/admin/index.html                403   <- control: correctly blocked

controls
  forged identity id=999, setting.html   302   <- nonexistent admin: rejected
  anonymous, setting.html                302   <- no identity: rejected
```

The two controls are what make this attributable to the merge rather than to a
missing global check. `/admin/admin/index.html` returning 403 shows the RBAC
filter is working for other controllers in the same request cycle. The id=999
row shows the session is genuinely authenticated as id 1 and that a bogus id
does not pass.

`/admin/index/setting.html` and `/admin/index/ajax-layout-setting.html` write to
the `setting` table. On a deployment where the permission tree has been
configured — which the project's installation guide instructs operators to do —
a logged-in identity with **no** grants should not reach them.

## Why this is distinct from the published CVEs

Three CVEs cover this application's authorization surface as of 2026-11-27:

| CVE | Mechanism | Filter involved |
|---|---|---|
| CVE-2026-138096 | hard-coded `cookieValidationKey` + `null === null` auth key | none |
| CVE-2026-138097 | `notCheckPermissionAction` lists `admin/rbac/*`; `isActive()` returns false | RBAC filter, **skipped** for one submodule |
| CVE-2026-138098 | `'defaultRoles' => ['guest', 'admin']` | RBAC filter, **default grant** |

This finding is a fourth, independent mechanism: the RBAC filter **runs**, finds
`can()` false, and then falls through to a rule that was written for a different
filter class. It is not a whitelist entry, not a default role, and not an
authentication bypass. Removing the two lines in CVE-2026-138097 and the
`defaultRoles` entry in CVE-2026-138098 does not close it.

## The counter-argument, and why it does not hold

**"This is just the documented default."** The shipped default is genuinely
permissive, and the installation guide tells operators to configure the
permission tree before going to production. If an operator never configures
RBAC, this finding adds nothing — everything is open anyway.

That objection describes the wrong deployment. The finding bites precisely on
the **configured** deployment the guide asks for: an installation that has built
its roles, assigned permissions, and believes `IndexController` is enforcing
them. Misconfiguration is not the claim; silent replacement of a declared
security control is.

**"`roles => ['@']` is intentional."** It is intentional *in the class it was
written for* — `yii\filters\AccessControl`, where it means "the login page and
errors are public, other actions need a session," composed with an `actions`
list. Moved into a filter that also performs permission lookups, the same array
means something strictly weaker than the author wrote. The intent behind the
line is not in dispute; what reached runtime is.

## Severity

Proposed `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N` → **7.1**.

`PR:L` because an authenticated session is required. `I:H` because the reachable
actions write arbitrary settings keys — site name, base URL, mailer
configuration — which is a durable change to the application's behaviour.
`C:L` because the setting form also renders current values.

Scoring this as `PR:N` would require the RBAC-write chain, which is already
covered by CVE-2026-138097; this advisory deliberately does not lean on it.

## Remediation

1. Do not merge behaviors across a class boundary. Build one array and return
   it, or merge in the other order and re-declare the class explicitly.
2. If the parent's behavior must win, drop the now-orphaned `rules` key rather
   than letting it cross over:
   `unset($behaviors['access']['rules']);`
3. Better, make `core\...\filters\AccessControl` reject an inherited `rules`
   array it did not author, so a mis-merge fails loudly instead of silently
   weakening the check.

## Disclosure

- **Vendor:** notified 2026-11-29 at
  https://github.com/weison-tech/yii2-cms/issues/10. The repository is inactive
  — last commit 2020-03-28, no maintainer response on the public tracker since
  2019.
- **CNA:** being submitted to VulDB with a CVE request, after the vendor
  notification above.
- **Prior art:** the three CVEs above. Not a duplicate of any: different file
  (`IndexController.php` vs `web.php` / `common.php` / `AccessControl.php`),
  different mechanism (behavior merge vs whitelist vs default role).

## Scope

Measured against a local container built from the pinned commit. Run against a
host only with its operator's written permission.
