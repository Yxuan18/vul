# yii2mod/yii2-editable — PHP object injection in `EditableAction::findModelOrCreate()`

**Target:** `yii2mod/yii2-editable`, `EditableAction.php`, line 110.
**Class:** CWE-502 Deserialization of Untrusted Data.
**Proposed severity:** CVSS 3.1 5.4 (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`) — see
[Severity](#severity) for what moves this number and in which direction.
**Disclosure state:** not submitted to a CNA or to the vendor at the time of
writing. See [Disclosure](#disclosure).

## Summary

`EditableAction` accepts an inline-edit request and takes the record's primary
key from a POST parameter named `pk`. It base64-decodes that parameter and
passes the result straight to `unserialize()` with no `allowed_classes` list:

```php
$pk = unserialize(base64_decode(Yii::$app->request->post('pk')));
$class = $this->modelClass;
$model = $class::findOne(is_array($pk) ? $pk : [$this->pkColumn => $pk]);
```

On PHP 7.x this instantiates arbitrary classes named in the payload, running
their constructors and `__wakeup()` methods. The package is a Yii2 extension
that hosts register as a per-model action, so the endpoint is part of the normal
application surface, not an optional debug route.

The defect is present on the package's current master (`2020-01-04`,
`Merge pull request #14`); it was not introduced by a downstream fork.

## What was measured, and what was not

Measured against a host application (`weison-tech/yii2-cms`, commit
`64888f281cbf52e4cf3677da8509beaccc73d5b7`) that registers this action as
`change-sort` on eight controllers. PHP 7.4, Yii 2.0.19, `mod_php`.

| Claim | Status |
|---|---|
| `unserialize()` receives and parses attacker-controlled bytes | **measured** |
| A named object is actually instantiated (`__wakeup`/constructor run) | **measured** |
| Result reaches a dangerous sink in this dependency set | **not achieved** |
| Any host using this action is exploitable for RCE | **not measured** |

The fourth row matters: this advisory claims object injection, not code
execution. What follows an instantiation is a function of the **host's**
dependency tree, which the package cannot control or enumerate.

## The three-way control

`pk` = base64(payload), posted to `POST /home/admin/banner/change-sort.html`:

| Payload | HTTP | Message |
|---|---|---|
| `2` (scalar) | 400 | `Entity not found by primary key` |
| `a:1:{s:2:"id";i:999999;}` (array) | 400 | `Entity not found by primary key Array` |
| `O:7:"NoSuchX":0:{}` (unknown class) | 500 | `__PHP_Incomplete_Class … could not be converted to string` |
| `O:40:"Swift_ByteStream_TemporaryFileByteStream":0:{}` | 500 | `Object of class Swift_ByteStream_TemporaryFileByteStream could not be converted to string` |

The scalar and the array both reach the lookup and report a missing row — that
is the endpoint working as intended. The two object payloads change the runtime
type of the value that arrives at the query layer, and the class name in the
second one is autoloaded and constructed. Application log, verbatim:

```
[error][Error] Error: Object of class Swift_ByteStream_TemporaryFileByteStream
could not be converted to string in .../yii2/db/Command.php:316
[error][Error] Error: Object of class __PHP_Incomplete_Class could not be
converted to string in .../yii2/db/Command.php:316
```

An object exists at `PDOStatement::bindValue()`. That is deserialization of
untrusted input with the attacker choosing the class.

## Why this does not become RCE here, stated so it is not overclaimed

The installed tree is Symfony Mailer plus PhpSpreadsheet, roughly 2,386 PHP
files. A three-pass scan of it found:

- **Zero** constructors containing a dangerous sink within the autoloader's
  reach.
- Two magic-method sinks, both `unlink` (`Swift_ByteStream_TemporaryFileByteStream`,
  `PhpSpreadsheet\Shared\XMLWriter`).
- The `unlink` gadget is real: constructed in isolation with the private-scope
  path property, `unset()` deletes the target file.

Over HTTP it does not fire, and the mechanism is specific: `bindValue()`
throws on the object, and `__destruct` only runs at reference count zero. Yii's
exception handler and the `$_POST` array hold the object for the rest of the
request, so destruction is deferred past it — and `mod_php` workers persist, so
it never runs at all. Verified by contrast: under CLI the file is deleted on
every process exit; the same payload sent three times over HTTP leaves the file
present three times.

A host running `php-fpm`, or one whose dependency tree contains a file-write
gadget in autoload scope, would not have that mitigation. **The mitigation is
the deployment, not the package.**

## Severity

Proposed `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L` → **5.4**.

`PR:L` is the honest value for this package: the action is registered on
backend controllers, and in the host measured here it is behind an admin
session. In hosts that place the action on a public controller, `PR:N` applies
and the same vector scores **6.5**; that variant describes the host's routing,
not this package, so it is stated rather than used. `C:N` because nothing here
reads data back to the attacker
— the response carries no exfiltrated content. `I:L/A:L` rather than `:H`
because object destruction alone did not reach a dangerous sink in the tree
tested.

If a CNA scores object injection as `I:H/A:H` on the assumption that a POP chain
exists, that is a defensible modelling choice for an abstract product
description, but this write-up has not demonstrated one and does not claim it.

## Remediation

1. `unserialize($decoded, ['allowed_classes' => false])`. `pk` is a primary key;
   nothing in the legitimate flow needs more than scalar or array.
2. Better, stop serializing: have `EditableColumn` send a JSON-encoded key and
   call `json_decode($pk, true)`. JSON has no class semantics.
3. If array keys must be accepted, validate the decoded value is an array of
   scalars before it reaches the query layer.

## Files

```
README.md   this document
```

Reproduction artifacts stay in the host application's repository rather than
here: this package has no runnable app of its own, and a container is needed to
run it. See `Yxuan18/vul`, `2026/weison-yii2cms-rbac-anon-write/`, whose
`poc/rce.py` and `evidence/FULL-AUDIT.md` (finding N3) carry the container
build, the request sequence and the gadget-scan methodology.

## Disclosure

- **Vendor:** notified 2026-11-29 at
  https://github.com/yii2mod/yii2-editable/issues/18. The last commit is
  2020-01-04; prior to that report the tracker had no issue about
  `unserialize` and a full-text search returned zero results.
- **CNA:** being submitted to VulDB with a CVE request, after the vendor
  notification above.
- **Prior art:** NVD `keywordSearch=yii2-editable` → 0 results. GitHub Advisory
  Database, composer ecosystem, `affects=yii2mod/yii2-editable` → empty. No
  CVE describes this defect as of 2026-11-29.

## Scope

Measured against a local container. The endpoint writes to a database and
filesystem — do not run against a host without its operator's written
permission.
