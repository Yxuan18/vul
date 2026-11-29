# weison-tech/yii2-cms — unrestricted class instantiation from a POSTed `ruleName`

**Target:** weison-tech/yii2-cms 1.0.2, commit `64888f281cbf52e4cf3677da8509beaccc73d5b7`,
`protected/core/modules/admin/modules/rbac/models/AuthItemModel.php:124`.
**Class:** CWE-470 Use of Externally-Controlled Input to Select Classes or Code.
**Proposed severity:** CVSS 3.1 4.3 (`AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`) — low
deliberately; see [Severity](#severity).
**Disclosure state:** not submitted to a CNA at the time of writing.

## Summary

When creating a permission item, the model takes a class name from the request
and instantiates it before checking what it is:

```php
public function checkRule()
{
    $name = $this->ruleName;

    if (!$this->manager->getRule($name)) {
        try {
            $rule = Yii::createObject($name);   // line 124 — instantiation first
            if ($rule instanceof Rule) {        // type check second
                ...
            } else {
                $this->addError('ruleName', 'Invalid rule "{value}"');
            }
        } catch (\Exception $exc) {
            $this->addError('ruleName', 'Rule "{value}" does not exists');
        }
    }
}
```

`Yii::createObject($name)` resolves `$name` through the autoloader and calls the
class's constructor with an empty config. There is no `class_exists()` and no
`is_subclass_of()` guard before the call — compare the sibling
`BizRuleModel::classExists()`, which does check both. The type check at line 125
runs **after** the constructor has already executed, so it constrains what is
recorded, not what is run.

## What was measured

The endpoint is reachable anonymously — `admin/rbac/*` sits in
`notCheckPermissionAction`, which is CVE-2026-138097. That published defect is
used here only as the way to reach the sink; it is not the subject of this
advisory.

`POST /admin/rbac/permission/create.html`, no cookie, no session:

| `AuthItemModel[ruleName]` | HTTP | Validation message |
|---|---|---|
| `NoSuchClassXyz` | 200 | `Rule "NoSuchClassXyz" does not exists` |
| `yii\base\Component` | 200 | `Invalid rule "yii\base\Component"` |
| `yii\caching\FileCache` | 200 | `Invalid rule "yii\caching\FileCache"` |
| `core\modules\file\models\File` | 200 | `Invalid rule "core\modules\file\models\File"` |
| `Swift_ByteStream_TemporaryFileByteStream` | 200 | `Invalid rule "Swift_ByteStream_TemporaryFileByteStream"` |

The split between the two messages is the proof. A name the autoloader cannot
resolve throws inside `createObject` and lands in the `catch` — *"does not
exists"*. A name that resolves produces an object, falls through to the
`instanceof` test, and lands in the `else` — *"Invalid rule"*. The second message
is unreachable unless line 124 returned an object.

`Swift_ByteStream_TemporaryFileByteStream` is a vendor class in the installed
tree, so the last row exercises a real autoload of a real third-party class, not
a framework stub.

## Why the score is low

This is a genuine defect with no demonstrated impact in this dependency set. Two
scans of the installed vendor tree (2,386 PHP files, autoload scope only) found:

- **0** constructors containing a dangerous sink.
- 2 magic-method sinks, both `unlink`, whose path properties are in private
  scope — `createObject` injects by property assignment, and a private-scope
  property cannot be reached that way, so the serialization trick that makes
  those gadgets usable elsewhere does not apply here.

So the worst measured outcome is "an attacker-chosen constructor runs and its
side effects occur." No file write, no command execution, no data return was
achieved.

The defect is reported anyway, on the judgement that *the type check is on the
wrong side of the instantiation*. Anything a future dependency adds to its
constructor becomes reachable without touching this file again, and this
application's dependency set is not pinned against that.

## Severity

Proposed `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` → **4.3**.

`I:L` and not higher because instantiation was confirmed but no dangerous
side-effect sink was found in the installed tree. `PR:L` reflects the package's
own reachability if reached directly; in this host the sink is anonymously
reachable through CVE-2026-138097, which would make `PR:N` defensible if a CNA
prefers to score the composite.

A higher score is not argued for. Claiming impact beyond what was measured is
the failure mode this number is meant to avoid.

## Remediation

```php
if (!class_exists($name) || !is_subclass_of($name, Rule::class)) {
    $this->addError('ruleName', Yii::t('AdminModule.rbac_base', 'Invalid rule "{value}"', ['value' => $name]));
    return;
}
$rule = Yii::createObject($name);
```

The sibling `BizRuleModel` already does exactly this; the fix is to make
`AuthItemModel` match. Better still, restrict `ruleName` to a whitelist of rules
the application actually ships — `GuestRule` and `UserRule` — so a class name
that the operator did not choose can never be selected.

## Disclosure

- **Vendor:** notified 2026-11-29 at
  https://github.com/weison-tech/yii2-cms/issues/10 (reported together with the
  IndexController behavior-merge defect; they are independent). The repository
  is inactive — last commit 2020-03-28, no maintainer response on the public
  tracker since 2019.
- **CNA:** being submitted to VulDB with a CVE request, after the vendor
  notification above.
- **Prior art:** none of the three published CVEs (CVE-2026-138096/97/98)
  describe `ruleName` handling. They cover the cookie key, the
  `notCheckPermissionAction` whitelist, and `defaultRoles` respectively. Search
  of VulDB's product page for yii2-cms returns four entries; none mentions
  `ruleName` or `createObject`.

## Scope

Measured against a local container built from the pinned commit. Run against a
host only with its operator's written permission.
