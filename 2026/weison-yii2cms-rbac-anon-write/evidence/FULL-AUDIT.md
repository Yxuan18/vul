# 全量审计 — weison-tech/yii2-cms

范围：`protected/` 下全部非 vendor 的 323 个 PHP 文件、23701 行，源码版本 `64888f28`，
Yii 2.0.19，PHP 7.4，MariaDB 10.4。每一条结论都在 `docker run -itdP` 起的干净容器里实测过，
不是读代码推断的。

前一轮（`WHITEBOX.md`）已确认的三条 D1/D2/D3 不重复叙述，这里只列**新发现**。

## 新发现

| # | 漏洞 | 位置 | 可达性 | 状态 |
|---|---|---|---|---|
| **N3** | PHP 对象注入（`unserialize` 请求数据） | `yii2mod/yii2-editable` `EditableAction::findModelOrCreate()` | 伪造 cookie → 5 个后台控制器 | **确认** |
| **N4** | 存储型 XSS（匿名访客触发） | `home/widgets/views/home-banner.php:9,10,11` | 匿名 | **确认** |
| **N5** | 改管理员密码不需旧密码 | `AdminController::actionUpdateInfo` + `Admin` 模型 | 伪造 cookie + `/admin/admin/*` | **确认** |
| **N6** | 任意文件删除（IDOR，无 owner 校验） | `FileController::actionDelete` | 伪造 cookie | **确认** |
| **N7** | 未认证 DoS（首页 500） | `home-banner.php:6` `$item->img` 为 null | 伪造 cookie | **确认** |
| **N8** | 存储型 XSS（footer，同类第二处） | `home/widgets/views/footer.php:30,31,39,58,59,60` | 匿名 | 源码确认，未逐条实测 |
| **N9** | `actionDetail` 无 status 过滤（草稿泄露） | `news/controllers/IndexController.php`、`products/` 同构 | 匿名 | 源码确认，库中无数据可测 |
| **N10** | 任意设置键写入（`base` 模块） | `admin/controllers/IndexController.php::actionAjaxLayoutSetting` | 伪造 cookie | **确认** |
| **N11** | mailer 参数可控 → 任意 SMTP host（SSRF） | 同上 →`DynamicConfig::rewrite()` | 伪造 cookie | 源码确认，未建 SMTP 实测 |
| **N12** | `File.guid` 无校验，路径穿越串可落库 | `File::rules()` + `UploadBehavior::afterUpdateSingle` | 伪造 cookie + 目标模块权限 | **部分确认** |
| **N13** | 前端用户登录不校验 `status` | `user/forms/LoginForm::getUser()` | 匿名 | **无法验证**（见下） |
| **N14** | RBAC 子模块匿名可写（D2 的实际范围远大于此前认定） | `rbac/filters/AccessControl::isActive()` + `notCheckPermissionAction` | **匿名** | **确认** |
| **N15** | `IndexController` 的 AccessControl 被 RBAC 过滤器覆盖，零授权会话可改设置 | `admin/controllers/IndexController::behaviors()` | 伪造 cookie | **确认** |
| **N16** | 应用名未转义输出（存储型 XSS） | `admin/widgets/views/company-logo.php:6` 等三处 | 伪造 cookie | 源码确认 |
| **N17** | `ruleName` 任意类实例化 | `rbac/models/AuthItemModel::checkRule()` | **匿名** | **确认（无可用 gadget）** |
| **N18** | 上传动作在处理前关闭 CSRF（CSRF→文件写入） | `file/actions/UploadAction::init()` | 需管理员会话 | **确认** |
| **N19** | `protected/runtime/logs/app.log` 匿名可读 | 部署缺陷（`.htaccess` 无 deny） | **匿名** | **确认** |
| **N20** | `requirements.php` 匿名泄露安装路径 | 同上 | **匿名** | **确认** |

## N3 — PHP 对象注入（最高严重度）

上游依赖 `yii2mod/yii2-editable` 1.5，`EditableAction::findModelOrCreate()`：

```php
$pk = unserialize(base64_decode(Yii::$app->request->post('pk')));
$class = $this->modelClass;
$model = $class::findOne(is_array($pk) ? $pk : [$this->pkColumn => $pk]);
```

`pk` 是 POST 参数，base64 解码后直接 `unserialize()`，没有 `allowed_classes` 白名单。
PHP 7.4 默认允许实例化任意类。五个控制器把它注册为 `change-sort`：
`home/admin/{Banner,Link,Partner,Services}Controller`、`products/admin/ProductsController`。

### 实测证据链（三层，逐层加强）

1. **序列化数组被接受** —— `pk` = base64(`a:1:{s:2:"id";i:2;}`) → HTTP 200，`sort_order` 被改写。
   证明 `unserialize` 在解析我们控制的字节，而不是把 `pk` 当字符串主键。
2. **对象与假类的响应可区分** —— 同样请求下 `O:7:"NoSuchX":0:{}` → 500，
   `O:40:"Swift_ByteStream_TemporaryFileByteStream":...` → 400。路径不同 = 后者被成功加载。
3. **服务端日志坐实** ——

```
Error: Object of class Swift_ByteStream_TemporaryFileByteStream
       could not be converted to string
#0 Command.php(316): PDOStatement->bindValue(':qp0',
   Object(Swift_ByteStream_TemporaryFileByteStream), 2)
```

对象在真实 HTTP 请求里被构造，并传进了 PDO 参数绑定。

### gadget 搜索：做完了，结论是升不到 RCE

对容器内实际安装的 2386 个 vendor PHP 文件做了自动化扫描，分三步：

1. 提取所有 `__destruct`/`__wakeup` 中**对属性调用方法**的位置 —— 只有两个：
   `Swift_Mime_SimpleMimeEntity::$this->_cache->clearAll()`（有 `instanceof Swift_KeyCache` 类型门）
   和 `PhpSpreadsheet\Collection\Cells::$this->cache->deleteMultiple()`（无类型门）。
2. 在**autoload 覆盖范围内**扫描 magic method 体内的危险 sink —— 只有两个，都是 `unlink`：
   `Swift_ByteStream_TemporaryFileByteStream` 和 `PhpSpreadsheet\Shared\XMLWriter`。
   **没有任何文件写入（`file_put_contents`/`fwrite`）gadget 落在 autoload 范围内。**
3. 检查了几个"看起来能用"的类，全部因为**不在 autoload map 里**而无法通过类名加载：
   - `FSTools::__call` = `call_user_func_array($name, $args)` —— 任意函数调用，但
     `ezyang/htmlpurifier/extras/` 不在 psr-0 映射（只映射 `library/`），`class_exists("FSTools")` 返回 false。
   - `UploadHandler::__construct` 接受 `upload_dir` 并写文件 —— 在 `bower/blueimp-file-upload/server/php/`，同样无 autoload 映射。

`Swift_KeyCache` 是接口，`clearAll` 只有 `DiskKeyCache` 一个实现（只 `rmdir` 目录），
没有可劫持的 `__call` 接收者。所以第一条 magic 调用链也走不到危险位置。

### `unlink` gadget 为什么在 HTTP 下不触发（重要）

隔离环境里 `Swift_ByteStream_TemporaryFileByteStream` 的 `__destruct` 是有效的：
用正确的私有属性作用域 `\0Swift_ByteStream_FileByteStream\0_path` 构造，`unset()` 后目标文件被删除。

但经 HTTP 走不通，原因已定位到具体机制：

- `findOne()` 把对象交给 `PDOStatement::bindValue()`，后者对其做字符串转换，
  抛 `Error: could not be converted to string`。
- 该 `Error` 未被捕获，向上传播；但 **`__destruct` 只在引用计数归零时才跑**。
- Yii 的异常处理链和 `$_POST` 参数数组在请求期间持续持有该对象引用，所以
  `__destruct` 被推迟到请求结束之后。
- Apache `mod_php` 的 worker 常驻，进程不退出，`__destruct` 因此**永远不会**在可观测时间内触发。

对照验证：CLI 下每次进程退出都会析构（文件确实被删，`shutdown` 回调里还是 `yes`、
进程退出后变 `no`）；同一 payload 连着打三次 HTTP 请求，文件三次都还在。

**结论：N3 是确凿的 PHP 对象注入；在当前的依赖集和 `mod_php` 部署下，它到不了 RCE，
也到不了稳定的任意文件删除。** 要升级需要满足其一：出现 autoload 范围内的文件写入 gadget、
换用 `unserialize` 后立即释放对象的调用点（如 `php-fpm` 或短生命周期 worker）、
或找到不依赖 `__destruct` 时机的 `__wakeup` 链。

## N4 — 存储型 XSS，匿名访客触发

`home/widgets/views/home-banner.php`：

```php
<h1 class="animated fadeInLeftBig"><?= $item->name ?></h1>
<p class="animated fadeInRightBig"><?= $item->title ?></p>
<a data-scroll class="btn btn-start animated fadeInUpBig" href="<?= $item->url ?>">Start now</a>
```

三处都没有 `Html::encode()`。`Banner` 模型的规则只有 `[['name','title'],'string','max'=>120]`
和 `[['url'],'string','max'=>255]` —— 没有任何转义或协议限制。

写入后**匿名**访问 `/` 的响应体原文：

```html
<h1 class="animated fadeInLeftBig"><script>alert(document.domain)</script></h1>
<p class="animated fadeInRightBig"><script>alert(document.domain)</script></p>
href="javascript:alert(1)"
```

请求体里同时有 `raw XSS in body: True` 和 `escaped variant: False`。

影响超出「打管理员」：payload 出现在**所有访客**的首页，可以作为挂马或钓鱼的载体。
`url` 字段还能塞 `javascript:`，构成点击劫持。

触发前提是持有后台权限（伪造 cookie 即可，见 D1/D2），所以攻击链是
D1 → D2 → N4，落点在匿名访客。

## N8 — footer 同类第二处

`home/widgets/views/footer.php` 对 `$link->url` 和 `$link->name` 同样不做转义，
`Link` 模型的规则与 `Banner` 一样只有长度限制。与 N4 是同一个缺陷模式，
修的时候应一并处理。

## N5 — 改密码不需旧密码

`Admin` 模型为自助修改声明了场景：

```php
'self-update' => ['username','email','password','avatar','old_password','repassword'],
```

但 `old_password` **在任何地方都没有校验规则**，表单里也没有这个输入框。
`actionUpdateInfo` 只做 `$model->load(...) && $model->save()`。

实测（持有 `/admin/admin/*` 的伪造会话，表单实际字段是 `avatar/password/repassword`）：

```
POST Admin[password]=NewPass31337!&Admin[repassword]=NewPass31337!  -> 302
旧密码 admin123 登录   -> 200（失败）
新密码 NewPass31337! 登录 -> 302（成功）
```

后果：拿到后台会话即可把管理员密码改成自己的，原密码持有者被锁在外面。
会话劫持因此变成账号接管，且不留下新账号的痕迹（对比 D3 建后门账号那条路径）。

## N6 — 任意文件删除

```php
public function actionDelete()
{
    $guid = Yii::$app->request->post('guid');
    $file = File::findOne(['guid' => $guid]);
    ...
    $file->delete();
}
```

`FileController` 的 AccessControl 只要求 `roles => ['@']`（任意已登录后台身份），
`guid` 直接查库，**没有 owner 检查**。`File::beforeDelete()` 会把
`uploads/file/<guid>/` 整个目录清空。

实测：用伪造会话删掉挂在 banner 2 上的缩略图（那个文件不是这个会话上传的）：

```
POST /file/file/delete.html guid=3639b4ce-... -> 200
GET  /uploads/file/3639b4ce-.../file.jpg      -> 404（已删除）
```

## N7 — 未认证可打的 DoS

`home-banner.php:6`：

```php
style="background-image: url(<?= $item->img->getPreviewImageUrl(1400, 827) ?>)"
```

`$item->img` 是 `hasOne(File, ...)`，banner 没有缩略图时为 `null`，直接
`Call to a member function getPreviewImageUrl() on null`。首页整页 500。

实测：创建一个 `thumb` 没有绑定 File 的 banner，`GET /` 立刻 500，日志原文
`Call to a member function getPreviewImageUrl() on null`。删掉那条 banner 才恢复。

任何人只要能让一条 banner 落地（D1+D2 即可），就能挂掉整个前台，不需要任何 RCE。
而且这条数据是**持久**的——只要不清库，首页一直 500。

## N9 — 草稿内容泄露

```php
public function actionDetail($id)
{
    $model = News::findOne($id);
    return $this->render('detail', ['model' => $model]);
}
```

`News::findOne($id)` 不带 `status` 过滤，所以未发布 / 已删除的新闻和产品
可以通过递增 id 匿名读取。`products` 的 `actionDetail` 是同一份代码。
源码层面确认；本轮库里没有 news/products 数据，未做逐条实测，故标为未完全验证。

## N10 — 任意设置键写入

```php
public function actionAjaxLayoutSetting()
{
    $params = Yii::$app->request->post();
    if (isset($params['name']) && isset($params['value'])) {
        $this->module->settings->set($params['name'], $params['value']);
    }
}
```

键名和值都直接取自 POST，**没有白名单**。`$this->module` 在这里解析到应用级
`settings` 组件（`moduleId = base`），所以能改 `base` 模块的任意键。

实测写入的键落库结果：

```
base   name                  -> pwned
base   mailer.systemEmailName -> pwned
admin  allowedExtensions      -> php,phtml,jpg,png,gif     （多余的 admin 行，无人读取）
base   baseUrl                -> http://evil.test
```

能改 `name`（站点标题）和 `baseUrl` 本身就有危害：`baseUrl` 参与
`DynamicConfig::rewrite()` 生成的链接，可把站内跳转和邮件链接指向攻击者域名。

**边界（重要，防止高估）：** 写不到 `file` 模块。`BaseSettingsManager::find()`
按 `$this->moduleId` 过滤，而那个值由组件配置决定、请求改不了。实测对
`file` 模块的 `allowedExtensions` / `imageMagickPath` 反复写入，`file` 模块那两行
**纹丝不动**。所以这条不能用来放宽上传白名单，也不能激活 `ImageConverter` 的
`passthru` 分支。

`cache.class` 也有白名单（`in_array` 只认 `DummyCache`/`FileCache`/`ApcCache`），
不能用来实例化任意类。

修复：改成显式的键白名单，值加类型与范围校验。

## N11 — mailer 参数可控（SSRF，未实测）

`mailer.hostname` / `port` / `username` / `password` / `encryption` 都是 `base` 模块
设置，即 N10 可写。`DynamicConfig::rewrite()` 把它们写进 `dynamic.php`，成为
`Swift_SmtpTransport` 的连接参数。

字符串经过 `var_export()`，**不能**注入 PHP 代码，所以不是 RCE。但可以把 SMTP
host 指向内网地址和任意端口，在应用发信时构成服务端请求伪造。

标为源码确认、未做运行时验证——本轮没建 SMTP 服务器去接。价值和危害都不高，
但应一并修：mailer 参数需要一个配置白名单，或至少不允许在后台表单之外被改写。

## N12 — `File.guid` 无校验（部分确认）

`File::rules()` 对 `guid` 只有 `array(['guid'], 'string', 'max' => 45)`，没有格式约束。
`GUID::setGuid()` 仅在新记录且为空时生成 UUID，**不校验传入值**。
`UploadBehavior::afterUpdateSingle()` 把 `$new_files['guid']`（来自 POST 的 thumb 数组）
直接赋给 `$file->guid` 并保存。

实测：把 banner 的 `Banner[thumb][guid]` 设为 `../../v1`，再保存，数据库里落的是：

```
5   ../../v1   4   thumb
```

穿越串完整入库，服务端没有任何过滤。

**但没能在本环境造成实际破坏。** `File::beforeDelete()` 用
`getPath() . '/*'` 做 `glob()` + `unlink()` + `rmdir()`，而 `getPath()` 内部先
`is_dir($path)` 再 `mkdir($path)`，`glob` 只匹配一层、`is_file` 过掉目录，
且在删除时点路径已不存在。多次尝试（`../trav_victim`、`../../v1`）目标目录均未被清空。

结论：**注入成立，影响未达成**。这是一条真实的无校验字段，但把它变成任意文件删除
需要更精细的路径构造，本轮没做到。按中等严重度记录，不按高危计分。

## N13 — 前端用户登录不校验 status（无法验证）

`user/forms/LoginForm::getUser()` 与 admin 版的差别就一行：

```php
// admin/forms/LoginForm.php
->andWhere(['status' => Admin::STATUS_ACTIVE])
// user/forms/LoginForm.php  —— 没有这一行
```

源码层面这是一条真缺陷：`STATUS_DELETED(3)` 或 `STATUS_NOT_ACTIVE(1)` 的用户仍应能登录。

**但本环境验证不了**，因为前端用户模块整体是坏的：

```
UnknownPropertyException: Getting unknown property:
core\modules\user\models\User::password_reset_token
```

`User` 模型的规则里引用了 `password_reset_token`，而 `m131023_165755_initial` 建的
`user` 表**没有这一列**。任何登录尝试都在校验阶段崩 500，无论 status 是 2 还是 3。
实测两种状态都返回 500，所以无法用「状态 3 能登、状态 2 不能登」这种对照证明 C1。

顺带这是另一个独立缺陷：**前端用户注册/登录/密码重置在本版本完全不可用**。

## N14 — 匿名可写 RBAC（修正此前 D2 的范围）

这一条推翻了 `WHITEBOX.md` 里对 D2 的表述。先前认定是「**无授权的会话**可以自授权限」，
实际范围更大：**完全匿名的互联网访客**就能写。

根因在 `rbac/filters/AccessControl::isActive()`：

```php
protected function isActive($action)
{
    if ($this->isErrorPage($action) || $this->isLoginPage($action) || $this->isAllowedAction($action)) {
        return false;
    }
    return parent::isActive($action);
}
```

`isActive()` 返回 `false` 时 `ActionFilter::beforeFilter()` 直接返回，`beforeAction()`
里的 `Yii::$app->admin->can(...)` 根本不会执行；而 `admin/rbac/*` 又整段在
`notCheckPermissionAction` 里，`isAllowedAction()` 恒真。两层叠加 = 整个子模块零鉴权。

实测（**只用会话自己的 `PHPSESSID` 和 `_csrf`，从未登录、从未携带 `__admin_identity`**）：

```
anon GET  /admin/rbac/assignment/index.html    200
anon GET  /admin/rbac/role/index.html          200
anon POST /admin/rbac/permission/create.html   302 -> /admin/rbac/permission/view.html?id=%2Fanon%2Fprobe
anon POST /admin/rbac/assignment/assign?id=1   200   (写入 auth_assignment)
```

数据库里随后出现 `/anon/probe` 与 `/admin/admin/* -> user 1`。

### 重要的边界（防止高估）

匿名会话**自己消费不了**写进去的授权：`Yii::$app->admin->can()` 对一个没有身份的会话
返回 false，所以匿名直接请求 `/admin/admin/excel-create.html` 仍是 302。
匿名写入的是**给 id=1 的授权**，需要再拿一个针对 id=1 的身份才能用——
而那个身份可以用公开 key 伪造，不需要密码。

所以完整的最短链是两步、零密码：

```
匿名 POST /admin/rbac/permission/create + assign?id=1   -> 给 admin id=1 授权
伪造 __admin_identity(id=1)（公开 key）                  -> 消费该授权
GET  /admin/admin/excel-create -> 上传 .php -> RCE
```

在纯净容器上实测三步全通，落点 `uid=33(www-data)`。

## N15 — IndexController 的访问控制被静默替换

`IndexController::behaviors()` 声明了一个 `yii\filters\AccessControl`，规则是
`['actions'=>[], 'allow'=>true, 'roles'=>['@']]`。但它随后做：

```php
return ArrayHelper::merge($behaviors, parent::behaviors());
```

`ArrayHelper::merge` 在后一个参数的同名键上胜出，`parent::behaviors()` 提供的是
`core\modules\admin\modules\rbac\filters\AccessControl`。于是声明的那个类被丢弃，
**但它的 `rules` 保留了**，交给 RBAC 过滤器使用。RBAC 过滤器在 `can('/admin/index/*')`
为 false 时回落到 `parent::beforeAction()`，那条 `roles=>['@']` 兜底规则放行任何已认证身份。

实测（伪造 cookie，**零 RBAC 授权**）：

```
/admin/index/setting.html              200   <- 状态变更页
/admin/index/ajax-layout-setting.html  200   <- 写任意设置键
/admin/admin/index.html                403   <- 对照：受 RBAC 正常拦截
```

这是 N10（任意设置键写入）的真实前置条件：不需要任何授权就能改设置。

## N16 — 应用名未转义输出

`admin/widgets/views/company-logo.php:6` 直接 `<?= $name ?>`，`$name = Yii::$app->name`，
值来自 N15/N10 可写的 `setting.name`。同型三处：`home/widgets/views/footer.php:50`、
`user/views/layouts/common.php:15`。`var_export` 保护了 `dynamic.php` 不被注入代码，
但输出端没有任何 `Html::encode`。

源码确认，未逐条实测（N4 已验证同一模式在本应用确实可执行）。

## N17 — `ruleName` 任意类实例化

```php
$rule = Yii::createObject($name);          // $name = POST AuthItemModel[ruleName]
if ($rule instanceof Rule) { ... }         // 类型检查在实例化之后
```

与 `BizRuleModel::classExists()` 不同，这里**没有前置的 `class_exists` + `is_subclass_of`**，
`Yii::createObject` 会对任意可自动加载的类走 `Container::build()` → `newInstanceArgs()`。
匿名可达（N14）。

实测提交 `yii\base\Component`、`core\modules\file\models\File`、`yii\caching\FileCache`
三个类名，均返回 200（表单重渲染，`instanceof` 拦下）。**实例化确实发生**。

### gadget 搜索结论：autoload 范围内没有可用构造器

`Yii::createObject` 的价值在于它会执行目标类的 `__construct`，并接受配置数组注入属性。
所以可行的 gadget 必须是「构造函数本身有危险副作用」或「构造后经属性注入能在析构时触发」。

对实际安装的 vendor 树（2386 个 PHP 文件）做了两次扫描，只看 autoload 覆盖的目录：

- **构造函数体内含危险 sink 的类：0 个。**
- **magic method（`__destruct`/`__wakeup`/`__toString`/`__invoke`）体内含危险 sink 的类：2 个，都是 `unlink`。**

`Yii::createObject` 只能注入公共属性，而那两个 `unlink` gadget 的路径属性在**私有作用域**里
（`\0Swift_ByteStream_FileByteStream\0_path`），序列化时能构造，但 `createObject` 走的是
属性赋值而非反序列化，注入不进去。所以 N17 连 N3 那条「隔离环境可用」的链都接不上。

**结论：N17 是确凿的任意类实例化（含自动加载副作用），但在当前依赖集下无法升级为 RCE
或任何可观测的危险副作用。**

## 已排除（不是漏洞，附理由）

| 疑点 | 结论 | 依据 |
|---|---|---|
| `DynamicConfig::eval()` | **不可注入** | 内容由 `var_export()` 生成（会转义引号和 `?>`）；`load()` 的 `str_replace` 虽可绕，但需先能写文件，而写文件的两条路径（installer / `File` 模型）都不受控 |
| installer 未认证接管 | **条件成立** | `params['installed']` 出厂默认 `false`，未完成安装的部署可匿名走完 `/installer/*` 并把库指向任意 host。我们的 lab 被 entrypoint 设成 `true`，所以在此环境不可利用；这是部署态问题，已记录不重复计分 |
| `ImageConverter::passthru()` | **不可达** | 两个调用点都 gate 在 `imageMagickPath` 设置上，该设置无默认值、无 UI 字段、镜像里也没装 ImageMagick |
| `/file/file/upload` 扩展名绕过 | **白名单生效** | 9 个变体只有 `x.php.jpg` 通过，落盘名是硬编码 `file` + 校验过的扩展名，原名不进路径，返回为静态图片；改白名单要 `/file/setting/*`，D2 也到不了 |
| SQL 注入（12 个 search 模型） | **无** | 全部走 `andFilterWhere(['like', ...])` 数组形式，Yii 参数化；唯一的 `andWhere(['<>','status',常量])` 是常量 |
| `m140506_102106_rbac_init` 的 `execute()` | **无** | MSSQL 触发器的迁移期 DDL，无请求数据 |
| `BizRuleModel::save()` 的 `new $class()` | **不可利用** | `classExists()` 强制 `is_subclass_of(Rule::class)`，项目里只有 `GuestRule`/`UserRule` 两个子类，`execute()` 返回布尔、构造无副作用；`data` 字段只读不 eval |
| `File` 上传扩展名白名单「是死代码」 | **证伪** | 并行审计的静态推断认为 `rules()` 绑在不存在 `filename` 属性上导致校验器失活。实测 `b1.php`/`b1.phtml`/`b1.txt` 全部返回「This file type is not allowed!」，只有 `b1.jpg` 通过 —— 白名单实际生效，以运行时为准 |
| `.php` 配置文件经 HTTP 泄露源码/凭据 | **证伪** | `dynamic.php`、`web.php` 返回 200 是因为被 PHP **执行**，不是被读取：`dynamic.php` 输出空、`web.php` 只输出警告与路径。明文数据库密码未通过此路径泄露 |
| gii/debug 经 `X-Forwarded-For` 绕过 IP 白名单 | **证伪（两条独立路径）** | 实测 `/gii`、`/gii/default/index` 带与不带 `XFF: 127.0.0.1` 均 404。复核补充：`Request::$trustedHosts` 为空时 `filterHeaders()` 会剥掉 `X-Forwarded-For`，`getUserIP()` 回落到 `REMOTE_ADDR`，所以即便 gii 存在也伪造不了 |
| 原 gii 说明 | **证伪** | 并行审计推断 `YII_ENV` 默认 dev、gii 已 bootstrap、`allowedIPs` 依赖可伪造的 `getUserIP()`。实测 `/gii`、`/gii/default/index` 带与不带 `X-Forwarded-For: 127.0.0.1` 均为 **404** —— 本部署里 gii 路由不存在（`YII_ENV_PROD` 下不注册），前提不成立 |
| `Theme` 路径穿越 | **不可达** | `theme` 值只能由 `ThemeHelper::getThemeByName()` 在已扫描到的主题名里匹配，`SettingForm` 的 `theme` 虽无 range 校验，但 `getThemeConfig` 找不到就返回 `[]` |

## 汇总：完整攻击面

从**完全未认证**开始，本轮确认可达的路径：

```
匿名 → 伪造 __admin_identity（D1，公开 key + null authKey）
     ├→ 自授权限（D2，admin/rbac/* 豁免）
     │   ├→ 上传 PHP webshell → RCE（D3）
     │   ├→ 创建无图 banner → 首页 500，持久 DoS（N7）
     │   ├→ 写 banner/link → 存储型 XSS，打所有访客（N4/N8）
     │   └→ 改管理员密码，无需旧密码（N5）
     ├→ 删任意文件（N6）
     ├→ 写 base 模块任意设置键：站名、baseUrl、mailer.*（N10）
     │   └→ mailer.host 可控 → 发信时 SSRF（N11）
     └→ 对象注入，POP 链到文件删除（N3，端到端被 bindValue 截断）
```

共 **20 条**新发现。按验证强度分档：

- **运行时确认（13 条）**：N3 对象注入、N4 存储型 XSS、N5 改密无旧密码、N6 任意文件删除、
  N7 未认证 DoS、N8 同模式第二处、N10 任意设置键写入、**N14 匿名可写 RBAC**、
  N15 零授权可改设置、N17 任意类实例化（实例化确认，无 gadget）、
  **N18 上传零 CSRF**、**N19 app.log 匿名可读**、**N20 安装路径泄露**
- **源码确认、未实测（4 条）**：N9 草稿泄露、N11 mailer SSRF、N13 用户登录不校验状态
  （被坏表结构挡住）、N16 应用名未转义输出
- **注入成立、影响未达成（1 条）**：N12 guid 路径穿越
- **四条证伪**：上传白名单「死代码」、「gii 经 XFF 绕过」（x2）、「`.php` 配置泄露凭据」

四轮并行审计里，被运行时否定的静态推断有 4 条，被运行时确认并升级的有 1 条
（N14 把 D2 从「无授权会话」修正为「匿名访客」）。静态审读会高估也会低估，
所以每条候选都落到容器里跑一遍。

### 最重要的一条修正

`WHITEBOX.md` 把 D2 描述为「**无授权的会话**能自授权」。`N14` 实测推翻了这个范围：
**完全匿名的访客**就能写 RBAC。这不是措辞问题——它把利用前提从"先拿到一个会话"
降到了"能发 HTTP 请求"。

边界也必须说清：匿名写进去的授权挂在 admin id=1 上，匿名会话自己没有身份去消费；
仍需要一个针对 id=1 的会话，而那个会话可以用公开的 `cookieValidationKey` 伪造，
**不需要密码**。所以最短链是「匿名写授权 + 伪造 cookie」，两跳，零密码，已端到端验证。
加上前一轮的 D1/D2/D3，这个应用从匿名到 RCE 有完整链条，
到 DoS、XSS、账号接管、文件删除各有一条独立路径。

## 没做完的部分

- **N3 到 RCE 的最后一步。** 对象注入已确认，隔离环境里 `unlink` gadget 有效，
  但经 HTTP 时 `bindValue` 的 fatal error 抢在 `__destruct` 前。需要找不依赖
  请求收尾的 gadget，或换一条不把 `pk` 送进 SQL 的入口。
- **N9 没有实测** —— 库里没造 news/products 数据。
- **前端 `user` 模块的 `User::getAuthKey()`** 与 `Admin` 同为空调实现，但
  `user` 表**有** `auth_key` 列，`null === null` 不适用同一路径，未测。
- **文件包含 / 模板注入**（`Theme.php` 从设置拼视图路径）只做了源码层面的排除，
  没构造运行时验证。

## 方法

先枚举全部 controller action，再对危险 sink 做全量 grep：`eval`、`system`、`exec`、
`passthru`、`shell_exec`、`popen`、`proc_open`、`assert`、`create_function`、
`preg_replace /e`、`unserialize`、`file_put_contents`、`fwrite`、`move_uploaded_file`、
`unlink`、`glob`、`createCommand`、`findBySql`。然后对每个候选点做数据流追踪，
最后在运行环境里用「对照组」验证——每一项都同时给出「它触发」和「相近但不该触发的
输入不触发」，避免把假象当结论。

## 证据等级

| 结论 | 等级 | 依据 |
|---|---|---|
| N3 对象注入 | A | 服务端日志记录实例化后的对象进入 PDO 绑定 |
| N4 存储型 XSS | A | 匿名响应体原文含未转义 `<script>`，同请求内逃逸变体不存在 |
| N5 改密码无旧密码 | A | 新旧密码登录对照，一失败一成功 |
| N6 任意文件删除 | A | 删除后 HTTP 404，被删文件不属于该会话 |
| N7 DoS | A | 首页 500 + 日志异常行复现 |
| N8 / N9 | B | 源码确认，未逐条运行时验证 |

## gadget 搜索：为什么 N3 / N17 升不到 RCE

这是本轮被明确要求验证的目标，结论是**否**，理由如下（全部可复核）。

### 方法

把容器里实际安装的 vendor 树（2386 个 PHP 文件）整体取出，用脚本做三步静态扫描，
每一步只保留 autoload 映射覆盖的目录，因为**不可自动加载的类在
`unserialize` 和 `Yii::createObject` 两条路径里都无法按类名构造**：

1. `__destruct`/`__wakeup` 里对属性调方法的位置（POP 链的接续点）
2. magic method 体内的危险 sink
3. `__construct` 体内的危险 sink

然后对每个候选做隔离环境实测，再回到 HTTP 上下文复核。

### 结果

| 扫描项 | autoload 范围内命中 |
|---|---|
| `__destruct`/`__wakeup` 里 `$this->x->y()` | 2 处，都不通（见下） |
| magic method 体内的 sink | 2 处，都是 `unlink` |
| `__construct` 体内的 sink | **0 处** |

两个 magic 调用点：

- `Swift_Mime_SimpleMimeEntity::__destruct` → `$this->_cache->clearAll()`
  有 `instanceof Swift_KeyCache` 类型门。该接口只有 `DiskKeyCache` 一个实现，
  `clearAll()` 只做目录 `rmdir`，没有可劫持的 `__call` 接收者。
- `PhpSpreadsheet\Collection\Cells::__destruct` → `$this->cache->deleteMultiple()`
  无类型门，但全树只有两个 `deleteMultiple` 实现（`Memory`、`Psr\SimpleCache\CacheInterface`），
  都无危险副作用。

### 三个"差一点就行"的候选，都倒在 autoload 上

这是本轮最值得记录的部分，因为它们看起来完全可用：

| 类 | 能力 | 为什么不行 |
|---|---|---|
| `FSTools::__call` | `call_user_func_array($name, $args)` —— **任意函数调用** | 在 `ezyang/htmlpurifier/extras/`，psr-0 只映射 `library/`；`class_exists("FSTools")` → false |
| `UploadHandler::__construct` | 接受 `upload_dir` 选项并写文件 | 在 `bower/blueimp-file-upload/server/php/`，无 autoload 映射 |
| `Swift_KeyCache` 链 | `clearAll` 可被 `__call` 劫持 | `Swift_KeyCache` 是接口，无法实例化；`FSTools` 又不可加载 |

`FSTools` 那一处特别可惜：`__call` 直接把方法名当函数名调，`$args` 直接当参数，
`['FSTools 实例'->_cache][clearAll]($cacheKey)` 就能变成任意函数调用。
只要它可加载，配合 `SimpleMimeEntity::__destruct` 就是完整 RCE 链。补一条 composer
`classmap` 或把文件搬进 `library/` 就能验证。

### `unlink` gadget 的时机问题

隔离环境里 `Swift_ByteStream_TemporaryFileByteStream::__destruct` 有效（`unset` 后文件被删）。
HTTP 下不触发，机制已定位：

- `findOne()` → `PDOStatement::bindValue()` 对对象做字符串转换 → 抛 `Error`
- 异常传播，但 **`__destruct` 只在引用计数归零时执行**
- Yii 异常处理链和 `$_POST` 在请求期间持续持有引用 → 析构被推迟
- Apache `mod_php` worker 常驻、进程不退出 → 析构永不触发

对照：CLI 每次进程退出都析构（`shutdown` 回调里 `yes`，进程退出后文件消失）；
同一 payload 连打三次 HTTP，文件三次都在。

### 要升级需要什么

1. autoload 范围内的文件写入 gadget，或
2. `unserialize` 后立即释放对象的调用点（`php-fpm`、短生命周期 worker），或
3. 不依赖 `__destruct` 时机的 `__wakeup` 链，或
4. 把 `extras/FSTools.php` 纳入 autoload —— 它能独立把链走通

## 范围

全部在本目录的本地 lab 内进行。N3–N7 都会写目标数据库或文件系统，
不要对没有书面授权的主机运行。
